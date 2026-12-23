"""Peer chat client performing Ed25519-signed X25519 handshake with TOFU verification."""

import socket
from cryptography.hazmat.primitives.asymmetric import ed25519

from framing import recv_frame, send_frame
from handshake import TOFUStore, build_signed_hello, verify_signed_hello
from session import EncryptedSession, compute_fingerprint, generate_ephemeral


class ChatPeer:
    def __init__(
        self,
        sock: socket.socket,
        identity_key: ed25519.Ed25519PrivateKey,
        tofu: TOFUStore,
        peer_name: str,
        is_initiator: bool,
    ) -> None:
        self.sock = sock
        self.identity_key = identity_key
        self.tofu = tofu
        self.peer_name = peer_name
        self.is_initiator = is_initiator
        self.fingerprint = ""
        self.session: EncryptedSession | None = None

    def perform_handshake(self) -> str:
        eph_priv, eph_pub = generate_ephemeral()
        hello = build_signed_hello(eph_pub, self.identity_key)
        if self.is_initiator:
            send_frame(self.sock, hello)
            peer_hello = recv_frame(self.sock)
        else:
            peer_hello = recv_frame(self.sock)
            send_frame(self.sock, hello)

        peer_eph_pub, peer_id_pub = verify_signed_hello(peer_hello)
        self.tofu.check_or_trust(self.peer_name, peer_id_pub)
        self.fingerprint = compute_fingerprint(eph_pub, peer_eph_pub)
        self.session = EncryptedSession.from_x25519(eph_priv, peer_eph_pub, is_initiator=self.is_initiator)
        return self.fingerprint

    def send_message(self, text: str) -> None:
        if self.session is None:
            raise RuntimeError("Handshake not completed")
        send_frame(self.sock, self.session.encrypt(text.encode("utf-8")))

    def recv_message(self) -> str:
        if self.session is None:
            raise RuntimeError("Handshake not completed")
        return self.session.decrypt(recv_frame(self.sock)).decode("utf-8")

    def close(self) -> None:
        if self.session is not None:
            self.session.close()
        self.sock.close()
