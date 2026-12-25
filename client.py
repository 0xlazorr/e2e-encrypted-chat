"""Peer chat client performing Ed25519-signed X25519 handshake with TOFU verification."""

import hmac
import socket
import threading
from enum import Enum, auto
from cryptography.hazmat.primitives.asymmetric import ed25519

from framing import recv_frame, send_frame
from handshake import TOFUStore, build_signed_hello, identity_pub_bytes, verify_signed_hello
from session import EncryptedSession, compute_fingerprint, generate_ephemeral


class PeerState(Enum):
    INIT = auto()
    HANDSHAKING = auto()
    ESTABLISHED = auto()
    CLOSED = auto()
    FAILED = auto()


PEER_TRANSITIONS: dict[PeerState, frozenset[PeerState]] = {
    PeerState.INIT: frozenset({PeerState.HANDSHAKING, PeerState.CLOSED}),
    PeerState.HANDSHAKING: frozenset({PeerState.ESTABLISHED, PeerState.FAILED, PeerState.CLOSED}),
    PeerState.ESTABLISHED: frozenset({PeerState.CLOSED, PeerState.FAILED}),
    PeerState.FAILED: frozenset({PeerState.CLOSED}),
    PeerState.CLOSED: frozenset({PeerState.CLOSED}),
}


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
        self.state = PeerState.INIT
        self._state_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()

    def _transition(self, target: PeerState) -> None:
        with self._state_lock:
            if target not in PEER_TRANSITIONS[self.state]:
                raise RuntimeError(f"Illegal Peer FSM transition: {self.state} -> {target}")
            self.state = target

    def perform_handshake(self) -> str:
        self._transition(PeerState.HANDSHAKING)
        my_id_pub = identity_pub_bytes(self.identity_key)
        eph_priv, eph_pub = generate_ephemeral()
        try:
            if self.is_initiator:
                my_hello = build_signed_hello(eph_pub, self.identity_key, is_initiator=True)
                send_frame(self.sock, my_hello)
                peer_hello = recv_frame(self.sock)
                peer_eph_pub, peer_id_pub = verify_signed_hello(peer_hello, expected_initiator=False)
                if hmac.compare_digest(peer_id_pub, my_id_pub):
                    raise ValueError("Rejected self-identity reflection")
                self.tofu.check_or_trust(self.peer_name, peer_id_pub)
                init_hello, resp_hello = my_hello, peer_hello
            else:
                peer_hello = recv_frame(self.sock)
                peer_eph_pub, peer_id_pub = verify_signed_hello(peer_hello, expected_initiator=True)
                if hmac.compare_digest(peer_id_pub, my_id_pub):
                    raise ValueError("Rejected self-identity reflection")
                self.tofu.check_or_trust(self.peer_name, peer_id_pub)
                my_hello = build_signed_hello(eph_pub, self.identity_key, is_initiator=False)
                send_frame(self.sock, my_hello)
                init_hello, resp_hello = peer_hello, my_hello

            session = EncryptedSession.from_x25519(
                eph_priv,
                peer_eph_pub,
                is_initiator=self.is_initiator,
                init_hello=init_hello,
                resp_hello=resp_hello,
            )
            self.fingerprint = compute_fingerprint(init_hello, resp_hello)
            self.session = session
            self._transition(PeerState.ESTABLISHED)
            return self.fingerprint
        except Exception:
            with self._state_lock:
                if self.state is PeerState.HANDSHAKING:
                    self.state = PeerState.FAILED
            raise

    def send_message(self, text: str) -> None:
        with self._send_lock:
            with self._state_lock:
                if self.state is not PeerState.ESTABLISHED or self.session is None:
                    raise RuntimeError(f"Cannot send in state {self.state.name}")
                session = self.session
            send_frame(self.sock, session.encrypt(text.encode("utf-8")))

    def recv_message(self) -> str:
        with self._recv_lock:
            with self._state_lock:
                if self.state is not PeerState.ESTABLISHED or self.session is None:
                    raise RuntimeError(f"Cannot receive in state {self.state.name}")
                session = self.session
            return session.decrypt(recv_frame(self.sock)).decode("utf-8")

    def close(self) -> None:
        with self._state_lock:
            session = self.session
            if self.state is not PeerState.CLOSED:
                self.state = PeerState.CLOSED
        if session is not None:
            session.close()
        try:
            self.sock.close()
        except OSError:
            pass
