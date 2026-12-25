"""X25519 key exchange, transcript-bound HKDF directional keys, and ChaCha20-Poly1305 session."""

import hashlib
import hmac
import struct
import threading
from enum import Enum, auto
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from handshake import HELLO_LEN, HELLO_ROLE_INIT, HELLO_ROLE_RESP

MAX_COUNTER = (1 << 64) - 1


class SessionState(Enum):
    ACTIVE = auto()
    CLOSED = auto()


SESSION_TRANSITIONS: dict[SessionState, frozenset[SessionState]] = {
    SessionState.ACTIVE: frozenset({SessionState.CLOSED}),
    SessionState.CLOSED: frozenset({SessionState.CLOSED}),
}


def generate_ephemeral() -> tuple[x25519.X25519PrivateKey, bytes]:
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, pub


def _validate_hello_transcript(init_hello: bytes, resp_hello: bytes) -> None:
    if not isinstance(init_hello, (bytes, bytearray)) or len(init_hello) != HELLO_LEN:
        raise ValueError("init_hello must be a 129-byte signed hello")
    if not isinstance(resp_hello, (bytes, bytearray)) or len(resp_hello) != HELLO_LEN:
        raise ValueError("resp_hello must be a 129-byte signed hello")
    if init_hello[:1] != HELLO_ROLE_INIT or resp_hello[:1] != HELLO_ROLE_RESP:
        raise ValueError("Transcript hello role bytes do not match initiator/responder")


def compute_fingerprint(init_hello: bytes, resp_hello: bytes) -> str:
    """Compute a 64-bit hex safety fingerprint binding both full signed hellos (identities, ephemerals, roles)."""
    _validate_hello_transcript(init_hello, resp_hello)
    return hashlib.sha256(
        b"e2e-chat-fp-v1:" + bytes(init_hello) + b"|" + bytes(resp_hello)
    ).hexdigest()[:16]


class EncryptedSession:
    def __init__(self, send_key: bytes, recv_key: bytes) -> None:
        if len(send_key) != 32 or len(recv_key) != 32:
            raise ValueError("Session keys must be 32 bytes")
        self._send_key_buf = bytearray(send_key)
        self._recv_key_buf = bytearray(recv_key)
        self.send_aead: ChaCha20Poly1305 | None = ChaCha20Poly1305(bytes(self._send_key_buf))
        self.recv_aead: ChaCha20Poly1305 | None = ChaCha20Poly1305(bytes(self._recv_key_buf))
        self.send_counter = 0
        self.recv_counter = 0
        self.state = SessionState.ACTIVE
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()

    @property
    def closed(self) -> bool:
        return self.state is SessionState.CLOSED

    def _transition(self, target: SessionState) -> None:
        if target not in SESSION_TRANSITIONS[self.state]:
            raise RuntimeError(f"Illegal Session FSM transition: {self.state} -> {target}")
        self.state = target

    def close(self) -> None:
        with self._send_lock:
            with self._recv_lock:
                for i in range(len(self._send_key_buf)):
                    self._send_key_buf[i] = 0
                for i in range(len(self._recv_key_buf)):
                    self._recv_key_buf[i] = 0
                self.send_aead = None
                self.recv_aead = None
                self._transition(SessionState.CLOSED)

    @classmethod
    def from_x25519(
        cls,
        my_priv: x25519.X25519PrivateKey,
        peer_pub_bytes: bytes,
        is_initiator: bool,
        *,
        init_hello: bytes,
        resp_hello: bytes,
    ) -> "EncryptedSession":
        _validate_hello_transcript(init_hello, resp_hello)
        my_pub_bytes = my_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if hmac.compare_digest(my_pub_bytes, peer_pub_bytes):
            raise ValueError("Rejected reflected X25519 public key")

        init_eph, init_id = init_hello[1:33], init_hello[33:65]
        resp_eph, resp_id = resp_hello[1:33], resp_hello[33:65]
        if hmac.compare_digest(init_id, resp_id):
            raise ValueError("Rejected reflected peer identity key")
        expected_my_eph = init_eph if is_initiator else resp_eph
        expected_peer_eph = resp_eph if is_initiator else init_eph
        if not hmac.compare_digest(my_pub_bytes, expected_my_eph) or not hmac.compare_digest(
            peer_pub_bytes, expected_peer_eph
        ):
            raise ValueError("Transcript ephemeral keys do not match X25519 exchange keys")

        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = bytearray(my_priv.exchange(peer_pub))
        try:
            transcript = bytes(init_hello) + bytes(resp_hello)
            k_init = HKDF(
                hashes.SHA256(), 32, None, b"e2e-chat-init-to-resp-v1:" + transcript
            ).derive(bytes(shared))
            k_resp = HKDF(
                hashes.SHA256(), 32, None, b"e2e-chat-resp-to-init-v1:" + transcript
            ).derive(bytes(shared))
            return cls(k_init, k_resp) if is_initiator else cls(k_resp, k_init)
        finally:
            for i in range(len(shared)):
                shared[i] = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        with self._send_lock:
            if self.state is not SessionState.ACTIVE or self.send_aead is None:
                raise RuntimeError("EncryptedSession is closed")
            if self.send_counter >= MAX_COUNTER:
                raise OverflowError("Nonce counter exhausted; rekey required")
            nonce = struct.pack(">4xQ", self.send_counter)
            aad = struct.pack(">Q", self.send_counter)
            ct = self.send_aead.encrypt(nonce, plaintext, aad)
            out = aad + ct
            self.send_counter += 1
            return out

    def decrypt(self, packet: bytes) -> bytes:
        with self._recv_lock:
            if self.state is not SessionState.ACTIVE or self.recv_aead is None:
                raise RuntimeError("EncryptedSession is closed")
            if len(packet) < 8 + 16:
                raise ValueError("Packet shorter than counter + Poly1305 tag")
            (seq,) = struct.unpack(">Q", packet[:8])
            if seq != self.recv_counter:
                raise ValueError(f"Replay or out-of-order frame: expected {self.recv_counter}, got {seq}")
            nonce = struct.pack(">4xQ", seq)
            pt = self.recv_aead.decrypt(nonce, packet[8:], packet[:8])
            self.recv_counter += 1
            return pt
