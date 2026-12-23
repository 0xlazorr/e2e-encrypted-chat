"""X25519 key exchange, transcript-bound HKDF directional keys, and ChaCha20-Poly1305 session."""

import hashlib
import hmac
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_COUNTER = (1 << 64) - 1


def generate_ephemeral() -> tuple[x25519.X25519PrivateKey, bytes]:
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, pub


def compute_fingerprint(pub_a: bytes, pub_b: bytes) -> str:
    ordered = b"".join(sorted([pub_a, pub_b]))
    return hashlib.sha256(ordered).hexdigest()[:16]


class EncryptedSession:
    def __init__(self, send_key: bytes, recv_key: bytes) -> None:
        self._send_key_buf = bytearray(send_key)
        self._recv_key_buf = bytearray(recv_key)
        self.send_aead = ChaCha20Poly1305(bytes(self._send_key_buf))
        self.recv_aead = ChaCha20Poly1305(bytes(self._recv_key_buf))
        self.send_counter = 0
        self.recv_counter = 0
        self.closed = False

    def close(self) -> None:
        for i in range(len(self._send_key_buf)):
            self._send_key_buf[i] = 0
        for i in range(len(self._recv_key_buf)):
            self._recv_key_buf[i] = 0
        self.closed = True

    @classmethod
    def from_x25519(
        cls,
        my_priv: x25519.X25519PrivateKey,
        peer_pub_bytes: bytes,
        is_initiator: bool,
    ) -> "EncryptedSession":
        my_pub_bytes = my_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if hmac.compare_digest(my_pub_bytes, peer_pub_bytes):
            raise ValueError("Rejected reflected X25519 public key")

        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = bytearray(my_priv.exchange(peer_pub))
        try:
            transcript = (my_pub_bytes + peer_pub_bytes) if is_initiator else (peer_pub_bytes + my_pub_bytes)
            k_init = HKDF(
                hashes.SHA256(), 32, None, b"e2e-chat-init-to-resp:" + transcript
            ).derive(bytes(shared))
            k_resp = HKDF(
                hashes.SHA256(), 32, None, b"e2e-chat-resp-to-init:" + transcript
            ).derive(bytes(shared))
            return cls(k_init, k_resp) if is_initiator else cls(k_resp, k_init)
        finally:
            for i in range(len(shared)):
                shared[i] = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        if self.closed:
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
        if self.closed:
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
