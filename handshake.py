"""Authenticated X25519 + Ed25519 handshake with Trust-On-First-Use (TOFU) peer store."""

import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

HANDSHAKE_CONTEXT = b"E2E-CHAT-V1-HANDSHAKE"


class PeerIdentityChangedError(RuntimeError):
    """Loud MITM warning when a known peer presents a different Ed25519 identity key."""


def generate_identity_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def identity_pub_bytes(priv: ed25519.Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def build_signed_hello(
    ephemeral_pub: bytes,
    identity_priv: ed25519.Ed25519PrivateKey,
) -> bytes:
    """Wire hello: eph_pub(32B) || id_pub(32B) || ed25519_sig(64B) = 128 bytes."""
    if len(ephemeral_pub) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    id_pub = identity_pub_bytes(identity_priv)
    sig = identity_priv.sign(HANDSHAKE_CONTEXT + ephemeral_pub + id_pub)
    return ephemeral_pub + id_pub + sig


def verify_signed_hello(hello: bytes) -> tuple[bytes, bytes]:
    """Verify signed hello and return (peer_ephemeral_pub, peer_identity_pub)."""
    if len(hello) != 128:
        raise ValueError("Malformed handshake hello length")
    eph_pub = hello[:32]
    id_pub_raw = hello[32:64]
    sig = hello[64:]
    id_pub = ed25519.Ed25519PublicKey.from_public_bytes(id_pub_raw)
    id_pub.verify(sig, HANDSHAKE_CONTEXT + eph_pub + id_pub_raw)
    return eph_pub, id_pub_raw


class TOFUStore:
    """Remember peer Ed25519 public keys on first use; raise loudly if key ever changes."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.known: dict[str, str] = {}
        if self.path and self.path.exists():
            self.known = json.loads(self.path.read_text(encoding="utf-8"))

    def check_or_trust(self, peer_name: str, peer_id_pub: bytes) -> None:
        hex_key = peer_id_pub.hex()
        existing = self.known.get(peer_name)
        if existing is None:
            self.known[peer_name] = hex_key
            self._persist()
            return
        if not hmac.compare_digest(existing, hex_key):
            old_fp = hashlib.sha256(bytes.fromhex(existing)).hexdigest()[:16]
            new_fp = hashlib.sha256(peer_id_pub).hexdigest()[:16]
            raise PeerIdentityChangedError(
                f"WARNING: Identity key for '{peer_name}' changed ({old_fp} -> {new_fp})! Possible MITM."
            )

    def _persist(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".tofu_", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.known, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
