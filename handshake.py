"""Authenticated X25519 + Ed25519 handshake with Trust-On-First-Use (TOFU) peer store."""

import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

HANDSHAKE_CONTEXT = b"E2E-CHAT-V1-HANDSHAKE"
HELLO_ROLE_INIT = b"\x01"
HELLO_ROLE_RESP = b"\x00"
HELLO_LEN = 1 + 32 + 32 + 64  # role(1B) || eph_pub(32B) || id_pub(32B) || sig(64B)

_HEX_32B_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")


class PeerIdentityChangedError(RuntimeError):
    """Loud MITM warning when a known peer presents a different Ed25519 identity key."""


def generate_identity_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def identity_pub_bytes(priv: ed25519.Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def build_signed_hello(
    ephemeral_pub: bytes,
    identity_priv: ed25519.Ed25519PrivateKey,
    *,
    is_initiator: bool = True,
) -> bytes:
    """Wire hello: role(1B) || eph_pub(32B) || id_pub(32B) || ed25519_sig(64B) = 129 bytes."""
    if not isinstance(ephemeral_pub, (bytes, bytearray)) or len(ephemeral_pub) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    role = HELLO_ROLE_INIT if is_initiator else HELLO_ROLE_RESP
    eph = bytes(ephemeral_pub)
    id_pub = identity_pub_bytes(identity_priv)
    sig = identity_priv.sign(HANDSHAKE_CONTEXT + role + eph + id_pub)
    return role + eph + id_pub + sig


def verify_signed_hello(
    hello: bytes,
    *,
    expected_initiator: bool | None = None,
) -> tuple[bytes, bytes]:
    """Verify signed hello and return (peer_ephemeral_pub, peer_identity_pub)."""
    if not isinstance(hello, (bytes, bytearray)) or len(hello) != HELLO_LEN:
        raise ValueError("Malformed handshake hello length")
    raw = bytes(hello)
    role = raw[:1]
    if role not in (HELLO_ROLE_INIT, HELLO_ROLE_RESP):
        raise ValueError("Invalid handshake role byte")
    if expected_initiator is not None:
        want_role = HELLO_ROLE_INIT if expected_initiator else HELLO_ROLE_RESP
        if role != want_role:
            raise ValueError("Unexpected handshake peer role")
    eph_pub = raw[1:33]
    id_pub_raw = raw[33:65]
    sig = raw[65:]
    id_pub = ed25519.Ed25519PublicKey.from_public_bytes(id_pub_raw)
    id_pub.verify(sig, HANDSHAKE_CONTEXT + role + eph_pub + id_pub_raw)
    return eph_pub, id_pub_raw


class TOFUStore:
    """Thread-safe Trust-On-First-Use peer identity store with strict 32-byte hex key validation."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        self.known: dict[str, str] = {}
        if self.path and self.path.exists():
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("TOFU store file must contain a JSON object")
        validated: dict[str, str] = {}
        for name, hex_key in raw.items():
            if not isinstance(name, str) or not name:
                raise ValueError("TOFU store contains invalid peer name")
            if not isinstance(hex_key, str) or not _HEX_32B_RE.fullmatch(hex_key):
                raise ValueError(f"TOFU store contains invalid 32-byte hex key for {name!r}")
            validated[name] = hex_key.lower()
        self.known = validated

    def check_or_trust(self, peer_name: str, peer_id_pub: bytes) -> None:
        if not isinstance(peer_name, str) or not peer_name:
            raise ValueError("peer_name must be a non-empty string")
        if not isinstance(peer_id_pub, (bytes, bytearray)) or len(peer_id_pub) != 32:
            raise ValueError("Ed25519 public key must be exactly 32 bytes")
        pub_bytes = bytes(peer_id_pub)
        hex_key = pub_bytes.hex()
        with self._lock:
            existing = self.known.get(peer_name)
            if existing is None:
                self.known[peer_name] = hex_key
                self._persist()
                return
            if not hmac.compare_digest(existing, hex_key):
                old_fp = hashlib.sha256(bytes.fromhex(existing)).hexdigest()[:16]
                new_fp = hashlib.sha256(pub_bytes).hexdigest()[:16]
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
