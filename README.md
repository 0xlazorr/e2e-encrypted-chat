# e2e-encrypted-chat

End-to-end encrypted TCP chat using X25519, Ed25519 TOFU, HKDF, and ChaCha20-Poly1305.

## Architecture

Exchanges Ed25519-signed ephemeral X25519 public keys over length-prefixed TCP frames through a blind ciphertext relay, enforces Trust-On-First-Use peer identity pinning, derives directional keys via transcript-bound HKDF-SHA256, and encrypts messages with counter-nonced ChaCha20-Poly1305.

## Usage & Verification

```bash
pytest -q tests/test_e2e_chat.py
```
