"""Tests for End-to-End Encrypted Chat."""

import json
import socket
import struct
import sys
import threading
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from client import ChatPeer, PeerState
from framing import MAX_FRAME_SIZE, recv_frame, send_frame
from handshake import (
    PeerIdentityChangedError,
    TOFUStore,
    build_signed_hello,
    generate_identity_key,
    identity_pub_bytes,
    verify_signed_hello,
)
from server import BlindRelayServer, RelayState
from session import EncryptedSession, SessionState, compute_fingerprint, generate_ephemeral


def test_framing_1byte_60kb_and_oversize_rejection():
    s1, s2 = socket.socketpair()
    try:
        for payload in (b"x", b"B" * 61440):
            send_frame(s1, payload)
            assert recv_frame(s2) == payload

        # Oversize length prefix rejected immediately without allocating memory
        s1.sendall(struct.pack(">I", MAX_FRAME_SIZE + 1))
        with pytest.raises(ValueError, match="Oversize"):
            recv_frame(s2)
    finally:
        s1.close()
        s2.close()


def test_relay_bidirectional_e2e_chat_and_wire_log_bounds(tmp_path: Path):
    relay = BlindRelayServer(max_wire_log_bytes=256)
    assert relay.state is RelayState.LISTENING
    relay_thread = threading.Thread(target=relay.serve_pair, daemon=True)
    relay_thread.start()

    alice_id = generate_identity_key()
    bob_id = generate_identity_key()
    alice_tofu = TOFUStore(tmp_path / "alice_known.json")
    bob_tofu = TOFUStore(tmp_path / "bob_known.json")

    sa = socket.create_connection((relay.host, relay.port), timeout=3)
    sb = socket.create_connection((relay.host, relay.port), timeout=3)
    alice = ChatPeer(sa, alice_id, alice_tofu, peer_name="bob", is_initiator=True)
    bob = ChatPeer(sb, bob_id, bob_tofu, peer_name="alice", is_initiator=False)

    assert alice.state is PeerState.INIT
    fp_holder: list[str] = []
    t_bob = threading.Thread(target=lambda: fp_holder.append(bob.perform_handshake()), daemon=True)
    t_bob.start()
    fp_alice = alice.perform_handshake()
    t_bob.join(timeout=3)
    assert fp_alice == fp_holder[0]
    assert alice.state is PeerState.ESTABLISHED
    assert bob.state is PeerState.ESTABLISHED

    # Bidirectional encrypted exchange
    secret_a = "Nuclear launch code: CORRECT-HORSE-BATTERY-STAPLE"
    secret_b = "Roger that, confirming safe receipt over E2E channel."
    alice.send_message(secret_a)
    assert bob.recv_message() == secret_a
    bob.send_message(secret_b)
    assert alice.recv_message() == secret_b

    # Half-close test: Alice shuts down write side; Bob can still send final reply via SHUT_WR relay
    sa.shutdown(socket.SHUT_WR)
    bob.send_message("Final message after peer half-close")
    assert alice.recv_message() == "Final message after peer half-close"

    alice.close()
    bob.close()
    relay_thread.join(timeout=3)
    relay.close()
    assert relay.state is RelayState.CLOSED
    assert alice.state is PeerState.CLOSED

    # Wire log is bounded and never contains plaintext
    assert 128 < len(relay.wire_log) <= 256
    assert b"CORRECT-HORSE-BATTERY-STAPLE" not in relay.wire_log
    assert b"confirming safe receipt" not in relay.wire_log

    # Disabled wire_log records 0 bytes
    relay_nolog = BlindRelayServer(max_wire_log_bytes=0)
    t_nolog = threading.Thread(target=relay_nolog.serve_pair, daemon=True)
    t_nolog.start()
    c1 = socket.create_connection((relay_nolog.host, relay_nolog.port), timeout=3)
    c2 = socket.create_connection((relay_nolog.host, relay_nolog.port), timeout=3)
    send_frame(c1, b"opaque-ciphertext")
    assert recv_frame(c2) == b"opaque-ciphertext"
    c1.close()
    c2.close()
    t_nolog.join(timeout=3)
    relay_nolog.close()
    assert len(relay_nolog.wire_log) == 0


def test_uks_identity_misbinding_defense():
    """Unknown Key-Share (UKS): Mallory re-signs Alice's ephemeral key under Mallory's identity."""
    alice_id = generate_identity_key()
    bob_id = generate_identity_key()
    mallory_id = generate_identity_key()

    a_priv, a_pub = generate_ephemeral()
    b_priv, b_pub = generate_ephemeral()

    alice_hello = build_signed_hello(a_pub, alice_id, is_initiator=True)
    mallory_forged_init = build_signed_hello(a_pub, mallory_id, is_initiator=True)
    bob_hello = build_signed_hello(b_pub, bob_id, is_initiator=False)

    # Fingerprints MUST diverge when identity differs even with identical X25519 ephemerals
    fp_alice = compute_fingerprint(alice_hello, bob_hello)
    fp_bob_under_uks = compute_fingerprint(mallory_forged_init, bob_hello)
    assert fp_alice != fp_bob_under_uks

    # Derived HKDF session keys MUST diverge so Alice and Bob cannot decrypt each other
    alice_sess = EncryptedSession.from_x25519(
        a_priv, b_pub, is_initiator=True, init_hello=alice_hello, resp_hello=bob_hello
    )
    bob_sess = EncryptedSession.from_x25519(
        b_priv, a_pub, is_initiator=False, init_hello=mallory_forged_init, resp_hello=bob_hello
    )
    pkt = alice_sess.encrypt(b"authenticated payload")
    with pytest.raises(InvalidTag):
        bob_sess.decrypt(pkt)


def test_responder_verifies_before_replying_and_rejects_self_reflection(tmp_path: Path):
    alice_id = generate_identity_key()
    bob_id = generate_identity_key()
    mallory_id = generate_identity_key()

    # 1. Self-identity reflection rejected before responder replies
    s1, s2 = socket.socketpair()
    s1.settimeout(1.0)
    s2.settimeout(1.0)
    try:
        bob = ChatPeer(s2, bob_id, TOFUStore(), peer_name="alice", is_initiator=False)
        _, a_pub = generate_ephemeral()
        reflected_hello = build_signed_hello(a_pub, bob_id, is_initiator=True)
        send_frame(s1, reflected_hello)
        with pytest.raises(ValueError, match="self-identity reflection"):
            bob.perform_handshake()
        assert bob.state is PeerState.FAILED
        # Responder sent ZERO bytes before rejecting
        s2.close()
        assert s1.recv(16) == b""
    finally:
        s1.close()
        s2.close()

    # 2. Invalid signature rejected before responder replies
    s1, s2 = socket.socketpair()
    s1.settimeout(1.0)
    s2.settimeout(1.0)
    try:
        bob = ChatPeer(s2, bob_id, TOFUStore(), peer_name="alice", is_initiator=False)
        _, a_pub = generate_ephemeral()
        bad_hello = bytearray(build_signed_hello(a_pub, alice_id, is_initiator=True))
        bad_hello[-1] ^= 0x01
        send_frame(s1, bytes(bad_hello))
        with pytest.raises(InvalidSignature):
            bob.perform_handshake()
        assert bob.state is PeerState.FAILED
        s2.close()
        assert s1.recv(16) == b""
    finally:
        s1.close()
        s2.close()

    # 3. TOFU MITM rejected BEFORE responder replies
    tofu_path = tmp_path / "bob_tofu.json"
    bob_tofu = TOFUStore(tofu_path)
    bob_tofu.check_or_trust("alice", identity_pub_bytes(alice_id))
    # Reload from disk to test persistence
    reloaded_tofu = TOFUStore(tofu_path)

    s1, s2 = socket.socketpair()
    s1.settimeout(1.0)
    s2.settimeout(1.0)
    try:
        bob = ChatPeer(s2, bob_id, reloaded_tofu, peer_name="alice", is_initiator=False)
        _, m_pub = generate_ephemeral()
        mallory_hello = build_signed_hello(m_pub, mallory_id, is_initiator=True)
        send_frame(s1, mallory_hello)
        with pytest.raises(PeerIdentityChangedError, match="MITM"):
            bob.perform_handshake()
        assert bob.state is PeerState.FAILED
        s2.close()
        assert s1.recv(16) == b""
    finally:
        s1.close()
        s2.close()


def test_tofu_store_validation_and_reload(tmp_path: Path):
    alice_id = generate_identity_key()
    path = tmp_path / "known.json"
    store = TOFUStore(path)
    store.check_or_trust("alice", identity_pub_bytes(alice_id))

    reloaded = TOFUStore(path)
    reloaded.check_or_trust("alice", identity_pub_bytes(alice_id))

    with pytest.raises(ValueError, match="32 bytes"):
        store.check_or_trust("bad", b"short")

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text(json.dumps({"alice": "not-valid-hex"}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid 32-byte hex"):
        TOFUStore(corrupt)


def test_session_replay_reorder_tamper_truncated_and_closed_errors():
    alice_id = generate_identity_key()
    bob_id = generate_identity_key()
    a_priv, a_pub = generate_ephemeral()
    b_priv, b_pub = generate_ephemeral()
    init_hello = build_signed_hello(a_pub, alice_id, is_initiator=True)
    resp_hello = build_signed_hello(b_pub, bob_id, is_initiator=False)

    # Role verification in verify_signed_hello
    with pytest.raises(ValueError, match="role"):
        verify_signed_hello(init_hello, expected_initiator=False)

    # Reflection attack rejected
    with pytest.raises(ValueError, match="reflected"):
        EncryptedSession.from_x25519(
            a_priv, a_pub, is_initiator=True, init_hello=init_hello, resp_hello=resp_hello
        )

    alice = EncryptedSession.from_x25519(
        a_priv, b_pub, is_initiator=True, init_hello=init_hello, resp_hello=resp_hello
    )
    bob = EncryptedSession.from_x25519(
        b_priv, a_pub, is_initiator=False, init_hello=init_hello, resp_hello=resp_hello
    )
    assert alice.state is SessionState.ACTIVE

    pkt0 = alice.encrypt(b"msg 0")
    pkt1 = alice.encrypt(b"msg 1")

    # Truncated packet rejected
    with pytest.raises(ValueError, match="shorter than"):
        bob.decrypt(b"\x00" * 10)

    # Swapped order rejected
    with pytest.raises(ValueError, match="Replay or out-of-order"):
        bob.decrypt(pkt1)

    assert bob.decrypt(pkt0) == b"msg 0"

    # Replaying pkt0 rejected
    with pytest.raises(ValueError, match="Replay"):
        bob.decrypt(pkt0)

    # Flipped ciphertext bit rejected
    bad_pkt1 = bytearray(pkt1)
    bad_pkt1[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        bob.decrypt(bytes(bad_pkt1))

    # Closing zeroizes buffers, clears AEAD handles, and rejects further ops
    alice.close()
    assert alice.state is SessionState.CLOSED
    assert alice.closed is True
    assert alice.send_aead is None
    assert alice.recv_aead is None
    assert all(b == 0 for b in alice._send_key_buf)
    assert all(b == 0 for b in alice._recv_key_buf)
    with pytest.raises(RuntimeError, match="closed"):
        alice.encrypt(b"after close")
    with pytest.raises(RuntimeError, match="closed"):
        alice.decrypt(pkt0)
