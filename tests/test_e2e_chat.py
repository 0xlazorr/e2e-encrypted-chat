"""Tests for End-to-End Encrypted Chat."""

import socket
import struct
import sys
import threading
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from client import ChatPeer
from framing import MAX_FRAME_SIZE, recv_frame, send_frame
from handshake import PeerIdentityChangedError, TOFUStore, generate_identity_key, identity_pub_bytes
from server import BlindRelayServer
from session import EncryptedSession, compute_fingerprint, generate_ephemeral


def test_framing_1byte_60kb_and_oversize_rejection():
    s1, s2 = socket.socketpair()
    try:
        for payload in (b"x", b"B" * 61440):
            send_frame(s1, payload)
            assert recv_frame(s2) == payload

        # Huge 2 GiB length prefix rejected immediately without allocating 2 GiB
        s1.sendall(struct.pack(">I", MAX_FRAME_SIZE + 1))
        with pytest.raises(ValueError, match="Oversize"):
            recv_frame(s2)
    finally:
        s1.close()
        s2.close()


def test_relay_e2e_chat_server_sees_zero_plaintext_and_tofu_mitm(tmp_path: Path):
    relay = BlindRelayServer()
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

    fp_holder: list[str] = []
    t_bob = threading.Thread(target=lambda: fp_holder.append(bob.perform_handshake()), daemon=True)
    t_bob.start()
    fp_alice = alice.perform_handshake()
    t_bob.join(timeout=3)
    assert fp_alice == fp_holder[0]

    secret_msg = "Nuclear launch code: CORRECT-HORSE-BATTERY-STAPLE"
    alice.send_message(secret_msg)
    assert bob.recv_message() == secret_msg

    alice.close()
    bob.close()
    relay_thread.join(timeout=3)
    relay.close()

    # Relay wire log contains ciphertext bytes, NEVER readable plaintext
    assert len(relay.wire_log) > 128
    assert b"CORRECT-HORSE-BATTERY-STAPLE" not in relay.wire_log

    # TOFU MITM test: mallory impersonating 'bob' with a different Ed25519 key triggers loud error
    mallory_id = generate_identity_key()
    with pytest.raises(PeerIdentityChangedError, match="MITM"):
        alice_tofu.check_or_trust("bob", identity_pub_bytes(mallory_id))


def test_session_replay_reorder_tamper_and_reflection_rejected():
    a_priv, a_pub = generate_ephemeral()
    b_priv, b_pub = generate_ephemeral()

    # Reflection attack rejected
    with pytest.raises(ValueError, match="reflected"):
        EncryptedSession.from_x25519(a_priv, a_pub, is_initiator=True)

    assert compute_fingerprint(a_pub, b_pub) == compute_fingerprint(b_pub, a_pub)
    alice = EncryptedSession.from_x25519(a_priv, b_pub, is_initiator=True)
    bob = EncryptedSession.from_x25519(b_priv, a_pub, is_initiator=False)

    pkt0 = alice.encrypt(b"msg 0")
    pkt1 = alice.encrypt(b"msg 1")

    # Swapped order (delivering pkt1 before pkt0) rejected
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
