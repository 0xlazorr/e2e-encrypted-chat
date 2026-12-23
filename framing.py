"""Length-prefixed TCP framing with strict maximum frame size enforcement."""

import socket
import struct

MAX_FRAME_SIZE = 1024 * 1024  # 1 MiB


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_SIZE:
        raise ValueError("Frame exceeds MAX_FRAME_SIZE")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise EOFError("Connection closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_FRAME_SIZE:
        raise ValueError(f"Oversize frame rejected: {length} > {MAX_FRAME_SIZE}")
    return recv_exact(sock, length)
