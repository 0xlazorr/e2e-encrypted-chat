"""Blind TCP frame relay server logging raw wire ciphertext bytes."""

import socket
import threading

from framing import recv_frame, send_frame


class BlindRelayServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(2)
        self.host, self.port = self.sock.getsockname()
        self.wire_log = bytearray()
        self._log_lock = threading.Lock()

    def _pipe(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                frame = recv_frame(src)
                with self._log_lock:
                    self.wire_log.extend(frame)
                send_frame(dst, frame)
        except (EOFError, OSError, ValueError):
            try:
                dst.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def serve_pair(self) -> None:
        c1, _ = self.sock.accept()
        c2, _ = self.sock.accept()
        t1 = threading.Thread(target=self._pipe, args=(c1, c2), daemon=True)
        t2 = threading.Thread(target=self._pipe, args=(c2, c1), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        c1.close()
        c2.close()

    def close(self) -> None:
        self.sock.close()
