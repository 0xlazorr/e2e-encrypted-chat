"""Blind TCP frame relay server with optional bounded wire ciphertext log and explicit FSM."""

import socket
import threading
from enum import Enum, auto

from framing import recv_frame, send_frame


class RelayState(Enum):
    LISTENING = auto()
    RELAYING = auto()
    CLOSED = auto()
    FAILED = auto()


RELAY_TRANSITIONS: dict[RelayState, frozenset[RelayState]] = {
    RelayState.LISTENING: frozenset({RelayState.RELAYING, RelayState.CLOSED, RelayState.FAILED}),
    RelayState.RELAYING: frozenset({RelayState.CLOSED, RelayState.FAILED}),
    RelayState.FAILED: frozenset({RelayState.CLOSED}),
    RelayState.CLOSED: frozenset({RelayState.CLOSED}),
}


class BlindRelayServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        max_wire_log_bytes: int = 65536,
        socket_timeout: float = 10.0,
    ) -> None:
        if max_wire_log_bytes < 0:
            raise ValueError("max_wire_log_bytes must be >= 0")
        if socket_timeout <= 0:
            raise ValueError("socket_timeout must be > 0")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.settimeout(socket_timeout)
        self.sock.bind((host, port))
        self.sock.listen(2)
        self.host, self.port = self.sock.getsockname()
        self.max_wire_log_bytes = max_wire_log_bytes
        self.socket_timeout = socket_timeout
        self.wire_log = bytearray()
        self._log_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self.state = RelayState.LISTENING

    def _transition(self, target: RelayState) -> None:
        with self._state_lock:
            if target not in RELAY_TRANSITIONS[self.state]:
                raise RuntimeError(f"Illegal Relay FSM transition: {self.state} -> {target}")
            self.state = target

    def _record_wire_bytes(self, frame: bytes) -> None:
        if self.max_wire_log_bytes <= 0:
            return
        with self._log_lock:
            remaining = self.max_wire_log_bytes - len(self.wire_log)
            if remaining > 0:
                self.wire_log.extend(frame[:remaining])

    def _pipe(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                frame = recv_frame(src)
                self._record_wire_bytes(frame)
                send_frame(dst, frame)
        except EOFError:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except (OSError, ValueError):
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def serve_pair(self) -> None:
        c1: socket.socket | None = None
        c2: socket.socket | None = None
        try:
            c1, _ = self.sock.accept()
            c1.settimeout(self.socket_timeout)
            c2, _ = self.sock.accept()
            c2.settimeout(self.socket_timeout)
            self._transition(RelayState.RELAYING)
            t1 = threading.Thread(target=self._pipe, args=(c1, c2), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(c2, c1), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception:
            with self._state_lock:
                if self.state in (RelayState.LISTENING, RelayState.RELAYING):
                    self.state = RelayState.FAILED
            raise
        finally:
            if c1 is not None:
                c1.close()
            if c2 is not None:
                c2.close()

    def close(self) -> None:
        with self._state_lock:
            self.state = RelayState.CLOSED
        try:
            self.sock.close()
        except OSError:
            pass
