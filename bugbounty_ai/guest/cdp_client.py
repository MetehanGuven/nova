"""Shared standard-library CDP client; also deployed as a pinned guest artifact."""
from __future__ import annotations
import base64, json, os, socket, struct, threading, time, urllib.parse
from typing import Any

class SimpleCDPClient:
    """Minimal RFC 6455 WebSocket client for Chrome DevTools Protocol.

    Uses only Python standard library (`socket`, `struct`, `base64`, `json`).
    """

    def __init__(self, ws_url: str, on_close: Any | None = None) -> None:
        self.ws_url = ws_url
        self._on_close = on_close
        self._sock: socket.socket | None = None
        self._msg_id = 0
        self._send_lock = threading.RLock()
        self._handlers_lock = threading.Lock()
        self._cond = threading.Condition()
        self._pending: dict[int, dict] = {}
        self._event_handlers: dict[str, list] = {}
        self._closed = False
        self._reader_thread: threading.Thread | None = None

    def connect(self, timeout: float = 5.0) -> None:
        parsed = urllib.parse.urlsplit(self.ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(handshake.encode("utf-8"))

        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP WebSocket handshake failed: server closed connection")
            response += chunk

        status_line = response.split(b"\r\n")[0].decode("latin1", errors="replace")
        if "101" not in status_line:
            raise ConnectionError(f"CDP WebSocket handshake rejected: {status_line}")

        self._sock.settimeout(None)
        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._reader_thread.start()

    def on(self, event: str, callback) -> None:
        with self._handlers_lock:
            self._event_handlers.setdefault(event, []).append(callback)

    def send_command(self, method: str, params: dict | None = None, timeout: float = 10.0, session_id: str | None = None) -> dict:
        with self._send_lock:
            self._msg_id += 1
            cmd_id = self._msg_id
            payload = {"id": cmd_id, "method": method, "params": params or {}}
            if session_id:
                payload["sessionId"] = session_id
            data = json.dumps(payload).encode("utf-8")
            self._send_frame(0x1, data)

        deadline = time.monotonic() + timeout
        with self._cond:
            while cmd_id not in self._pending:
                if self._closed:
                    raise ConnectionError("CDP client closed while awaiting response")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"CDP command {method!r} timed out after {timeout}s")
                self._cond.wait(timeout=remaining)
            res = self._pending.pop(cmd_id)
            if "error" in res:
                raise RuntimeError(f"CDP command {method!r} error: {res['error']}")
            return res.get("result", {})

    def send_command_async(self, method: str, params: dict | None = None, session_id: str | None = None) -> None:
        """Send command fire-and-forget without blocking reader thread."""
        with self._send_lock:
            self._msg_id += 1
            cmd_id = self._msg_id
            payload = {"id": cmd_id, "method": method, "params": params or {}}
            if session_id:
                payload["sessionId"] = session_id
            data = json.dumps(payload).encode("utf-8")
            self._send_frame(0x1, data)

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        with self._send_lock:
            if self._closed or not self._sock:
                raise ConnectionError("CDP client is closed")

            b1 = 0x80 | (opcode & 0x0F)
            length = len(payload)
            mask_key = os.urandom(4)

            if length < 126:
                header = struct.pack("!BB", b1, 0x80 | length) + mask_key
            elif length < 65536:
                header = struct.pack("!BBH", b1, 0x80 | 126, length) + mask_key
            else:
                header = struct.pack("!BBQ", b1, 0x80 | 127, length) + mask_key

            masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            self._sock.sendall(header + masked)

    def _read_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("CDP socket closed")
            buf.extend(chunk)
        return bytes(buf)

    def _read_loop(self) -> None:
        try:
            while not self._closed and self._sock:
                header = self._read_exact(2)
                b1, b2 = struct.unpack("!BB", header)
                opcode = b1 & 0x0F
                has_mask = (b2 & 0x80) != 0
                payload_len = b2 & 0x7F

                if payload_len == 126:
                    payload_len = struct.unpack("!H", self._read_exact(2))[0]
                elif payload_len == 127:
                    payload_len = struct.unpack("!Q", self._read_exact(8))[0]

                if has_mask:
                    mask_key = self._read_exact(4)
                    raw = self._read_exact(payload_len)
                    payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(raw))
                else:
                    payload = self._read_exact(payload_len)

                if opcode == 0x1:  # text frame
                    msg = json.loads(payload.decode("utf-8"))
                    if "id" in msg:
                        with self._cond:
                            self._pending[msg["id"]] = msg
                            self._cond.notify_all()
                    elif "method" in msg:
                        method = msg["method"]
                        params = msg.get("params", {})
                        if "sessionId" in msg:
                            params["_sessionId"] = msg["sessionId"]
                        handlers = []
                        with self._handlers_lock:
                            handlers = list(self._event_handlers.get(method, []))
                        for h in handlers:
                            # Run handlers on worker threads to prevent deadlocking reader
                            threading.Thread(target=h, args=(params,), daemon=True).start()
                elif opcode == 0x8:  # close frame
                    break
                elif opcode == 0x9:  # ping
                    self._send_frame(0xA, payload)
        except Exception:
            pass
        finally:
            with self._cond:
                self._closed = True
                self._cond.notify_all()
            if self._on_close:
                try:
                    self._on_close()
                except Exception:
                    pass

    def close(self) -> None:
        sock = None
        with self._cond:
            if self._closed:
                return
            self._closed = True
            sock = self._sock
            self._sock = None
            self._cond.notify_all()

        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

        if self._on_close:
            try:
                self._on_close()
            except Exception:
                pass

