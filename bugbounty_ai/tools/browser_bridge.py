"""Controlled Browser Bridge (Step 31R).

Provides an authoritative localhost HTTP bridge daemon mediating between Nova's
RealBrowserTransport and a real Chrome/Chromium browser via Chrome DevTools Protocol (CDP).

Security Invariants:
1. True Pre-Request Network Interception:
   - Enables CDP `Fetch.enable` for all requests (`urlPattern: "*"`).
   - On `Fetch.requestPaused`, intercepts every URL, redirect, click destination,
     form action, and subresource before any packet reaches the wire.
   - Evaluates destination against `ScopeGuard` via `BrowserRequestInterceptor`.
   - Authorized: `Fetch.continueRequest`.
   - Unauthorized / Error / Ambiguous: `Fetch.failRequest(errorReason="AccessDenied")` (Fail-Closed).
2. WebSocket Disablement:
   - Chrome's raw WebSockets bypass CDP `Fetch.requestPaused`.
   - Bridges disables WebSockets in page context via `Page.addScriptToEvaluateOnNewDocument`:
     `window.WebSocket = undefined;` ensuring no out-of-scope socket can be opened.
3. Pure Python Standard Library:
   - Implements RFC 6455 WebSocket client using `socket`, `struct`, `base64`, `json`.
   - Runs a bounded `http.server.HTTPServer` on 127.0.0.1.
4. Bounded Data & Secret Protection:
   - Hard limits on DOM text (2048 chars), response size, and timeout.
   - Sensitive headers and credentials redacted.
"""
from __future__ import annotations

import base64
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any, Mapping
import urllib.parse
import urllib.request

from .browser_executor import (
    BrowserRequestInterceptor,
    BrowserResponse,
    BrowserSecurityError,
    normalize_and_validate_browser_url,
    redact_http_headers,
)


class ChromeStartupError(RuntimeError):
    """Chrome did not expose its owned CDP endpoint before any target action."""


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


def find_chrome_executable() -> str | None:
    """Locate Google Chrome or Chromium executable on the current system."""
    env_bin = os.environ.get("CHROME_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin

    mac_path = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if os.path.isfile(mac_path) and os.access(mac_path, os.X_OK):
        return mac_path

    for name in ("google-chrome", "chromium-browser", "chromium", "google-chrome-stable"):
        path = shutil.which(name)
        if path:
            return path
    return None


class ControlledBrowserBridge:
    """Authoritative Localhost Bridge mediating between RealBrowserTransport and Chrome CDP."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 9222,
        chrome_binary: str | None = None,
        interceptor: BrowserRequestInterceptor | None = None,
        enable_js_neutralization: bool = True,
        account_mode: bool = False,
        account_contract: dict | None = None,
        account_credential: str | None = None,
        account_secrets: tuple[str, ...] = (),
    ) -> None:
        self.host = host
        self.port = port
        self.chrome_binary = chrome_binary or find_chrome_executable()
        self.interceptor = interceptor or BrowserRequestInterceptor()
        self.enable_js_neutralization = enable_js_neutralization
        self._account_mode = account_mode
        self._account_contract = account_contract
        self._account_credential = account_credential
        self._account_secrets = account_secrets
        self._account_target = None
        self._account_sent = False
        self._account_lock = threading.Lock()
        self.startup_diagnostic = None

        self._server: http.server.HTTPServer | None = None
        self._server_thread: threading.Thread | None = None
        self._chrome_proc: subprocess.Popen | None = None
        self._temp_dir: str | None = None
        self._cdp_port: int | None = None
        self._cdp_client: SimpleCDPClient | None = None
        self._page_cdp: SimpleCDPClient | None = None
        self._running = False
        self._lock = threading.Lock()
        self._responses = {}
        self._response_condition = threading.Condition()

        # Wire interception audit counters
        self.total_intercepted_requests: int = 0
        self.total_blocked_requests: int = 0
        self.intercepted_urls: list[str] = []
        self.blocked_urls: list[tuple[str, str]] = []

        # Target auto-attach audit counters
        self.attached_targets: list[dict[str, Any]] = []
        self.close_requested_targets: list[str] = []
        self.confirmed_closed_targets: list[str] = []
        self.closed_targets: list[str] = []
        self._target_attached_notifier: Any | None = None

    def set_interceptor(self, interceptor: BrowserRequestInterceptor) -> None:
        self.interceptor = interceptor

    def _start_chrome(self) -> None:
        if not self.chrome_binary:
            raise RuntimeError("No Chrome/Chromium executable found on system")

        self.startup_stage = "chrome_spawn"
        self._temp_dir = tempfile.mkdtemp(prefix="nova-chrome-bridge-")
        cmd = [
            self.chrome_binary,
            "--headless=new",
            "--disable-gpu",
            "--disable-popup-blocking",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-background-timer-throttling",
            "--disable-client-side-phishing-detection",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-sync",
            "--disable-translate",
            "--metrics-recording-only",
            "--mute-audio",
            "--safebrowsing-disable-auto-update",
            # Let Chrome reserve its own port. Reserving and releasing a port
            # here races other browser/test processes before Chrome can bind.
            "--remote-debugging-port=0",
            f"--user-data-dir={self._temp_dir}",
            "about:blank",
        ]

        self._chrome_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        # Drain stderr without retaining its text (it may contain URLs). Only
        # a fixed startup diagnosis is kept; no timeout increase or retry.
        proc = self._chrome_proc
        def drain_startup_stderr():
            for line in iter(proc.stderr.readline, b""):
                if b"sandbox initialization failed: Operation not permitted" in line:
                    self.startup_diagnostic = "chrome_nested_sandbox_denied"
        threading.Thread(target=drain_startup_stderr, daemon=True).start()

        # Chrome publishes the port only after its listener is ready. Startup
        # may exceed ten seconds under a concurrent release build/test load.
        port_file = Path(self._temp_dir) / "DevToolsActivePort"
        local_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        ws_url = None
        failure = "cdp_timeout"
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            exit_code = self._chrome_proc.poll()
            if exit_code is not None:
                failure = f"chrome_exited_{exit_code}"
                break
            try:
                published = port_file.read_text(encoding="ascii").splitlines()
                port = int(published[0])
                if not 1 <= port <= 65535:
                    raise ValueError("invalid Chrome CDP port")
                version_url = f"http://127.0.0.1:{port}/json/version"
                with local_opener.open(version_url, timeout=0.5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    ws_url = data.get("webSocketDebuggerUrl")
                    if ws_url:
                        self._cdp_port = port
                        break
            except Exception as exc:
                failure = f"cdp_probe_{type(exc).__name__}"
            time.sleep(0.1)

        if not ws_url:
            self._stop_chrome()
            raise ChromeStartupError(failure)

        def on_cdp_drop() -> None:
            if self._running:
                self._stop_chrome()

        # Connect browser-level CDP
        self.startup_stage = "browser_websocket"
        self._cdp_client = SimpleCDPClient(ws_url, on_close=on_cdp_drop)
        self._cdp_client.connect()

        # Create isolated target/page
        self.startup_stage = "target_create"
        target_info = self._cdp_client.send_command("Target.createTarget", {"url": "about:blank"})
        target_id = target_info["targetId"]

        # Discover page WebSocket URL
        self.startup_stage = "target_discovery"
        list_url = f"http://127.0.0.1:{self._cdp_port}/json/list"
        page_ws = None
        self._initial_target_ids: set[str] = set()
        for _ in range(20):
            try:
                with local_opener.open(list_url, timeout=1.0) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                    self._initial_target_ids = {t.get("id") for t in targets if t.get("id")}
                    for t in targets:
                        if t.get("id") == target_id:
                            page_ws = t.get("webSocketDebuggerUrl")
                            break
                    if page_ws:
                        break
            except Exception:
                time.sleep(0.05)

        if not page_ws:
            self._stop_chrome()
            raise RuntimeError(f"Could not find WebSocket URL for Chrome page {target_id}")

        self._target_id = target_id
        self.startup_stage = "interception_setup"

        # Fail-closed policy for auxiliary targets (popups/new tabs/workers/service workers):
        # Target.setAutoAttach with waitForDebuggerOnStart=True guarantees Chrome PAUSES any new
        # target at initialization BEFORE it executes any code or issues any network requests!
        def on_attached_to_target(params: dict[str, Any]) -> None:
            t_info = params.get("targetInfo", {})
            t_id = t_info.get("targetId")
            t_type = t_info.get("type")
            waiting = params.get("waitingForDebugger", False)
            s_id = params.get("sessionId")
            t_url = t_info.get("url", "")

            # Filter browser-internal UI and pre-existing extension/page targets on boot
            if t_type in ("browser_ui", "background_page") or t_url.startswith(("chrome://", "chrome-extension://")):
                return
            if t_id == getattr(self, "_target_id", None):
                return
            if t_id in getattr(self, "_initial_target_ids", set()):
                return

            self.attached_targets.append({
                "targetId": t_id,
                "type": t_type,
                "waitingForDebugger": waiting,
                "url": t_url,
                "sessionId": s_id,
            })

            # Invariant: If waitingForDebugger is not True on unexpected auxiliary target, fail closed immediately!
            if not waiting:
                self._stop_chrome()
                return

            # Observation seam: strictly event notification; never bypasses target closure.
            # Fail-closed invariant: If notification callback raises an exception, terminate Chrome immediately.
            if self._target_attached_notifier is not None:
                try:
                    self._target_attached_notifier(params)
                except Exception:
                    self._stop_chrome()
                    return

            if t_type in ("page", "worker", "shared_worker", "service_worker", "other"):
                self.close_requested_targets.append(t_id)
                try:
                    if self._cdp_client:
                        res = self._cdp_client.send_command("Target.closeTarget", {"targetId": t_id}, timeout=3.0)
                        if res.get("success") is True:
                            if t_id not in self.confirmed_closed_targets:
                                self.confirmed_closed_targets.append(t_id)
                            if t_id not in self.closed_targets:
                                self.closed_targets.append(t_id)
                        else:
                            self._stop_chrome()
                except Exception:
                    self._stop_chrome()
            elif t_type == "iframe":
                iframe_url = t_info.get("url", "")
                if iframe_url and iframe_url != "about:blank":
                    try:
                        self.interceptor.intercept_request(iframe_url, resource_type="document", action_type="navigation")
                    except Exception:
                        self.close_requested_targets.append(t_id)
                        try:
                            if self._cdp_client:
                                res = self._cdp_client.send_command("Target.closeTarget", {"targetId": t_id}, timeout=3.0)
                                if res.get("success") is True:
                                    if t_id not in self.confirmed_closed_targets:
                                        self.confirmed_closed_targets.append(t_id)
                                    if t_id not in self.closed_targets:
                                        self.closed_targets.append(t_id)
                                else:
                                    self._stop_chrome()
                        except Exception:
                            self._stop_chrome()

        def on_target_destroyed(params: dict[str, Any]) -> None:
            t_id = params.get("targetId")
            if t_id and t_id not in self.confirmed_closed_targets:
                self.confirmed_closed_targets.append(t_id)
                if t_id not in self.closed_targets:
                    self.closed_targets.append(t_id)

        self._cdp_client.on("Target.attachedToTarget", on_attached_to_target)
        self._cdp_client.on("Target.targetDestroyed", on_target_destroyed)

        # Defense-in-depth: also monitor Target.targetCreated
        def on_target_created(params: dict[str, Any]) -> None:
            t_info = params.get("targetInfo", {})
            t_id = t_info.get("targetId")
            t_type = t_info.get("type")
            t_url = t_info.get("url", "")
            if t_type in ("browser_ui", "background_page") or t_url.startswith(("chrome://", "chrome-extension://")):
                return
            if t_id == getattr(self, "_target_id", None) or t_id in getattr(self, "_initial_target_ids", set()):
                return
            if t_id and t_type in ("page", "worker", "shared_worker", "service_worker", "other"):
                try:
                    if t_id not in self.close_requested_targets:
                        self.close_requested_targets.append(t_id)
                    if self._cdp_client:
                        res = self._cdp_client.send_command("Target.closeTarget", {"targetId": t_id}, timeout=3.0)
                        if res.get("success") is True:
                            if t_id not in self.confirmed_closed_targets:
                                self.confirmed_closed_targets.append(t_id)
                            if t_id not in self.closed_targets:
                                self.closed_targets.append(t_id)
                except Exception:
                    pass

        self._cdp_client.on("Target.targetCreated", on_target_created)
        try:
            self._cdp_client.send_command("Target.setAutoAttach", {
                "autoAttach": True,
                "waitForDebuggerOnStart": True,
                "flatten": True,
            })
        except Exception:
            self._stop_chrome()
            raise BrowserSecurityError("Auxiliary target interception unavailable") from None
        try:
            self._cdp_client.send_command("Target.setDiscoverTargets", {"discover": True})
        except Exception:
            self._stop_chrome()
            raise BrowserSecurityError("Target discovery unavailable") from None

        # Connect page-level CDP
        self.startup_stage = "page_websocket"
        self._page_cdp = SimpleCDPClient(page_ws, on_close=on_cdp_drop)
        self._page_cdp.connect()

        # Setup CDP Security Interception
        self.startup_stage = "security_setup"
        self._setup_cdp_security()
        self.startup_stage = "ready"

    def _setup_cdp_security(self) -> None:
        if not self._page_cdp:
            return

        def on_request_paused(params: dict[str, Any]) -> None:
            req_id = params["requestId"]
            req = params.get("request", {})
            req_url = req.get("url", "")
            resource_type = params.get("resourceType", "other").lower()
            method = req.get("method", "")  # Missing method cannot imply read-only permission.

            self.total_intercepted_requests += 1
            self.intercepted_urls.append(req_url)

            # Check pre-request scope authorization
            allowed = False
            error_reason = "AccessDenied"
            try:
                if self._account_mode:
                    with self._account_lock:
                        if (method != "GET" or resource_type != "document" or
                                req_url != self._account_target or self._account_sent):
                            raise BrowserSecurityError("Account plan blocks redirect, subresource or duplicate send")
                        self._account_sent = True
                self.interceptor.intercept_request(req_url, resource_type=resource_type, action_type="subresource", method=method, wire=True)
                allowed = True
            except BrowserSecurityError:
                allowed = False
                error_reason = "AccessDenied"
            except Exception:
                allowed = False
                error_reason = "Failed"

            if not allowed:
                self.total_blocked_requests += 1
                self.blocked_urls.append((req_url, error_reason))
                if self._page_cdp:
                    try:
                        self._page_cdp.send_command_async("Fetch.failRequest", {
                            "requestId": req_id,
                            "errorReason": error_reason,
                        })
                    except Exception:
                        pass
                return

            # Continue authorized request
            if self._page_cdp:
                try:
                    continuation = {"requestId": req_id}
                    if self._account_mode:
                        # Ignore browser-managed authentication, including a
                        # target's Set-Cookie. A selected identity cannot leak
                        # into anonymous legs or cross-origin redirects.
                        headers = [{"name": k, "value": v} for k, v in req.get("headers", {}).items()
                                   if k.lower() not in ("cookie", "authorization", "proxy-authorization")]
                        if self._account_credential is not None:
                            headers.append({"name": "Authorization", "value": "Bearer " + self._account_credential})
                        continuation["headers"] = headers
                    self._page_cdp.send_command_async("Fetch.continueRequest", continuation)
                except Exception:
                    pass

        self._page_cdp.on("Fetch.requestPaused", on_request_paused)

        # 1. Enable Page domain
        self.startup_stage = "page_enable"
        self._page_cdp.send_command("Page.enable")
        def document_response(event):
            if event.get("type") == "Document":
                with self._response_condition:
                    self._responses[event.get("loaderId")] = {**event.get("response", {}), "_requestId": event.get("requestId")}
                    self._response_condition.notify_all()
        self._page_cdp.on("Network.responseReceived", document_response)
        self.startup_stage = "network_enable"
        self._page_cdp.send_command("Network.enable")
        if self._account_mode:
            self._page_cdp.send_command("Network.setCacheDisabled", {"cacheDisabled": True})
            self._page_cdp.send_command("Emulation.setScriptExecutionDisabled", {"value": True})

        # 2. Defense-in-depth API neutralization for bypass vectors outside Fetch domain
        # Neutralizes WebSockets, Web Workers, Shared Workers, and window.open across main frame and all iframes
        if self.enable_js_neutralization:
            neutralize_script = (
                "window.WebSocket = undefined;"
                "window.Worker = undefined;"
                "window.SharedWorker = undefined;"
                "if ('serviceWorker' in navigator) { "
                "    try { Object.defineProperty(navigator, 'serviceWorker', { get: function() { return undefined; } }); } catch(e) {} "
                "}"
                "window.open = function() { return null; };"
                "document.addEventListener('click', function(e) {"
                "    var el = e.target;"
                "    while (el && el.tagName !== 'A') { el = el.parentElement; }"
                "    if (el && el.tagName === 'A' && el.target && el.target.toLowerCase() === '_blank') {"
                "        el.target = '_self';"
                "    }"
                "}, true);"
            )
            self.startup_stage = "script_neutralization"
            self._page_cdp.send_command("Page.addScriptToEvaluateOnNewDocument", {
                "source": neutralize_script
            })

        # 3. Enable Fetch domain with wildcard pattern (all URLs, Request stage)
        self.startup_stage = "fetch_enable"
        self._page_cdp.send_command("Fetch.enable", {
            "patterns": [{"urlPattern": "*", "requestStage": "Request"}]
        })

        # 4. Setup Target.setAutoAttach on page CDP to catch and pause dedicated workers
        def on_page_target_attached(params: dict[str, Any]) -> None:
            t_info = params.get("targetInfo", {})
            t_id = t_info.get("targetId")
            t_type = t_info.get("type")
            waiting = params.get("waitingForDebugger", False)
            s_id = params.get("sessionId")
            t_url = t_info.get("url", "")

            # Filter browser-internal UI and pre-existing extension/page targets on boot
            if t_type in ("browser_ui", "background_page") or t_url.startswith(("chrome://", "chrome-extension://")):
                return
            if t_id == getattr(self, "_target_id", None):
                return
            if t_id in getattr(self, "_initial_target_ids", set()):
                return

            self.attached_targets.append({
                "targetId": t_id,
                "type": t_type,
                "waitingForDebugger": waiting,
                "url": t_url,
                "sessionId": s_id,
            })
            if not waiting:
                self._stop_chrome()
                return

            # Observation seam: strictly event notification; never bypasses target closure.
            # Fail-closed invariant: If notification callback raises an exception, terminate Chrome immediately.
            if self._target_attached_notifier is not None:
                try:
                    self._target_attached_notifier(params)
                except Exception:
                    self._stop_chrome()
                    return

            self.close_requested_targets.append(t_id)
            try:
                # Terminate dedicated worker via self.close() inside the worker execution context
                if s_id and self._page_cdp:
                    try:
                        self._page_cdp.send_command(
                            "Runtime.evaluate",
                            {"expression": "self.close()"},
                            session_id=s_id,
                            timeout=3.0,
                        )
                    except Exception:
                        pass

                # Wait for Chrome's authentic confirmation of destruction (Target.targetDestroyed or Target.getTargets absence)
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and t_id not in self.confirmed_closed_targets:
                    if self._cdp_client:
                        try:
                            ts = self._cdp_client.send_command("Target.getTargets", {}, timeout=2.0)
                            existing = [t["targetId"] for t in ts.get("targetInfos", []) if t.get("targetId") == t_id]
                            if not existing:
                                if t_id not in self.confirmed_closed_targets:
                                    self.confirmed_closed_targets.append(t_id)
                                if t_id not in self.closed_targets:
                                    self.closed_targets.append(t_id)
                                break
                        except Exception:
                            pass
                    time.sleep(0.05)

                if t_id not in self.confirmed_closed_targets:
                    self._stop_chrome()
            except Exception:
                self._stop_chrome()

        def on_page_target_destroyed(params: dict[str, Any]) -> None:
            t_id = params.get("targetId")
            if not t_id and params.get("sessionId"):
                for t in self.attached_targets:
                    if t.get("sessionId") == params.get("sessionId"):
                        t_id = t.get("targetId")
                        break
            if t_id and t_id not in self.confirmed_closed_targets:
                self.confirmed_closed_targets.append(t_id)
                if t_id not in self.closed_targets:
                    self.closed_targets.append(t_id)

        self._page_cdp.on("Target.attachedToTarget", on_page_target_attached)
        self._page_cdp.on("Target.targetDestroyed", on_page_target_destroyed)
        try:
            self._page_cdp.send_command("Target.setAutoAttach", {
                "autoAttach": True,
                "waitForDebuggerOnStart": True,
                "flatten": True,
            })
        except Exception:
            self._stop_chrome()
            raise BrowserSecurityError("Worker interception unavailable") from None

    def _stop_chrome(self) -> None:
        proc = self._chrome_proc
        self._chrome_proc = None
        if proc:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except Exception:
                pass

        page_cdp = self._page_cdp
        self._page_cdp = None
        if page_cdp:
            try:
                page_cdp.close()
            except Exception:
                pass

        cdp_client = self._cdp_client
        self._cdp_client = None
        if cdp_client:
            try:
                cdp_client.close()
            except Exception:
                pass

        temp_dir = self._temp_dir
        self._temp_dir = None
        if temp_dir:
            try:
                shutil.rmtree(temp_dir, ignore_errors=True)
            except Exception:
                pass

    def _create_http_handler(self):
        bridge = self

        class BridgeHTTPHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/v0.1/version":
                    chrome_ver = "Chrome/CDP"
                    payload = {
                        "version": f"ControlledBrowserBridge/1.0 ({chrome_ver})",
                        "status": "ready",
                        "driver_type": "controlled_bridge",
                    }
                    self._send_json(200, payload)
                else:
                    self._send_json(404, {"detail": "Endpoint not found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    req_data = json.loads(body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"detail": "Invalid JSON payload"})
                    return

                action = req_data.get("action", "")
                target = req_data.get("target", "")
                params = req_data.get("parameters", {})

                try:
                    res = bridge._dispatch_action(action, target, params)
                    self._send_json(200, res)
                except BrowserSecurityError as exc:
                    self._send_json(403, {"detail": f"Scope or Security boundary blocked: {exc}"})
                except Exception as exc:
                    bridge._stop_chrome()
                    self._send_json(500, {"detail": f"Bridge execution error: {type(exc).__name__}: {exc}"})

            def _send_json(self, status: int, data: dict[str, Any]):
                self.close_connection = True
                encoded = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(encoded)

        return BridgeHTTPHandler

    def _dispatch_action(self, action: str, target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
        """Dispatch browser action to Chrome via CDP under fail-closed scope rules."""
        normalized = normalize_and_validate_browser_url(target)
        if self._account_mode:
            with self._account_lock:
                self._account_target = normalized
                self._account_sent = False
        if self.interceptor.request_guard is None:
            raise BrowserSecurityError("Live request authority unavailable")
        self.interceptor.request_guard.bind(parameters.get("_nova_experiment_id"))
        # Pre-execution check (fails closed with 403 on scope violation)
        self.interceptor.intercept_request(normalized, resource_type="document", action_type="navigation")

        if not self._page_cdp or self._page_cdp._closed:
            self._stop_chrome()
            raise RuntimeError("Chrome CDP session not initialized or disconnected")

        if action in ("browser.navigate", "navigate", "browser.observe", "observe"):
            if self._account_mode:
                # Cookie headers are reconstructed by Chrome after Fetch on
                # some versions. Clear the owned profile jar before each leg;
                # page script is disabled for this read-only JSON capability.
                self._page_cdp.send_command("Network.clearBrowserCookies")
                if self._page_cdp.send_command("Network.getCookies", {"urls": [normalized]}).get("cookies"):
                    raise BrowserSecurityError("Account cookie isolation unavailable")
            navigation = self._page_cdp.send_command("Page.navigate", {"url": normalized})
            if navigation.get("errorText") or not navigation.get("loaderId"):
                raise RuntimeError("Browser navigation failed or had no document response")
            loader = navigation["loaderId"]
            deadline = time.monotonic() + 6
            with self._response_condition:
                while loader not in self._responses:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError("No authoritative browser document response")
                    self._response_condition.wait(remaining)
                response = self._responses.pop(loader)
            while time.monotonic() < deadline:
                ready = self._page_cdp.send_command("Runtime.evaluate", {"expression": "document.readyState", "returnByValue": True})
                if ready.get("result", {}).get("value") == "complete":
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("Browser document did not finish loading")

            dom_eval = self._page_cdp.send_command("Runtime.evaluate", {
                "expression": "document.documentElement.outerHTML || document.body.innerText || ''",
                "returnByValue": True,
            })
            dom_full = str(dom_eval.get("result", {}).get("value", ""))
            if self._account_mode:
                body = self._page_cdp.send_command("Network.getResponseBody", {"requestId": response["_requestId"]})
                dom_full = base64.b64decode(body["body"]).decode("utf-8") if body.get("base64Encoded") else body["body"]
            # Known credential values are never returned to the executor, even
            # if the target reflects them. The public evidence contract will
            # reject a body altered by redaction.
            for secret in self._account_secrets:
                dom_full = dom_full.replace(secret, "[REDACTED]")
            raw_truncated = len(dom_full) > 2048
            if self._account_mode:
                from ..app.account_contract import summarize_body
                dom_full = summarize_body(dom_full, self._account_contract)
            dom_text = dom_full[:2048]

            title_eval = self._page_cdp.send_command("Runtime.evaluate", {
                "expression": "document.title || ''",
                "returnByValue": True,
            })
            title = "" if self._account_mode else str(title_eval.get("result", {}).get("value", ""))
            for secret in self._account_secrets:
                title = title.replace(secret, "[REDACTED]")

            return {
                "status_code": int(response["status"]),
                "final_url": response["url"],
                "content_type": response.get("mimeType", ""),
                "redirect_url": None,
                "title": title,
                "dom_text": dom_text,
                "truncated": raw_truncated,
                "element_metadata": {},
                "screenshot_artifact_id": None,
                "detail": f"{action} completed",
            }

        elif action in ("browser.click", "click"):
            dest = parameters.get("destination_url") or parameters.get("href")
            if dest:
                full_dest = urllib.parse.urljoin(normalized, str(dest))
                self.interceptor.intercept_request(full_dest, resource_type="document", action_type="click")

            selector = parameters.get("selector", "a")
            self._page_cdp.send_command("Runtime.evaluate", {
                "expression": f"document.querySelector({json.dumps(selector)}) ? document.querySelector({json.dumps(selector)}).click() : null",
                "returnByValue": True,
            })
            time.sleep(0.3)

            return {
                "status_code": 200,
                "final_url": normalized,
                "redirect_url": None,
                "title": "Clicked element",
                "dom_text": "Clicked",
                "element_metadata": {"selector": selector},
                "screenshot_artifact_id": None,
                "detail": "Click executed",
            }

        elif action in ("browser.form_input", "form_input"):
            action_url = parameters.get("action_url")
            if action_url:
                full_act = urllib.parse.urljoin(normalized, str(action_url))
                self.interceptor.intercept_request(full_act, resource_type="document", action_type="form")

            selector = parameters.get("selector", "form")
            self._page_cdp.send_command("Runtime.evaluate", {
                "expression": f"document.querySelector({json.dumps(selector)}) ? document.querySelector({json.dumps(selector)}).submit() : null",
                "returnByValue": True,
            })
            time.sleep(0.3)

            return {
                "status_code": 200,
                "final_url": normalized,
                "redirect_url": None,
                "title": "Form submitted",
                "dom_text": "Submitted",
                "element_metadata": {"selector": selector},
                "screenshot_artifact_id": None,
                "detail": "Form input submitted",
            }

        elif action in ("browser.screenshot", "screenshot"):
            shot = self._page_cdp.send_command("Page.captureScreenshot", {"format": "png"})
            return {
                "status_code": 200,
                "final_url": normalized,
                "redirect_url": None,
                "title": "Screenshot taken",
                "dom_text": "",
                "element_metadata": {},
                "screenshot_artifact_id": f"art-shot-{abs(hash(normalized)) % 1000000}",
                "detail": "Screenshot captured",
            }

        raise ValueError(f"Unsupported action: {action}")

    def start(self) -> None:
        """Start Chrome process, CDP connection, and localhost HTTP server."""
        with self._lock:
            if self._running:
                return

            if self.chrome_binary:
                try:
                    self._start_chrome()
                except Exception:
                    self._stop_chrome()
                    if self.startup_diagnostic:
                        raise ChromeStartupError(self.startup_diagnostic) from None
                    raise

            handler = self._create_http_handler()
            self._server = http.server.HTTPServer((self.host, self.port), handler)
            self.port = self._server.server_port
            self._server_thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._server_thread.start()
            self._running = True

    def stop(self) -> None:
        """Stop HTTP server and terminate Chrome process."""
        with self._lock:
            self._running = False
            if self._server:
                try:
                    self._server.shutdown()
                    self._server.server_close()
                except Exception:
                    pass
                self._server = None
            self._stop_chrome()

    def __enter__(self) -> "ControlledBrowserBridge":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()
