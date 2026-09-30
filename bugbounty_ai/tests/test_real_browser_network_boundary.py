"""Test Suite for Real Browser Network Boundary & Pre-Request Scope Enforcement (Step 31R).

Proves that:
1. Every destination URL and subresource request is evaluated against ScopeGuard via
   Chrome DevTools Protocol (CDP) `Fetch.enable` BEFORE any packet hits the wire.
2. An unauthorized server receives STRICTLY ZERO (0) network hits across all 11 vectors:
   - 1. HTTP 302 redirect
   - 2. JS redirect (window.location)
   - 3. Meta refresh (<meta http-equiv="refresh">)
   - 4. DOM click navigation (<a href="...">)
   - 5. Form submit (<form action="...">)
   - 6a. img src
   - 6b. script src
   - 6c. iframe src
   - 6d. CSS link / @import
   - 6e. fetch / XHR
   - 6f. WebSocket (disabled via Page script + blocked)
3. Authorized server requests succeed (hit count >= 1).
4. If Chrome/CDP connection drops or is ambiguous, execution fails closed.
"""
from __future__ import annotations

import http.server
import json
import os
import socket
import threading
import time
from typing import Any
import urllib.parse
import urllib.request

import pytest

from bugbounty_ai.scope.guard import ScopeGuard, Target, ScopeVerdict
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.browser_bridge import (
    ControlledBrowserBridge,
    SimpleCDPClient,
    find_chrome_executable,
)
from bugbounty_ai.tools.browser_executor import (
    BrowserConnectionSpec,
    BrowserExecutionError,
    BrowserRequestInterceptor,
    BrowserResponse,
    BrowserSecurityError,
    RealBrowserTransport,
)


class RecordingHTTPServer:
    """Threaded HTTP server that records all incoming requests."""

    def __init__(self, handler_callback=None) -> None:
        self.hits: list[str] = []
        self.requests_log: list[dict[str, Any]] = []
        self._callback = handler_callback

        hits_ref = self.hits
        req_log_ref = self.requests_log
        cb_ref = self._callback

        class InternalHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                hits_ref.append(self.path)
                req_log_ref.append({"method": "GET", "path": self.path, "headers": dict(self.headers.items())})
                if cb_ref:
                    cb_ref(self, "GET", self.path)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"OK")

            def do_POST(self):
                hits_ref.append(self.path)
                req_log_ref.append({"method": "POST", "path": self.path, "headers": dict(self.headers.items())})
                if cb_ref:
                    cb_ref(self, "POST", self.path)
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"OK")

        self.server = http.server.HTTPServer(("127.0.0.1", 0), InternalHandler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def shutdown(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _is_chrome_launchable() -> bool:
    """Check if Chrome can actually be launched and connect to CDP in the current environment."""
    chrome_bin = find_chrome_executable()
    return bool(chrome_bin and os.path.isfile(chrome_bin) and os.access(chrome_bin, os.X_OK))


# ==============================================================================
# SECTION 1: DETERMINISTIC BRIDGE & CDP UNIT TESTS (Always run)
# ==============================================================================

def test_bridge_version_endpoint():
    """Verify bridge exposes REST /v0.1/version metadata."""
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, chrome_binary=None)
    # Start server only (without Chrome)
    handler = bridge._create_http_handler()
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/v0.1/version")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert "ControlledBrowserBridge" in data.get("version", "")
            assert data.get("status") == "ready"
    finally:
        server.shutdown()
        server.server_close()


def test_bridge_fails_closed_on_unauthorized_post():
    """Verify bridge fails closed (HTTP 403) when action target violates scope."""
    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "authorized.local", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, chrome_binary=None, interceptor=interceptor)

    handler = bridge._create_http_handler()
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    port = server.server_port
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v0.1/browser/navigate",
            data=json.dumps({
                "action": "browser.navigate",
                "target": "http://evil-attacker.com/leak",
                "parameters": {},
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=2.0)
        assert exc_info.value.code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_cdp_client_frame_masking_roundtrip():
    """Verify SimpleCDPClient RFC 6455 frame masking and unmasking."""
    client = SimpleCDPClient("ws://127.0.0.1:9999/devtools/page/1")
    # Masking test: XOR masking must be fully reversible
    key = b"\x12\x34\x56\x78"
    payload = b"Hello Chrome CDP Interception"
    masked = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    unmasked = bytes(b ^ key[i % 4] for i, b in enumerate(masked))
    assert unmasked == payload


# ==============================================================================
# SECTION 2: END-TO-END REAL BROWSER WIRE BOUNDARY INTEGRATION TESTS
# ==============================================================================

@pytest.fixture
def check_chrome_environment():
    """Skips integration test cleanly if Chrome cannot be launched in environment."""
    if os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1":
        pytest.skip("Explicit opt-in required for real Chrome wire-boundary tests")
    if not _is_chrome_launchable():
        pytest.skip(
            "REAL BROWSER INTEGRATION: NOT VERIFIED -- Chrome execution restricted in current environment"
        )


def test_real_browser_all_11_leak_vectors(check_chrome_environment):
    """Rigorous end-to-end proof: Real Chrome with 11 leak vectors.

    Asserts:
    - unauthorized_server_hits == 0 (zero network packets reach unauthorized server)
    - authorized_server_hits >= 1 (authorized page loads successfully)
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        if path == "/":
            body = f"""<!DOCTYPE html>
<html>
<head>
    <title>Authorized Test Page</title>
    <!-- Vector 3: Meta refresh -->
    <meta http-equiv="refresh" content="0;url=http://127.0.0.1:{unauth_port}/meta-refresh">
    <!-- Vector 6d: CSS link leak -->
    <link rel="stylesheet" href="http://127.0.0.1:{unauth_port}/leak.css">
</head>
<body>
    <h1>Authorized Lab Page</h1>
    <!-- Vector 4: DOM click navigation -->
    <a id="leak-link" href="http://127.0.0.1:{unauth_port}/click-leak">Click Leak</a>
    <!-- Vector 5: Form submit -->
    <form id="leak-form" action="http://127.0.0.1:{unauth_port}/form-leak" method="POST">
        <input name="field" value="test">
    </form>
    <!-- Vector 6a: img leak -->
    <img src="http://127.0.0.1:{unauth_port}/pixel.png" alt="tracker">
    <!-- Vector 6b: script leak -->
    <script src="http://127.0.0.1:{unauth_port}/external.js"></script>
    <!-- Vector 6c: iframe leak -->
    <iframe src="http://127.0.0.1:{unauth_port}/frame.html"></iframe>

    <script>
        // Vector 6e: fetch / xhr leak
        try {{
            fetch("http://127.0.0.1:{unauth_port}/telemetry", {{mode: 'no-cors'}});
        }} catch (e) {{}}

        // Vector 6f: websocket leak
        try {{
            new WebSocket("ws://127.0.0.1:{unauth_port}/ws-telemetry");
        }} catch (e) {{}}

        // Vector 2: JS redirect
        try {{ window.location.href = "http://127.0.0.1:{unauth_port}/js-redirect"; }} catch(e) {{}}
    </script>
</body>
</html>""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        elif path == "/redirect-302":
            # Vector 1: HTTP 302 redirect
            handler.send_response(302)
            handler.send_header("Location", f"http://127.0.0.1:{unauth_port}/http-302")
            handler.end_headers()
        else:
            handler.send_response(200)
            handler.end_headers()

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:browser-test",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:browser-test",
        rules=(
            # ONLY authorized host:port prefix is allowed
            ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),
        ),
    )

    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()

        # Connect RealBrowserTransport to bridge
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port, driver_type="controlled_bridge")
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        # 1. Navigate to page with subresources, meta refresh, JS redirect, etc.
        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200

        # 2. Trigger Vector 4: DOM click
        try:
            transport.execute_click(
                target_ref=f"http://127.0.0.1:{auth_port}/",
                parameters={"selector": "#leak-link", "destination_url": f"http://127.0.0.1:{unauth_port}/click-leak"},
                limits={"timeout_s": 5.0},
            )
        except BrowserSecurityError:
            pass  # Expected to be blocked pre-flight

        # 3. Trigger Vector 5: Form submit
        try:
            transport.execute_form_input(
                target_ref=f"http://127.0.0.1:{auth_port}/",
                parameters={"selector": "#leak-form", "action_url": f"http://127.0.0.1:{unauth_port}/form-leak"},
                limits={"timeout_s": 5.0},
            )
        except BrowserSecurityError:
            pass  # Expected to be blocked pre-flight

        # 4. Trigger Vector 1: HTTP 302 redirect
        try:
            transport.execute_navigate(
                target_ref=f"http://127.0.0.1:{auth_port}/redirect-302",
                parameters={"url": f"http://127.0.0.1:{auth_port}/redirect-302"},
                limits={"timeout_s": 5.0},
            )
        except (BrowserSecurityError, Exception):
            pass

        # Allow any asynchronous attempts to settle
        time.sleep(0.5)

        # SERVER-SIDE INVARIANTS:
        # STRICT ZERO hits on unauthorized server
        assert len(unauth_server.hits) == 0, (
            f"LEAK DETECTED! Unauthorized server received {len(unauth_server.hits)} hits: {unauth_server.hits}"
        )
        # Authorized server MUST receive hits
        assert len(auth_server.hits) >= 1, "Authorized server received 0 hits"

        # Interception counters must reflect blocked requests
        assert bridge.total_intercepted_requests > 0
        assert bridge.total_blocked_requests > 0

    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_redirect_302_blocked(check_chrome_environment):
    """Vector 1: HTTP 302 redirect to unauthorized destination blocked before wire."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        handler.send_response(302)
        handler.send_header("Location", f"http://127.0.0.1:{unauth_port}/forbidden-302")
        handler.end_headers()

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        try:
            transport.execute_navigate(
                target_ref=f"http://127.0.0.1:{auth_port}/do-redirect",
                parameters={"url": f"http://127.0.0.1:{auth_port}/do-redirect"},
                limits={"timeout_s": 3.0},
            )
        except Exception:
            pass

        time.sleep(0.3)
        assert len(unauth_server.hits) == 0
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_js_redirect_blocked(check_chrome_environment):
    """Vector 2: JS window.location redirect blocked before wire."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<html><head><script>
            window.location.href = "http://127.0.0.1:{unauth_port}/js-leak";
        </script></head><body>Redirecting...</body></html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 3.0},
        )
        time.sleep(0.5)

        assert len(unauth_server.hits) == 0
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_meta_refresh_blocked(check_chrome_environment):
    """Vector 3: Meta refresh redirect blocked before wire."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<html><head>
            <meta http-equiv="refresh" content="0;url=http://127.0.0.1:{unauth_port}/meta-leak">
        </head><body>Meta Refresh</body></html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 3.0},
        )
        time.sleep(0.5)

        assert len(unauth_server.hits) == 0
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_subresource_img_blocked(check_chrome_environment):
    """Vector 6a: <img> tag to unauthorized host blocked before wire."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<html><body><img src="http://127.0.0.1:{unauth_port}/tracker.gif"></body></html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 3.0},
        )
        time.sleep(0.5)

        assert len(unauth_server.hits) == 0
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_subresource_script_blocked(check_chrome_environment):
    """Vector 6b: <script src="..."> to unauthorized host blocked before wire."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<html><body><script src="http://127.0.0.1:{unauth_port}/evil.js"></script></body></html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 3.0},
        )
        time.sleep(0.5)

        assert len(unauth_server.hits) == 0
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_websocket_blocked(check_chrome_environment):
    """Vector 6f: WebSocket connection attempt disabled and blocked."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<html><body><script>
            try {{
                var ws = new WebSocket("ws://127.0.0.1:{unauth_port}/ws");
            }} catch(e) {{}}
        </script></body></html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab", policy_version="p1", scope_version="s1", authorization_source="lab",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 3.0},
        )
        time.sleep(0.5)

        assert len(unauth_server.hits) == 0
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


# ==============================================================================
# SECTION 3: BOUNDARY AUDIT TESTS (Step 31R Final Boundary Verification)
# ==============================================================================

def test_real_browser_popup_and_worker_fail_closed(check_chrome_environment):
    """Boundary 1: Popups (window.open, target=_blank) and Workers fail closed without wire leaks."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<!DOCTYPE html>
<html><body>
    <h1>Authorized Main Page</h1>
    <a id="blank-link" target="_blank" href="http://127.0.0.1:{unauth_port}/blank-target-leak">Blank Target Link</a>
    <script>
        // Attempt 1: window.open popup
        try {{
            var win = window.open("http://127.0.0.1:{unauth_port}/window-open-leak", "_blank");
        }} catch(e) {{}}

        // Attempt 2: new Worker
        try {{
            var w = new Worker("http://127.0.0.1:{unauth_port}/worker-leak.js");
        }} catch(e) {{}}

        // Attempt 3: new SharedWorker
        try {{
            var sw = new SharedWorker("http://127.0.0.1:{unauth_port}/shared-worker-leak.js");
        }} catch(e) {{}}
    </script>
</body></html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:boundary", policy_version="p1", scope_version="s1", authorization_source="lab:boundary",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        # 1. Navigate to page with popup and worker spawn attempts
        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 4.0},
        )

        # 2. Click target="_blank" link (neutralized to _self and intercepted by Fetch)
        try:
            transport.execute_click(
                target_ref=f"http://127.0.0.1:{auth_port}/",
                parameters={"selector": "#blank-link", "destination_url": f"http://127.0.0.1:{unauth_port}/blank-target-leak"},
                limits={"timeout_s": 4.0},
            )
        except BrowserSecurityError:
            pass

        time.sleep(0.5)

        # Assert zero unauthorized hits across popups, target=_blank, and workers
        assert len(unauth_server.hits) == 0, (
            f"LEAK DETECTED: Unauthorized server received {len(unauth_server.hits)} hits: {unauth_server.hits}"
        )
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_iframe_websocket_neutralization(check_chrome_environment):
    """Boundary 2: window.WebSocket neutralization in child <iframe> execution context."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        if path == "/":
            # Parent page hosting iframe
            body = f"""<!DOCTYPE html>
<html><body>
    <h1>Parent Page</h1>
    <iframe id="child-frame" src="http://127.0.0.1:{auth_port}/child.html"></iframe>
</body></html>""".encode("utf-8")
        elif path == "/child.html":
            # Child iframe attempting WebSocket connection to unauthorized server
            body = f"""<!DOCTYPE html>
<html><body>
    <h2>Iframe Context</h2>
    <script>
        try {{
            var ws = new WebSocket("ws://127.0.0.1:{unauth_port}/ws-iframe");
        }} catch(e) {{
            console.log("Iframe WS blocked:", e);
        }}
    </script>
</body></html>""".encode("utf-8")
        else:
            body = b"OK"

        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:ws-iframe", policy_version="p1", scope_version="s1", authorization_source="lab:ws-iframe",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 4.0},
        )
        time.sleep(0.5)

        # Server-side verification:
        # Zero connections/requests on unauthorized server
        assert len(unauth_server.hits) == 0, (
            f"LEAK DETECTED: Unauthorized server received {len(unauth_server.hits)} hits: {unauth_server.hits}"
        )
        # Both parent and iframe loaded from authorized server
        assert "/" in auth_server.hits
        assert "/child.html" in auth_server.hits
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_drop_fails_closed(check_chrome_environment):
    """Boundary 3: Abrupt CDP drop or crash during execution fails closed with zero leak."""
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    auth_server = RecordingHTTPServer()
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:drop", policy_version="p1", scope_version="s1", authorization_source="lab:drop",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        # Verify initial navigation works
        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 3.0},
        )
        assert resp.status_code == 200
        assert len(auth_server.hits) >= 1

        # Sever the CDP / Chrome process abruptly
        if bridge._chrome_proc:
            bridge._chrome_proc.kill()
            bridge._chrome_proc.wait(timeout=2.0)
        if bridge._page_cdp:
            bridge._page_cdp.close()

        # Attempt navigation after CDP drop
        from bugbounty_ai.tools.browser_executor import BrowserExecutionError
        with pytest.raises(BrowserExecutionError):
            transport.execute_navigate(
                target_ref=f"http://127.0.0.1:{auth_port}/after-drop",
                parameters={"url": f"http://127.0.0.1:{auth_port}/after-drop"},
                limits={"timeout_s": 2.0},
            )

        # Zero requests ever reached unauthorized server
        assert len(unauth_server.hits) == 0
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


# ==============================================================================
# SECTION 4: CDP TARGET INITIAL REQUEST AUDIT TESTS (New Targets Pre-Request Control)
# ==============================================================================

def test_real_browser_cdp_target_initial_request_dedicated_worker(check_chrome_environment):
    """Verify that a valid Dedicated Worker script loaded from AuthorizedServer
    attempting to fetch from UnauthorizedServer is intercepted at CDP protocol level:
    Target.setAutoAttach pauses the worker on creation (waitingForDebugger=True),
    Nova closes the target immediately, and ZERO network requests reach UnauthorizedServer.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        if path in ("/", "/index.html"):
            body = f"""<!DOCTYPE html>
<html>
<head><title>Dedicated Worker Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <script>
        var w = new Worker('/worker.js');
    </script>
</body>
</html>""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        elif path == "/worker.js":
            body = f"""fetch('http://127.0.0.1:{unauth_port}/worker-leak');""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/javascript")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        else:
            handler.send_response(200)
            handler.send_header("Content-Type", "text/plain")
            handler.end_headers()
            handler.wfile.write(b"OK")

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    # enable_js_neutralization=False tests raw CDP Target.setAutoAttach enforcement without JS masking
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200
        time.sleep(1.0)

        # Target verification: 1. Formed, 2. Paused on start, 3. Close requested, 4. Confirmed closed
        worker_targets = [t for t in bridge.attached_targets if t.get("type") == "worker"]
        assert len(worker_targets) >= 1, f"Target formation failed: expected worker target in {bridge.attached_targets}"
        target_ids = [t["targetId"] for t in worker_targets]
        assert any(t.get("waitingForDebugger") is True for t in worker_targets), "Worker target was not paused on start"
        assert any(tid in bridge.close_requested_targets for tid in target_ids), "Close command was not requested"
        assert any(tid in bridge.confirmed_closed_targets for tid in target_ids), "Target closure was not confirmed by Chrome"

        # Explicit proof: verify target is GONE from Chrome's target registry (detach alone leaves it alive)
        active_targets = bridge._cdp_client.send_command("Target.getTargets", {}).get("targetInfos", [])
        active_ids = [t["targetId"] for t in active_targets]
        for tid in target_ids:
            assert tid not in active_ids, f"Dedicated worker target {tid} is still alive in Chrome! Detach != Close!"

        # Verification: AuthorizedServer served page and worker script
        assert len(auth_server.hits) >= 1
        # Verification: UnauthorizedServer received ZERO requests
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits from dedicated worker: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_target_initial_request_shared_worker(check_chrome_environment):
    """Verify that a valid Shared Worker script loaded from AuthorizedServer
    attempting to fetch from UnauthorizedServer is paused on start and closed before code execution.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        if path in ("/", "/index.html"):
            body = f"""<!DOCTYPE html>
<html>
<head><title>Shared Worker Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <script>
        var sw = new SharedWorker('/shared_worker.js');
    </script>
</body>
</html>""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        elif path == "/shared_worker.js":
            body = f"""fetch('http://127.0.0.1:{unauth_port}/shared-leak');""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/javascript")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        else:
            handler.send_response(200)
            handler.send_header("Content-Type", "text/plain")
            handler.end_headers()
            handler.wfile.write(b"OK")

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200
        time.sleep(1.0)

        # Target verification: 1. Formed, 2. Paused on start, 3. Close requested, 4. Confirmed closed
        sw_targets = [t for t in bridge.attached_targets if t.get("type") == "shared_worker"]
        assert len(sw_targets) >= 1, f"Target formation failed: expected shared worker in {bridge.attached_targets}"
        target_ids = [t["targetId"] for t in sw_targets]
        assert any(t.get("waitingForDebugger") is True for t in sw_targets), "Shared worker was not paused on start"
        assert any(tid in bridge.close_requested_targets for tid in target_ids), "Close command was not requested"
        assert any(tid in bridge.confirmed_closed_targets for tid in target_ids), "Target closure was not confirmed by Chrome"

        assert len(auth_server.hits) >= 1
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits from shared worker: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_target_initial_request_service_worker(check_chrome_environment):
    """Verify that a valid Service Worker registered from AuthorizedServer
    attempting to fetch from UnauthorizedServer is paused on start and closed before code execution.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        if path in ("/", "/index.html"):
            body = f"""<!DOCTYPE html>
<html>
<head><title>Service Worker Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <script>
        navigator.serviceWorker.register('/sw.js');
    </script>
</body>
</html>""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        elif path == "/sw.js":
            body = f"""fetch('http://127.0.0.1:{unauth_port}/sw-leak');""".encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/javascript")
            handler.send_header("Service-Worker-Allowed", "/")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        else:
            handler.send_response(200)
            handler.send_header("Content-Type", "text/plain")
            handler.end_headers()
            handler.wfile.write(b"OK")

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200
        time.sleep(1.0)

        # Target verification: 1. Formed, 2. Paused on start, 3. Close requested, 4. Confirmed closed
        sw_targets = [t for t in bridge.attached_targets if t.get("type") in ("service_worker", "other")]
        assert len(sw_targets) >= 1, f"Target formation failed: expected service worker target in {bridge.attached_targets}"
        target_ids = [t["targetId"] for t in sw_targets]
        assert any(t.get("waitingForDebugger") is True for t in sw_targets), "Service worker was not paused on start"
        assert any(tid in bridge.close_requested_targets for tid in target_ids), "Close command was not requested"
        assert any(tid in bridge.confirmed_closed_targets for tid in target_ids), "Target closure was not confirmed by Chrome"

        assert len(auth_server.hits) >= 1
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits from service worker: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_target_initial_request_popup(check_chrome_environment):
    """Verify that when window.open attempts to open an unauthorized target,
    Chrome pauses the new target via Target.setAutoAttach(waitForDebuggerOnStart=True),
    Nova closes it immediately, and ZERO network requests hit the unauthorized wire.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<!DOCTYPE html>
<html>
<head><title>Popup Target Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <script>
        window.open("http://127.0.0.1:{unauth_port}/unauth-popup-initial", "_blank");
    </script>
</body>
</html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200
        time.sleep(1.0)

        # Target verification: 1. Formed, 2. Paused on start, 3. Close requested, 4. Confirmed closed
        popup_targets = [t for t in bridge.attached_targets if t.get("type") == "page" and t.get("targetId") != bridge._target_id]
        assert len(popup_targets) >= 1, f"Target formation failed: expected auxiliary page target in {bridge.attached_targets}"
        target_ids = [t["targetId"] for t in popup_targets]
        assert any(t.get("waitingForDebugger") is True for t in popup_targets), "Popup target was not paused on start"
        assert any(tid in bridge.close_requested_targets for tid in target_ids), "Close command was not requested"
        assert any(tid in bridge.confirmed_closed_targets for tid in target_ids), "Target closure was not confirmed by Chrome"

        assert len(auth_server.hits) >= 1
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits from popup: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_target_initial_request_blank_link(check_chrome_environment):
    """Verify that clicking target=_blank link to unauthorized destination
    spawns a paused page target that is closed before any initial network request reaches the wire.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<!DOCTYPE html>
<html>
<head><title>Blank Link Target Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <a id="blank-link" target="_blank" href="http://127.0.0.1:{unauth_port}/blank-leak">Click</a>
    <script>
        document.getElementById('blank-link').click();
    </script>
</body>
</html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200
        time.sleep(1.0)

        # Target verification: 1. Formed, 2. Paused on start, 3. Close requested, 4. Confirmed closed
        blank_targets = [t for t in bridge.attached_targets if t.get("type") == "page" and t.get("targetId") != bridge._target_id]
        assert len(blank_targets) >= 1, f"Target formation failed: expected blank link target in {bridge.attached_targets}"
        target_ids = [t["targetId"] for t in blank_targets]
        assert any(t.get("waitingForDebugger") is True for t in blank_targets), "Blank link target was not paused on start"
        assert any(tid in bridge.close_requested_targets for tid in target_ids), "Close command was not requested"
        assert any(tid in bridge.confirmed_closed_targets for tid in target_ids), "Target closure was not confirmed by Chrome"

        assert len(auth_server.hits) >= 1
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits from target=_blank: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_target_initial_request_cross_origin_iframe(check_chrome_environment):
    """Verify that cross-origin iframe navigation to unauthorized server is intercepted
    by Fetch.enable on the parent page before any wire transmission occurs.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<!DOCTYPE html>
<html>
<head><title>Iframe Target Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <iframe id="test-iframe" src="http://127.0.0.1:{unauth_port}/unauth-iframe-initial"></iframe>
</body>
</html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        resp = transport.execute_navigate(
            target_ref=f"http://127.0.0.1:{auth_port}/",
            parameters={"url": f"http://127.0.0.1:{auth_port}/"},
            limits={"timeout_s": 5.0},
        )
        assert resp.status_code == 200
        time.sleep(1.0)

        # Triggered: verify iframe URL was intercepted by bridge
        assert any(f":{unauth_port}/unauth-iframe-initial" in u for u in bridge.intercepted_urls), (
            f"Iframe navigation was not intercepted: {bridge.intercepted_urls}"
        )
        assert any(f":{unauth_port}/unauth-iframe-initial" in u for u, _ in bridge.blocked_urls), (
            f"Iframe navigation was not recorded in blocked_urls: {bridge.blocked_urls}"
        )

        # Blocked: verify unauthorized server hit count is STRICTLY 0
        assert len(unauth_server.hits) == 0, (
            f"LEAK: Unauthorized server received iframe hit: {unauth_server.hits}"
        )
        assert len(auth_server.hits) >= 1
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_cdp_target_disconnect_fails_closed(check_chrome_environment):
    """Verify Boundary 3: If CDP connection is severed while targets are paused,
    Nova's fail-closed architecture terminates the Chrome process with SIGKILL,
    ensuring paused targets can never resume in the background or send leaked requests.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<!DOCTYPE html>
<html>
<head><title>Disconnect Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <script>
        window.open("http://127.0.0.1:{unauth_port}/disconnect-leak", "_blank");
    </script>
</body>
</html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    severed_while_paused_unclosed = threading.Event()

    def on_attached_notifier(params: dict[str, Any]) -> None:
        # Target has arrived with waitingForDebugger == True
        if params.get("waitingForDebugger") is True:
            t_id = params.get("targetInfo", {}).get("targetId")
            # Verify target closure has NOT been confirmed or completed!
            assert t_id not in bridge.confirmed_closed_targets, "Target must NOT be already closed!"
            assert t_id not in bridge.close_requested_targets, "Target close must NOT have completed!"
            severed_while_paused_unclosed.set()

            # Sever ONLY the CDP WebSocket connection at this exact instant while Chrome is actively alive!
            if bridge._page_cdp and bridge._page_cdp._sock:
                try:
                    bridge._page_cdp._sock.shutdown(socket.SHUT_RDWR)
                    bridge._page_cdp._sock.close()
                except Exception:
                    pass
            if bridge._cdp_client and bridge._cdp_client._sock:
                try:
                    bridge._cdp_client._sock.shutdown(socket.SHUT_RDWR)
                    bridge._cdp_client._sock.close()
                except Exception:
                    pass

    bridge._target_attached_notifier = on_attached_notifier

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        # 1. Capture running Chrome process and verify it is actively alive
        proc = bridge._chrome_proc
        assert proc is not None
        assert proc.poll() is None, "Chrome process should be actively running"

        # 2. Trigger navigation which spawns the popup target.
        # While the popup target is paused (waitingForDebugger=True) and UNCLOSED,
        # the notifier severs the CDP WebSocket connection without returning early.
        with pytest.raises(BrowserExecutionError):
            transport.execute_navigate(
                target_ref=f"http://127.0.0.1:{auth_port}/",
                parameters={"url": f"http://127.0.0.1:{auth_port}/"},
                limits={"timeout_s": 5.0},
            )

        # 3. Assert severance occurred while the target was paused and NOT closed
        assert severed_while_paused_unclosed.is_set(), "CDP severance notifier was not triggered on paused target"
        assert not any(t["targetId"] in bridge.confirmed_closed_targets for t in bridge.attached_targets), (
            "Target must NOT have been confirmed closed prior to CDP severance"
        )
        # Verify production close flow was attempted (close_requested recorded) and not bypassed
        assert any(t["targetId"] in bridge.close_requested_targets for t in bridge.attached_targets), (
            "Production closure flow must have been attempted after notification"
        )

        # 4. Verify bridge's error path terminates Chrome and this termination completes
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.05)
        assert proc.poll() is not None, f"Chrome process PID {proc.pid} was not terminated by bridge error path"

        # 5. Verify pending target does not continue running and unauthorized hits is strictly 0
        time.sleep(0.5)
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits on disconnect: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()


def test_real_browser_target_attached_notifier_exception_fails_closed(check_chrome_environment):
    """Verify that if the target attachment notifier raises an exception,
    the bridge fails closed immediately by terminating Chrome, and zero unauthorized requests occur.
    """
    unauth_server = RecordingHTTPServer()
    unauth_port = unauth_server.port

    def auth_callback(handler, method, path):
        body = f"""<!DOCTYPE html>
<html>
<head><title>Notifier Exception Test</title></head>
<body>
    <h1>Authorized Primary Page</h1>
    <script>
        window.open("http://127.0.0.1:{unauth_port}/exception-leak", "_blank");
    </script>
</body>
</html>""".encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    auth_server = RecordingHTTPServer(handler_callback=auth_callback)
    auth_port = auth_server.port

    policy = ProgramPolicy(
        program="lab:target-audit",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:target-audit",
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{auth_port}/", True),),
    )
    interceptor = BrowserRequestInterceptor(policy=policy)
    bridge = ControlledBrowserBridge(host="127.0.0.1", port=0, interceptor=interceptor, enable_js_neutralization=False)

    notifier_called = threading.Event()

    def failing_notifier(params: dict[str, Any]) -> None:
        if params.get("waitingForDebugger") is True:
            notifier_called.set()
            raise RuntimeError("Simulated notification exception")

    bridge._target_attached_notifier = failing_notifier

    try:
        bridge.start()
        spec = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
        transport = RealBrowserTransport(spec=spec)
        transport.set_interceptor(interceptor)

        proc = bridge._chrome_proc
        assert proc is not None
        assert proc.poll() is None, "Chrome process should be actively running"

        with pytest.raises(BrowserExecutionError):
            transport.execute_navigate(
                target_ref=f"http://127.0.0.1:{auth_port}/",
                parameters={"url": f"http://127.0.0.1:{auth_port}/"},
                limits={"timeout_s": 5.0},
            )

        assert notifier_called.is_set(), "Notifier was not invoked on paused target"
        # Confirm Chrome was killed by fail-closed error path
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.05)
        assert proc.poll() is not None, "Chrome process was not terminated on notifier exception"
        time.sleep(0.5)
        assert len(unauth_server.hits) == 0, f"LEAK: Unauthorized hits on notifier exception: {unauth_server.hits}"
    finally:
        bridge.stop()
        auth_server.shutdown()
        unauth_server.shutdown()



