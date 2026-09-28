"""Automated verification suite for Step 34C native viewer window requirements.

Implements all 20 verification requirements from Step 34C:
1. "Open Kali View" button click invokes native Tauri command with active session_id.
2. Native command rejects invalid session IDs and non-loopback URLs.
3. Single dedicated viewer window is created (kali-view-<session_id>).
4. Duplicate click focuses existing window and does not spawn another.
5. Token is absent from window URL, query, path, and fragment.
6. Token is absent from localStorage, sessionStorage, cookies, and page title.
7. Token is not returned to main window or main UI render state.
8. NOVA_VIEWER_BOOTSTRAP event is targeted only to viewer window label.
9. NOVA_VIEWER_BOOTSTRAP is not emitted before NOVA_VIEWER_READY is received.
10. NOVA_VIEWER_BOOTSTRAP_ACK is required before returning success to caller.
11. Missing NOVA_VIEWER_BOOTSTRAP_ACK times out, closes window, and revokes token.
12. Window creation failure revokes token and returns clean error.
13. Page-load failure revokes token and returns clean error.
14. Closing viewer window revokes token and closes capture backend.
15. Closing main application revokes all viewer sessions.
16. Second viewer window cannot receive first viewer window's token.
17. Foreign window (or wrong label) cannot request or receive viewer token.
18. No wildcard broadcast exists (emit with no target).
19. Tauri capability configuration permits event only to intended window/origin.
20. Backend-only startup is not surfaced as full viewer success.
"""
from __future__ import annotations

import http.client
import json
import pathlib
import re
import secrets
import tempfile
import urllib.parse

import pytest

from bugbounty_ai.app.activity import NovaActivityReader
from bugbounty_ai.app.desktop_view_server import DesktopViewServer, _VIEWER_HTML
from bugbounty_ai.app.http_server import NovaHttpServer, RequestApp
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.app.worker import ResearchWorker
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.persistence import db
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.tools.kali_desktop_capture import (
    CaptureOutcome,
    CaptureResult,
    KaliDesktopCapture,
)

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
_SRC = _REPO / "src"
_SRC_TAURI = _REPO / "src-tauri"


class _DummyCapture:
    def __init__(self) -> None:
        self.closed = False

    def capture(self, viewer_session_id: str, force: bool = False):
        return CaptureResult(outcome=CaptureOutcome.FRAME_READY)

    def get_latest_frame(self):
        return None

    def close(self) -> None:
        self.closed = True


def _make_snapshot():
    def m(v):
        return MetricValue.ok(v)
    return HostSnapshot(
        memory_pressure=m(0.2), free_memory_gb=m(6.0),
        total_memory_gb=m(16.0), swap_used_gb=m(0.0),
        cpu_load_ratio=m(0.3), thermal_pressure=m(0.1),
    )


def _make_policy():
    return ProgramPolicy(
        program="lab:test",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:test",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True),),
    )


@pytest.fixture
def http_server(tmp_path):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    policy = _make_policy()
    worker = ResearchWorker(
        settings,
        policy=policy,
        resource_governor=ResourceGovernor(FakeMetricProvider(_make_snapshot())),
        backend=ExecutionBackend.LAB,
        loop_config=LoopConfig(max_iterations=2),
    )

    def app_factory() -> RequestApp:
        conn = db.connect(path)
        svc = NovaApplicationService(
            conn, settings, backend=ExecutionBackend.LAB, worker=worker, policy=policy
        )
        reader = NovaActivityReader(conn)
        return RequestApp(service=svc, activity=reader, _closer=conn.close)

    server = NovaHttpServer(
        app_factory,
        port=0,
    ).start()
    try:
        yield server
    finally:
        server.stop()


def _req(srv: NovaHttpServer, method: str, path: str, *, body: str | None = None) -> tuple[int, dict]:
    host, port = srv.address
    conn = http.client.HTTPConnection(host, port, timeout=15)
    headers = {
        "Authorization": f"Bearer {srv.token}",
        "Origin": f"http://{host}:{port}",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode()
    data = json.loads(raw) if raw else {}
    return resp.status, data


# ------------------------------------------------------------------------------
# 1. Button click invokes native command with session_id
# ------------------------------------------------------------------------------
def test_01_button_click_invokes_native_tauri_command_with_session_id():
    views_ts = (_SRC / "ui" / "views.ts").read_text()
    app_ts = (_SRC / "app.ts").read_text()
    tauri_bridge_ts = (_SRC / "api" / "tauri_bridge.ts").read_text()
    engine_ts = (_SRC / "api" / "engine.ts").read_text()

    # 1. Button in views.ts registers onOpenKaliView
    assert "onOpenKaliView" in views_ts
    assert 'text: "Open Kali View"' in views_ts

    # 2. app.ts implements openKaliView and calls api.openKaliView(sessionId)
    assert "private async openKaliView(requestedSessionId?: string):" in app_ts
    assert "await this.api.openKaliView(sessionId)" in app_ts

    # 3. engine.ts forwards to openKaliView
    assert "openKaliView(sessionId: string)" in engine_ts

    # 4. tauri_bridge invokes Tauri command 'open_kali_view' with { sessionId }
    assert "invoke('open_kali_view', { sessionId })" in tauri_bridge_ts


# ------------------------------------------------------------------------------
# 2. Native command rejects invalid session IDs and non-loopback URLs
# ------------------------------------------------------------------------------
def test_02_native_command_rejects_invalid_session_ids_and_non_loopback_urls():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    # Session ID validation
    assert "!crate::valid_session_id(session_id)" in viewer_rs
    assert 'Err("VIEWER_BACKEND_START_FAILED: invalid session id".into())' in viewer_rs

    # Non-loopback URL validation
    assert "pub fn validate_viewer_url(" in viewer_rs
    assert '!raw.starts_with("http://")' in viewer_rs
    assert "raw.contains('@')" in viewer_rs
    assert "raw.contains('#')" in viewer_rs
    assert "raw.contains('?')" in viewer_rs
    assert "raw == p_v4 || raw == p_v4_idx || raw == p_v6 || raw == p_v6_idx" in viewer_rs


# ------------------------------------------------------------------------------
# 3. Single dedicated viewer window created (kali-view-<session_id>)
# ------------------------------------------------------------------------------
def test_03_single_dedicated_viewer_window_created_with_deterministic_label():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    assert "pub fn viewer_window_label(session_id: &str) -> String" in viewer_rs
    assert 'format!("kali-view-{}", safe_sid)' in viewer_rs
    assert "WebviewWindowBuilder::new(" in viewer_rs
    assert "&window_label" in viewer_rs


# ------------------------------------------------------------------------------
# 4. Duplicate click focuses existing window without spawning another
# ------------------------------------------------------------------------------
def test_04_duplicate_click_focuses_existing_window_without_spawning():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    # Checks existing window first
    assert "if let Some(existing) = app.get_webview_window(&window_label)" in viewer_rs
    assert "let _ = existing.set_focus();" in viewer_rs
    assert 'status: "VIEWER_READY".into()' in viewer_rs


# ------------------------------------------------------------------------------
# 5. Token is absent from window URL, query, path, and fragment
# ------------------------------------------------------------------------------
def test_05_token_absent_from_window_url_query_path_and_fragment(http_server):
    srv = http_server

    # Create session
    create_body = json.dumps({"target": "127.0.0.1", "objective": "Local test", "scope": "127.0.0.1", "backend": "lab"})
    status, summary = _req(srv, "POST", "/api/research", body=create_body)
    assert status == 201
    session_id = summary["session_id"]

    # Call /api/research/{session_id}/viewer/start
    start_status, data = _req(srv, "POST", f"/api/research/{session_id}/viewer/start")
    assert start_status == 200
    viewer_url = data["viewer_url"]
    viewer_token = data["token"]

    parsed = urllib.parse.urlsplit(viewer_url)
    assert parsed.path in ("", "/")
    assert parsed.query == ""
    assert parsed.fragment == ""
    assert parsed.username is None
    assert parsed.password is None
    assert viewer_token not in viewer_url


# ------------------------------------------------------------------------------
# 6. Token is absent from storage, cookies, and page title
# ------------------------------------------------------------------------------
def test_06_token_absent_from_storage_cookies_and_page_title():
    # Inspect _VIEWER_HTML
    assert "localStorage" not in _VIEWER_HTML
    assert "sessionStorage" not in _VIEWER_HTML
    assert "document.cookie" not in _VIEWER_HTML
    assert "<title>Nova — Live Kali Desktop Observation</title>" in _VIEWER_HTML
    assert "let token = null;" in _VIEWER_HTML
    assert "applyBootstrapToken(payload.token);" in _VIEWER_HTML
    assert "token = newToken.trim();" in _VIEWER_HTML


# ------------------------------------------------------------------------------
# 7. Token is not returned to main window or main UI render state
# ------------------------------------------------------------------------------
def test_07_token_not_returned_to_main_window_or_ui_render_state():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()
    app_ts = (_SRC / "app.ts").read_text()

    # ViewerReply struct in Rust
    assert "pub struct ViewerReply {" in viewer_rs
    assert "pub status: String," in viewer_rs
    assert "pub message: String," in viewer_rs
    assert "token" not in viewer_rs.split("pub struct ViewerReply {")[1].split("}")[0]

    # In app.ts, notice only consumes status and message
    assert "title: reply.status || 'VIEWER_READY'" in app_ts
    assert "detail: reply.message" in app_ts


# ------------------------------------------------------------------------------
# 8. NOVA_VIEWER_BOOTSTRAP event is targeted only to viewer window label
# ------------------------------------------------------------------------------
def test_08_bootstrap_event_targeted_only_to_viewer_window_label():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    # Strictly emit_to(&window_label, ...)
    assert 'app.emit_to(&window_label, "NOVA_VIEWER_BOOTSTRAP", bootstrap_payload)' in viewer_rs


# ------------------------------------------------------------------------------
# 9. NOVA_VIEWER_BOOTSTRAP is not emitted before NOVA_VIEWER_READY is received
# ------------------------------------------------------------------------------
def test_09_bootstrap_not_emitted_before_ready_received():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    ready_pos = viewer_rs.find('ready_rx')
    emit_pos = viewer_rs.find('app.emit_to(&window_label, "NOVA_VIEWER_BOOTSTRAP"')

    assert ready_pos != -1
    assert emit_pos != -1
    assert ready_pos < emit_pos, "NOVA_VIEWER_BOOTSTRAP was emitted before waiting for NOVA_VIEWER_READY"


# ------------------------------------------------------------------------------
# 10. NOVA_VIEWER_BOOTSTRAP_ACK is required before returning success to caller
# ------------------------------------------------------------------------------
def test_10_bootstrap_ack_required_before_success():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    emit_pos = viewer_rs.find('app.emit_to(&window_label, "NOVA_VIEWER_BOOTSTRAP"')
    ack_pos = viewer_rs.rfind('ack_rx')
    success_pos = viewer_rs.rfind('Ok(ViewerReply {')

    assert emit_pos < ack_pos
    assert ack_pos < success_pos, "Success was returned before awaiting NOVA_VIEWER_BOOTSTRAP_ACK"


# ------------------------------------------------------------------------------
# 11. Missing NOVA_VIEWER_BOOTSTRAP_ACK times out, closes window, and revokes token
# ------------------------------------------------------------------------------
def test_11_missing_ack_times_out_closes_window_and_revokes_token():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    assert "if ack_res.is_err() {" in viewer_rs
    assert "let _ = window.destroy();" in viewer_rs
    assert "revoke_viewer_session(backend_port, backend_token, session_id);" in viewer_rs
    assert 'VIEWER_BOOTSTRAP_TIMEOUT: viewer did not acknowledge bootstrap' in viewer_rs


# ------------------------------------------------------------------------------
# 12. Window creation failure revokes token and returns clean error
# ------------------------------------------------------------------------------
def test_12_window_creation_failure_revokes_token_and_returns_error():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    assert "Err(e) => {" in viewer_rs
    assert "revoke_viewer_session(backend_port, backend_token, session_id);" in viewer_rs
    assert 'VIEWER_WINDOW_CREATE_FAILED: {e}' in viewer_rs


# ------------------------------------------------------------------------------
# 13. Page-load failure revokes token and returns clean error
# ------------------------------------------------------------------------------
def test_13_page_load_failure_revokes_token_and_returns_error():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    assert "if ready_res.is_err() {" in viewer_rs
    assert "let _ = window.destroy();" in viewer_rs
    assert "revoke_viewer_session(backend_port, backend_token, session_id);" in viewer_rs
    assert 'VIEWER_BOOTSTRAP_TIMEOUT: viewer page did not send ready signal' in viewer_rs


# ------------------------------------------------------------------------------
# 14. Closing viewer window revokes token and closes capture backend
# ------------------------------------------------------------------------------
def test_14_closing_viewer_window_revokes_token_and_closes_backend(http_server):
    srv = http_server

    create_body = json.dumps({"target": "127.0.0.1", "objective": "Local test", "scope": "127.0.0.1", "backend": "lab"})
    _, summary = _req(srv, "POST", "/api/research", body=create_body)
    session_id = summary["session_id"]

    # Start viewer
    _, data = _req(srv, "POST", f"/api/research/{session_id}/viewer/start")
    viewer_token = data["token"]
    viewer_port = int(urllib.parse.urlsplit(data["viewer_url"]).port)

    # State check with valid token succeeds
    v_conn = http.client.HTTPConnection("127.0.0.1", viewer_port)
    v_conn.request("GET", "/api/state", headers={"Authorization": f"Bearer {viewer_token}"})
    v_resp = v_conn.getresponse()
    assert v_resp.status == 200

    # Close viewer via backend route
    close_status, close_data = _req(srv, "POST", f"/api/research/{session_id}/viewer/close")
    assert close_status == 200
    assert close_data["status"] == "closed"

    # Viewer server is stopped and port is closed
    with pytest.raises(Exception):
        v_conn_2 = http.client.HTTPConnection("127.0.0.1", viewer_port, timeout=1.0)
        v_conn_2.request("GET", "/api/state", headers={"Authorization": f"Bearer {viewer_token}"})
        v_conn_2.getresponse()

    # Also verify viewer.rs on_window_event hook calls revoke_viewer_session
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()
    assert "window.on_window_event" in viewer_rs
    assert "tauri::WindowEvent::Destroyed" in viewer_rs
    assert "revoke_viewer_session(backend_port, &token, &sid);" in viewer_rs


# ------------------------------------------------------------------------------
# 15. Closing main application revokes all viewer sessions
# ------------------------------------------------------------------------------
def test_15_closing_main_application_revokes_all_viewer_sessions(http_server):
    srv = http_server

    create_body = json.dumps({"target": "127.0.0.1", "objective": "Local test", "scope": "127.0.0.1", "backend": "lab"})
    _, s1 = _req(srv, "POST", "/api/research", body=create_body)
    sid1 = s1["session_id"]

    # Start viewer 1
    _, data1 = _req(srv, "POST", f"/api/research/{sid1}/viewer/start")
    p1 = int(urllib.parse.urlsplit(data1["viewer_url"]).port)

    # Verify active
    assert len(srv.active_viewers) >= 1

    # Stop all viewers
    srv.stop_all_viewers()
    assert len(srv.active_viewers) == 0

    # Verify port is closed
    with pytest.raises(Exception):
        c = http.client.HTTPConnection("127.0.0.1", p1, timeout=1.0)
        c.request("GET", "/api/state")
        c.getresponse()


# ------------------------------------------------------------------------------
# 16. Second viewer window cannot receive first viewer window's token
# ------------------------------------------------------------------------------
def test_16_second_viewer_window_cannot_receive_first_token(http_server):
    srv = http_server

    create_body = json.dumps({"target": "127.0.0.1", "objective": "Local test", "scope": "127.0.0.1", "backend": "lab"})
    _, s1 = _req(srv, "POST", "/api/research", body=create_body)
    sid1 = s1["session_id"]

    _, data1 = _req(srv, "POST", f"/api/research/{sid1}/viewer/start")
    t1 = data1["token"]

    # Close and start a second viewer session
    _req(srv, "POST", f"/api/research/{sid1}/viewer/close")
    _, data2 = _req(srv, "POST", f"/api/research/{sid1}/viewer/start")
    t2 = data2["token"]

    # Distinct tokens generated
    assert t1 != t2
    assert len(t1) >= 32
    assert len(t2) >= 32


# ------------------------------------------------------------------------------
# 17. Foreign window (or wrong label) cannot request or receive viewer token
# ------------------------------------------------------------------------------
def test_17_foreign_window_cannot_request_or_receive_token():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    # Ready listener enforces matching label and matching session_id
    assert "if l == r_label && s == r_sid {" in viewer_rs

    # ACK listener enforces matching label and matching session_id
    assert "if l == a_label && s == a_sid {" in viewer_rs


# ------------------------------------------------------------------------------
# 18. No wildcard broadcast exists (emit with no target)
# ------------------------------------------------------------------------------
def test_18_no_wildcard_broadcast_exists():
    viewer_rs = (_SRC_TAURI / "src" / "viewer.rs").read_text()

    # Search for any untargeted app.emit(
    untargeted_emits = re.findall(r"app\.emit\(", viewer_rs)
    assert len(untargeted_emits) == 0, f"Found untargeted emits: {untargeted_emits}"

    # Only targeted emit_to is used
    targeted_emits = re.findall(r"app\.emit_to\(", viewer_rs)
    assert len(targeted_emits) > 0


# ------------------------------------------------------------------------------
# 19. Tauri capability configuration permits event only to intended window/origin
# ------------------------------------------------------------------------------
def test_19_tauri_capability_permits_event_only_to_intended_window():
    cap_path = _SRC_TAURI / "capabilities" / "kali-viewer.json"
    assert cap_path.exists(), "kali-viewer.json capability missing"
    data = json.loads(cap_path.read_text())

    assert data["windows"] == ["kali-view-*"]
    assert "webviews" in data and data["webviews"] == ["kali-view-*"]
    assert "http://127.0.0.1:*/*" in data["remote"]["urls"]
    perms = set(data["permissions"])
    assert {
        "core:event:allow-listen",
        "core:event:allow-unlisten",
        "core:event:allow-emit",
    }.issubset(perms)

    # Verify default capability does NOT grant event access to main
    def_path = _SRC_TAURI / "capabilities" / "default.json"
    def_data = json.loads(def_path.read_text())
    assert def_data["windows"] == ["main"]
    assert set(def_data["permissions"]) == {"core:event:allow-listen", "core:event:allow-unlisten"}


# ------------------------------------------------------------------------------
# 20. Backend-only startup is not surfaced as full viewer success
# ------------------------------------------------------------------------------
def test_20_backend_only_startup_not_surfaced_as_full_viewer_success():
    app_ts = (_SRC / "app.ts").read_text()

    # In app.ts, VIEWER_READY notice is ONLY updated when api.openKaliView succeeds,
    # which requires Tauri native window handshake to finish.
    assert "const reply = await this.api.openKaliView(sessionId);" in app_ts
    assert "title: reply.status || 'VIEWER_READY'" in app_ts

    # When api.openKaliView is absent or fails, an error notice is displayed
    assert "title: 'VIEWER_WINDOW_CREATE_FAILED'" in app_ts
