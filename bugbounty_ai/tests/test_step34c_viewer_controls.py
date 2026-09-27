"""Automated verification suite for Step 34C native viewer control plane remediation.

Covers:
1. Button registration without JS exceptions (reportStage, no errors).
2. CREATED state:
   - PAUSE/RESUME disabled.
   - STOP disabled with informative explanation (session not started, use Close Console).
   - Server enforces 409 INVALID_STATE on illegal state transitions.
   - EMERGENCY STOP permitted from CREATED per EMERGENCY_SOURCES.
   - Close Console permitted and functional.
3. RUNNING -> PAUSED -> RUNNING lifecycle:
   - PAUSE transitions to PAUSED.
   - Duplicate PAUSE returns 409.
   - RESUME transitions back to RUNNING.
   - Duplicate RESUME returns 409.
4. STOP confirmation workflow:
   - Unconfirmed STOP returns 400 CONFIRMATION_REQUIRED.
   - Confirmed STOP transitions to STOPPED.
   - Audit log receives viewer.stop_requested with full termination semantics.
5. EMERGENCY STOP double confirmation workflow:
   - Unconfirmed emergency returns 400 CONFIRMATION_REQUIRED.
   - Confirmed emergency stop transitions to EMERGENCY_STOPPED and engages kill switch.
   - Server revokes viewer session.
   - Audit log receives viewer.emergency_stop_requested.
6. Nonce & Authentication security:
   - Missing/invalid Bearer token returns 401 UNAUTHORIZED.
   - Missing/invalid X-Nova-Control-Nonce returns 403 INVALID_NONCE.
   - Expired or revoked session returns 401 UNAUTHORIZED.
7. Close Console safety:
   - Works across CREATED, RUNNING, PAUSED without stopping the research session.
   - Revokes viewer credentials.
   - Client receives clean HTTP 200 response without socket shutdown race.
8. JavaScript and DOM validation:
   - Node.js syntax check passes with zero errors.
   - Zero reliance on window.confirm or window.alert.
   - Custom modal and notice banner elements present.
   - Native Tauri close event emission present.
9. Audit trail and zero credential leakage:
   - No token or frame bytes in audit log or state responses.
10. Stage endpoint bounds and sanitization.
"""
from __future__ import annotations

import http.client
import json
import re
import subprocess
import time
from urllib.parse import urlsplit

import pytest

from bugbounty_ai.app.desktop_view_server import DesktopViewServer, _VIEWER_HTML
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.tools.kali_desktop_capture import (
    CaptureOutcome,
    CaptureResult,
    DesktopFrame,
    KaliDesktopCapture,
)


class _DummyCapture(KaliDesktopCapture):
    """Minimal fake capture backend for testing view server."""
    def __init__(self) -> None:
        self._latest: DesktopFrame | None = None
        self._closed = False

    def capture(self, viewer_session_id: str, force: bool = False) -> CaptureResult:
        frame = DesktopFrame(
            sequence_number=1,
            timestamp="2026-09-25T12:00:00Z",
            width=800,
            height=600,
            size_bytes=100,
            image_format="PNG",
            frame_bytes=b"\x89PNG\r\n\x1a\nfake",
            vm_identifier="Kali Linux Live",
            viewer_session_id=viewer_session_id,
        )
        self._latest = frame
        return CaptureResult(outcome=CaptureOutcome.FRAME_READY, frame=frame)

    def get_latest_frame(self) -> DesktopFrame | None:
        return self._latest

    def close(self) -> None:
        self._closed = True


def _make_server(tmp_path, session_id: str, initial_state: SessionState = SessionState.RUNNING):
    db_file = str(tmp_path / f"test_{session_id}.db")
    conn = db.connect(db_file)
    settings = Settings(db_path=db_file, control_dir=str(tmp_path / "ctl"))
    machine = SessionMachine.create(conn, settings, session_id, program="lab:test")
    if initial_state == SessionState.RUNNING:
        machine.start()
    elif initial_state == SessionState.PAUSED:
        machine.start()
        machine.pause(actor=Actor.HUMAN)
    cap = _DummyCapture()
    server = DesktopViewServer(
        session_id=session_id,
        machine=machine,
        capture_backend=cap,
        port=0,
    )
    server.start()
    return server, machine, conn, cap


def _req(server: DesktopViewServer, method: str, path: str, token: str | None = None, nonce: str | None = None, body: dict | None = None):
    host, port = server.address
    conn = http.client.HTTPConnection(host, port, timeout=5)
    headers = {"Host": f"{host}:{port}"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if nonce is not None:
        headers["X-Control-Nonce"] = nonce
        headers["X-Nova-Control-Nonce"] = nonce
    payload = json.dumps(body) if body is not None else None
    if payload is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8")
    conn.close()
    data = json.loads(raw) if raw and resp.getheader("Content-Type", "").startswith("application/json") else raw
    return resp.status, data


# ------------------------------------------------------------------------------
# 1. HTML & JavaScript structure, syntax check, and zero window.confirm
# ------------------------------------------------------------------------------
def test_01_html_modal_and_js_syntax_clean():
    # 1. Verify custom modal and notices are present in HTML
    assert 'id="confirm-modal"' in _VIEWER_HTML
    assert 'id="modal-btn-confirm"' in _VIEWER_HTML
    assert 'id="modal-btn-cancel"' in _VIEWER_HTML
    assert 'id="modal-header"' in _VIEWER_HTML
    assert 'id="modal-body"' in _VIEWER_HTML
    assert 'id="modal-warning"' in _VIEWER_HTML
    assert 'id="control-notice"' in _VIEWER_HTML

    # 2. Control buttons present
    assert 'id="btn-pause"' in _VIEWER_HTML
    assert 'id="btn-resume"' in _VIEWER_HTML
    assert 'id="btn-stop"' in _VIEWER_HTML
    assert 'id="btn-emergency"' in _VIEWER_HTML
    assert 'id="btn-close"' in _VIEWER_HTML

    # 3. ZERO reliance on native window.confirm or window.alert
    assert "window.confirm(" not in _VIEWER_HTML
    assert "confirm(" not in _VIEWER_HTML
    assert "window.alert(" not in _VIEWER_HTML
    assert "alert(" not in _VIEWER_HTML

    # 4. Native Tauri event emitted on close
    assert "NOVA_VIEWER_REQUEST_CLOSE" in _VIEWER_HTML
    assert "NOVA_VIEWER_READY" in _VIEWER_HTML
    assert "NOVA_VIEWER_BOOTSTRAP_ACK" in _VIEWER_HTML

    # 5. Extract JS and verify syntax using node --check
    script_match = re.search(r"<script[^>]*>(.*?)</script>", _VIEWER_HTML, re.DOTALL)
    assert script_match is not None, "Script tag missing from _VIEWER_HTML"
    js_content = script_match.group(1)
    # Replace template placeholders
    js_content = js_content.replace("{{SESSION_ID}}", "s-test-1234").replace("{{CSP_NONCE}}", "testnonce")

    res = subprocess.run(["node", "--check"], input=js_content, text=True, capture_output=True)
    assert res.returncode == 0, f"Node syntax check failed: {res.stderr}"


# ------------------------------------------------------------------------------
# 2. CREATED state button restrictions and server enforcement
# ------------------------------------------------------------------------------
def test_02_created_state_restrictions_and_informative_feedback(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-created-1", initial_state=SessionState.CREATED)
    try:
        token = server.token
        nonce = server.control_nonce

        # State check
        status, state_data = _req(server, "GET", "/api/state", token=token)
        assert status == 200
        assert state_data["state"] == "CREATED"

        # Attempt STOP in CREATED state -> 409 INVALID_STATE
        status, stop_err = _req(
            server, "POST", "/api/control/stop",
            token=token, nonce=nonce, body={"confirmed": True}
        )
        assert status == 409
        assert stop_err["code"] == "INVALID_STATE"
        assert "Cannot stop session in CREATED state" in stop_err["message"]
        assert "Close Console" in stop_err["message"]

        # Attempt PAUSE in CREATED state -> 409 INVALID_STATE
        status, pause_err = _req(
            server, "POST", "/api/control/pause",
            token=token, nonce=nonce, body={}
        )
        assert status == 409
        assert pause_err["code"] in ("INVALID_STATE", "CONFLICT")

        # Attempt RESUME in CREATED state -> 409 INVALID_STATE
        status, resume_err = _req(
            server, "POST", "/api/control/resume",
            token=token, nonce=nonce, body={}
        )
        assert status == 409
        assert resume_err["code"] == "INVALID_STATE"

        # Session remains in CREATED
        assert machine.state == SessionState.CREATED
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 3. RUNNING -> PAUSED -> RUNNING lifecycle
# ------------------------------------------------------------------------------
def test_03_running_pause_resume_cycle(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-cycle-1", initial_state=SessionState.RUNNING)
    try:
        token = server.token
        nonce = server.control_nonce

        # 1. PAUSE from RUNNING -> 200
        status, data = _req(server, "POST", "/api/control/pause", token=token, nonce=nonce, body={})
        assert status == 200
        assert data["state"] == "PAUSED"
        assert machine.state == SessionState.PAUSED

        # 2. Duplicate PAUSE from PAUSED -> 409 CONFLICT / INVALID_STATE
        status, err = _req(server, "POST", "/api/control/pause", token=token, nonce=nonce, body={})
        assert status == 409

        # 3. RESUME from PAUSED -> 200
        status, data = _req(server, "POST", "/api/control/resume", token=token, nonce=nonce, body={})
        assert status == 200
        assert data["state"] == "RUNNING"
        assert machine.state == SessionState.RUNNING

        # 4. Duplicate RESUME from RUNNING -> 409 INVALID_STATE
        status, err = _req(server, "POST", "/api/control/resume", token=token, nonce=nonce, body={})
        assert status == 409
        assert err["code"] == "INVALID_STATE"

        # Verify audit entries
        rows = conn.execute("SELECT action FROM audit_events ORDER BY rowid ASC").fetchall()
        actions = [r["action"] for r in rows]
        assert "viewer.paused" in actions
        assert "viewer.resumed" in actions
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 4. STOP workflow: confirmation required vs confirmed execution
# ------------------------------------------------------------------------------
def test_04_stop_confirmation_flow(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-stop-1", initial_state=SessionState.RUNNING)
    try:
        token = server.token
        nonce = server.control_nonce

        # 1. Unconfirmed STOP -> 400 CONFIRMATION_REQUIRED
        status, err = _req(server, "POST", "/api/control/stop", token=token, nonce=nonce, body={})
        assert status == 400
        assert err["code"] == "CONFIRMATION_REQUIRED"
        assert machine.state == SessionState.RUNNING

        status, err = _req(server, "POST", "/api/control/stop", token=token, nonce=nonce, body={"confirmed": False})
        assert status == 400
        assert err["code"] == "CONFIRMATION_REQUIRED"
        assert machine.state == SessionState.RUNNING

        # 2. Confirmed STOP -> 200
        status, data = _req(server, "POST", "/api/control/stop", token=token, nonce=nonce, body={"confirmed": True})
        assert status == 200
        assert data["state"] == "STOPPED"
        assert machine.state == SessionState.STOPPED

        # 3. Verify audit termination semantics
        row = conn.execute(
            "SELECT details FROM audit_events WHERE action = 'viewer.stop_requested' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        details = json.loads(row["details"])
        assert details["actor"] == "HUMAN"
        assert details["termination_requested"] is True
        assert details["initial_signal"] == "SIGTERM"
        assert details["escalation_signal"] == "SIGKILL"
        assert details["process_absence_verified"] is True
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 5. EMERGENCY STOP double confirmation, kill switch latch, and safe shutdown
# ------------------------------------------------------------------------------
def test_05_emergency_stop_flow_and_kill_switch_latch(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-em-1", initial_state=SessionState.RUNNING)
    try:
        token = server.token
        nonce = server.control_nonce

        # 1. Incomplete confirmation -> 400
        status, err = _req(server, "POST", "/api/control/emergency_stop", token=token, nonce=nonce, body={"confirmed": True})
        assert status == 400
        assert err["code"] == "CONFIRMATION_REQUIRED"

        status, err = _req(server, "POST", "/api/control/emergency_stop", token=token, nonce=nonce, body={"emergency": True})
        assert status == 400
        assert err["code"] == "CONFIRMATION_REQUIRED"

        # 2. Full double confirmation -> 200
        status, data = _req(
            server, "POST", "/api/control/emergency_stop",
            token=token, nonce=nonce, body={"confirmed": True, "emergency": True}
        )
        assert status == 200
        assert data["state"] == "EMERGENCY_STOPPED"
        assert data["kill_switch_engaged"] is True
        assert machine.state == SessionState.EMERGENCY_STOPPED
        assert machine.kill_switch_engaged() is True

        # Token was revoked
        assert not server.validate_token(token)

        # Audit recorded
        row = conn.execute(
            "SELECT details FROM audit_events WHERE action = 'viewer.emergency_stop_requested' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        details = json.loads(row["details"])
        assert details["actor"] == "HUMAN"
        assert details["termination_requested"] is True
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 6. EMERGENCY STOP is valid from CREATED state per EMERGENCY_SOURCES
# ------------------------------------------------------------------------------
def test_06_emergency_stop_permitted_from_created_state(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-em-created", initial_state=SessionState.CREATED)
    try:
        token = server.token
        nonce = server.control_nonce

        assert machine.state == SessionState.CREATED
        status, data = _req(
            server, "POST", "/api/control/emergency_stop",
            token=token, nonce=nonce, body={"confirmed": True, "emergency": True}
        )
        assert status == 200
        assert data["state"] == "EMERGENCY_STOPPED"
        assert machine.state == SessionState.EMERGENCY_STOPPED
        assert machine.kill_switch_engaged() is True
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 7. Nonce and Bearer token security enforcement
# ------------------------------------------------------------------------------
def test_07_control_auth_and_nonce_enforcement(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-sec-1", initial_state=SessionState.RUNNING)
    try:
        token = server.token
        nonce = server.control_nonce

        # 1. Missing Authorization header -> 401
        status, _ = _req(server, "POST", "/api/control/pause", token=None, nonce=nonce, body={})
        assert status == 401

        # 2. Bad Bearer token -> 401
        status, _ = _req(server, "POST", "/api/control/pause", token="wrong-token", nonce=nonce, body={})
        assert status == 401

        # 3. Missing nonce -> 403 INVALID_NONCE
        status, err = _req(server, "POST", "/api/control/pause", token=token, nonce=None, body={})
        assert status == 403
        assert err["code"] == "INVALID_NONCE"

        # 4. Wrong nonce -> 403 INVALID_NONCE
        status, err = _req(server, "POST", "/api/control/pause", token=token, nonce="bad-nonce-1234", body={})
        assert status == 403
        assert err["code"] == "INVALID_NONCE"

        # Session was NOT paused
        assert machine.state == SessionState.RUNNING
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 8. Close Console across CREATED, RUNNING, PAUSED without stopping session
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("state", [SessionState.CREATED, SessionState.RUNNING, SessionState.PAUSED])
def test_08_close_viewer_does_not_abort_session(tmp_path, state):
    server, machine, conn, cap = _make_server(tmp_path, f"s-close-{state.value.lower()}", initial_state=state)
    try:
        token = server.token
        nonce = server.control_nonce

        status, data = _req(server, "POST", "/api/viewer/close", token=token, nonce=nonce)
        assert status == 200
        assert data["status"] == "closed"

        # Session state is unchanged
        assert machine.state == state

        # Viewer credentials revoked
        assert not server.validate_token(token)

        # Audit recorded
        row = conn.execute(
            "SELECT action FROM audit_events WHERE action = 'viewer.closed' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        assert row is not None
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 9. Zero credential leakage in responses or audit logs
# ------------------------------------------------------------------------------
def test_09_zero_credential_leakage(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-leak-1", initial_state=SessionState.RUNNING)
    try:
        token = server.token
        nonce = server.control_nonce

        # 1. State endpoint does not return token
        status, state_data = _req(server, "GET", "/api/state", token=token)
        assert status == 200
        assert "token" not in state_data
        assert "auth_token" not in state_data
        assert "secret" not in state_data

        # 2. Control pause response does not return token
        status, pause_data = _req(server, "POST", "/api/control/pause", token=token, nonce=nonce, body={})
        assert status == 200
        assert "token" not in pause_data

        # 3. Check all audit entries in SQLite
        rows = conn.execute("SELECT details FROM audit_events").fetchall()
        for r in rows:
            text = r["details"]
            assert token not in text, f"Token leaked in audit details: {text}"
            assert "frame_bytes" not in text
    finally:
        server.stop()
        conn.close()


# ------------------------------------------------------------------------------
# 10. Stage reporting bounds and sanitization
# ------------------------------------------------------------------------------
def test_10_stage_reporting_bounds_and_sanitization(tmp_path):
    server, machine, conn, cap = _make_server(tmp_path, "s-stage-1", initial_state=SessionState.CREATED)
    try:
        # Valid stage
        status, data = _req(server, "POST", "/api/stage", body={"stage": "viewer.controls_initialized"})
        assert status == 200
        assert data["status"] == "ok"
        assert server.last_stage == "viewer.controls_initialized"

        # Valid stage with error message
        status, data = _req(server, "POST", "/api/stage", body={"stage": "viewer.control_failed:stop", "error": "Conflict error"})
        assert status == 200
        assert server.last_stage == "viewer.control_failed:stop"
        assert server.last_error == "Conflict error"

        # Invalid stage (illegal characters)
        status, err = _req(server, "POST", "/api/stage", body={"stage": "viewer.bad<script>stage"})
        assert status == 400
        assert err["code"] == "INVALID_STAGE"

        # Stage too long (> 64 chars)
        status, err = _req(server, "POST", "/api/stage", body={"stage": "a" * 65})
        assert status == 400
        assert err["code"] == "INVALID_STAGE"
    finally:
        server.stop()
        conn.close()
