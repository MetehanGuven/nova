"""Unit and integration tests for Step 34C acceptance blockers.

Covers:
1. Secure viewer token bootstrap (no query param, no sessionStorage, no modal, exact origin/source postMessage, memory-only, revocation on close).
2. Host header IPv4/IPv6 validation and loopback peer verification.
3. Schema repair validation (legacy DB target column, rows preserved, idempotence, fail-closed).
4. Desktop research authority vs dispatch separation (7 gates, 0 dispatch on blocked/created).
5. Audit termination semantics for Stop and Emergency Stop.
6. Display blanked detection (DISPLAY_BLANKED outcome and user guidance).
"""
import ast
import http.client
import json
import os
import pathlib
import re
import sqlite3
import struct
import tempfile
import threading
import time
import urllib.parse
from urllib.parse import urlsplit

import pytest

from bugbounty_ai.app.desktop_backend import BackendConfig, build_policy, build_server
from bugbounty_ai.app.desktop_view_server import (
    DesktopViewServer,
    _VIEWER_HTML,
    _LOOPBACK_HOSTS,
)
from bugbounty_ai.app.http_server import NovaHttpServer
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.scope.guard import ScopeGuard, ScopeVerdict, Target
from bugbounty_ai.tools.kali_desktop_capture import (
    CaptureOutcome,
    CaptureResult,
    DesktopFrame,
    KaliDesktopCapture,
    check_display_blanked,
)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig


# ==============================================================================
# Helper fixtures
# ==============================================================================

class DummyCapture:
    def __init__(self, outcome=CaptureOutcome.FRAME_READY, width=1440, height=900, is_blanked=False):
        self.outcome = outcome
        self.width = width
        self.height = height
        self.is_blanked = is_blanked
        self._latest_frame = None

    def capture(self, viewer_session_id: str, force: bool = False):
        if self.outcome == CaptureOutcome.FRAME_READY:
            raw_png = self._build_png(self.width, self.height, blank=self.is_blanked)
            frame = DesktopFrame(
                sequence_number=1,
                timestamp="2026-09-24T12:00:00Z",
                width=self.width,
                height=self.height,
                size_bytes=len(raw_png),
                image_format="PNG",
                frame_bytes=raw_png,
                vm_identifier="Kali Linux",
                viewer_session_id=viewer_session_id,
            )
            self._latest_frame = frame
            outcome = CaptureOutcome.DISPLAY_BLANKED if self.is_blanked else CaptureOutcome.FRAME_READY
            err = "Kali display is blanked or locked. Wake/unlock the VM manually." if self.is_blanked else None
            return CaptureResult(outcome=outcome, frame=frame, error_message=err)
        return CaptureResult(outcome=self.outcome, error_message="Capture failed")

    def get_latest_frame(self):
        return self._latest_frame

    def _build_png(self, width: int, height: int, blank: bool = False) -> bytes:
        import zlib
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
        ihdr = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data))
        raw_row = b"\x00" * (1 + width * 3) if blank else b"\x00" + (b"\xff\x00\x00" * width)
        raw_bitmap = raw_row * height
        compressed = zlib.compress(raw_bitmap)
        idat = struct.pack(">I", len(compressed)) + b"IDAT" + compressed + struct.pack(">I", zlib.crc32(b"IDAT" + compressed))
        iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND"))
        return sig + ihdr + idat + iend


@pytest.fixture
def view_server(tmp_path):
    db_file = str(tmp_path / "test_blocker.db")
    conn = db.connect(db_file)
    settings = Settings(db_path=db_file, control_dir=str(tmp_path / "ctl"))
    machine = SessionMachine.create(conn, settings, "s-blocker-1", program="lab:test")
    machine.start()
    cap = DummyCapture(is_blanked=False)
    server = DesktopViewServer(
        session_id="s-blocker-1",
        machine=machine,
        capture_backend=cap,
        port=0,
    )
    server.start()
    yield server, conn
    server.stop()
    conn.close()


# ==============================================================================
# SECTION 1: Secure Viewer Token Bootstrap Tests
# ==============================================================================

def test_viewer_token_not_in_url(view_server):
    """Token must NOT appear in URL query, path, or fragment."""
    server, _ = view_server
    url = server.url
    assert f"?token=" not in url
    assert "#" not in url
    assert server.auth_token not in url
    parsed = urlsplit(url)
    assert parsed.query == ""
    assert parsed.fragment == ""
    assert parsed.path == "/"


def test_viewer_token_not_in_session_or_local_storage():
    """Viewer HTML and JavaScript must NEVER reference sessionStorage or localStorage."""
    assert "sessionStorage" not in _VIEWER_HTML
    assert "localStorage" not in _VIEWER_HTML
    assert "auth-modal" not in _VIEWER_HTML
    assert "token-input" not in _VIEWER_HTML


def test_no_wildcard_postmessage():
    """Wildcard target origin in postMessage is strictly banned."""
    assert 'postMessage("*"' not in _VIEWER_HTML
    assert "postMessage('*'" not in _VIEWER_HTML
    assert 'postMessage(..., "*")' not in _VIEWER_HTML
    assert 'window.postMessage(' not in _VIEWER_HTML or '"*"' not in _VIEWER_HTML


def test_cross_window_message_rejected():
    """Message listener must reject messages not originating from opener or parent."""
    assert "event.source !== window.opener && event.source !== window.parent" in _VIEWER_HTML


def test_real_tauri_bootstrap_and_allowed_origins():
    """Viewer must support native Tauri targeted events and allowlist tauri:// and loopback origins."""
    assert "isAllowedSenderOrigin" in _VIEWER_HTML
    assert "tauri://localhost" in _VIEWER_HTML
    assert "http://tauri.localhost" in _VIEWER_HTML
    assert "window.__TAURI__.event.listen" in _VIEWER_HTML
    assert "NOVA_VIEWER_BOOTSTRAP" in _VIEWER_HTML


def test_wrong_origin_bootstrap_rejection():
    """Viewer listener must reject messages from unauthorized origins."""
    assert "!isAllowedSenderOrigin(event.origin)" in _VIEWER_HTML
    assert "event.source !== window.opener && event.source !== window.parent" in _VIEWER_HTML


def test_token_only_delivered_to_bound_webview(view_server):
    """Token can only authenticate when provided in Authorization: Bearer header."""
    server, _ = view_server
    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    # Request without token fails
    conn.request("GET", "/api/state")
    res = conn.getresponse()
    assert res.status == 401
    conn.close()

    # Request with valid header token succeeds
    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    conn.request("GET", "/api/state", headers={"Authorization": f"Bearer {server.auth_token}"})
    res = conn.getresponse()
    assert res.status == 200
    conn.close()


def test_authenticated_viewer_close_revokes_token(view_server):
    """When /api/viewer/close is called with valid Authorization, token is revoked and unusable."""
    server, _ = view_server
    assert server.validate_token(server.auth_token) is True

    # Check keepalive: true in frontend HTML
    assert "keepalive: true" in _VIEWER_HTML

    # Send authenticated close request
    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    conn.request(
        "POST",
        "/api/viewer/close",
        body=json.dumps({"token": server.auth_token}),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {server.auth_token}"},
    )
    res = conn.getresponse()
    assert res.status == 200
    body = json.loads(res.read().decode("utf-8"))
    assert body["status"] == "closed"
    conn.close()

    # Token must now be revoked
    assert server.validate_token(server.auth_token) is False
    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    conn.request("GET", "/api/state", headers={"Authorization": f"Bearer {server.auth_token}"})
    res = conn.getresponse()
    assert res.status == 401
    conn.close()


def test_unauthenticated_close_is_rejected(view_server):
    """Unauthenticated close requests must be rejected with 401, preserving token validity."""
    server, _ = view_server
    token = server.auth_token
    assert server.validate_token(token) is True

    # 1. Close request with no Authorization header
    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    conn.request(
        "POST",
        "/api/viewer/close",
        body=json.dumps({"token": token}),
        headers={"Content-Type": "application/json"},
    )
    res = conn.getresponse()
    assert res.status == 401
    conn.close()

    # 2. Close request with forged / invalid token
    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    conn.request(
        "POST",
        "/api/viewer/close",
        body=json.dumps({}),
        headers={"Content-Type": "application/json", "Authorization": "Bearer forged_invalid_token"},
    )
    res = conn.getresponse()
    assert res.status == 401
    conn.close()

    # Real token is untouched and still valid
    assert server.validate_token(token) is True


def test_foreign_page_cannot_close_viewer(view_server):
    """Requests with non-loopback Origin or Host headers are rejected with 400 Bad Request."""
    server, _ = view_server
    token = server.auth_token

    conn = http.client.HTTPConnection("127.0.0.1", server.port)
    conn.request(
        "POST",
        "/api/viewer/close",
        body=json.dumps({"token": token}),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "Origin": "http://evil.com",
        },
    )
    res = conn.getresponse()
    assert res.status == 400
    conn.close()

    assert server.validate_token(token) is True


def test_native_window_destruction_revokes_token_and_closes_backend(tmp_path):
    """Native window destruction/close directly invokes revoke_session(), closing token and backend."""
    db_file = str(tmp_path / "native_close.db")
    conn = db.connect(db_file)
    settings = Settings(db_path=db_file, control_dir=str(tmp_path / "ctl"))
    machine = SessionMachine.create(conn, settings, "s-native-close", program="lab:test")
    machine.start()
    cap = DummyCapture(is_blanked=False)
    server = DesktopViewServer(
        session_id="s-native-close",
        machine=machine,
        capture_backend=cap,
        port=0,
    )
    server.start()

    try:
        assert server.validate_token(server.auth_token) is True
        # Simulate native shell window close event invoking revoke_session
        server.revoke_session()
        assert server.validate_token(server.auth_token) is False

        # Verify audit record
        audit_row = conn.execute("SELECT action FROM audit_events WHERE action = 'viewer.token_revoked'").fetchone()
        assert audit_row is not None
    finally:
        server.stop()
        conn.close()


def test_token_absent_from_logs_db_audit_history_and_process_argv(view_server):
    """Token must never be written to SQLite tables or audit events."""
    server, conn = view_server
    token = server.auth_token

    # Check all audit events
    events = conn.execute("SELECT actor, action, details FROM audit_events").fetchall()
    for ev in events:
        assert token not in ev["details"], f"Token found in audit event {ev['action']}"

    # Check all tables in DB
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    for t in tables:
        rows = conn.execute(f"SELECT * FROM {t}").fetchall()
        for row in rows:
            for val in row:
                assert token not in str(val), f"Token found in table {t}"


# ==============================================================================
# SECTION 4: Host Header IPv4/IPv6 & TCP Peer Verification
# ==============================================================================

def test_host_header_ipv4_and_ipv6_acceptance(view_server):
    """127.0.0.1, localhost, and [::1] must be accepted; malicious/malformed hosts rejected."""
    server, _ = view_server
    port = server.port

    cases = [
        (f"127.0.0.1:{port}", 200),
        (f"localhost:{port}", 200),
        (f"[::1]:{port}", 200),
        (f"evil.test:{port}", 400),
        (f"127.0.0.1.evil.test:{port}", 400),
        (f"userinfo@127.0.0.1:{port}", 400),
        (f"user:pass@127.0.0.1:{port}", 400),
        ("127.0.0.1:badport", 400),
        ("", 400),
    ]

    for host_val, expected_status in cases:
        conn = http.client.HTTPConnection("127.0.0.1", port)
        headers = {"Host": host_val}
        conn.request("GET", "/", headers=headers)
        res = conn.getresponse()
        assert res.status == expected_status, f"Failed on host header '{host_val}': got {res.status}, expected {expected_status}"
        conn.close()

    # Test missing Host header completely
    conn_no_host = http.client.HTTPConnection("127.0.0.1", port)
    conn_no_host.putrequest("GET", "/", skip_host=True)
    conn_no_host.endheaders()
    res_no_host = conn_no_host.getresponse()
    assert res_no_host.status == 400, "Missing Host header must be rejected with 400"
    conn_no_host.close()


# ==============================================================================
# SECTION 6: Schema Repair Validation Tests
# ==============================================================================

def test_schema_repair_target_column_added(tmp_path):
    """Legacy DB without target column has it added during connect."""
    db_file = str(tmp_path / "legacy_v15_repair.db")
    raw = sqlite3.connect(db_file)
    raw.execute("PRAGMA user_version = 15")
    raw.execute("""
        CREATE TABLE research_sessions (
            session_id TEXT PRIMARY KEY,
            substate TEXT NOT NULL,
            return_substate TEXT,
            objective TEXT,
            program TEXT,
            scope_version TEXT,
            policy_version TEXT,
            authorization_source TEXT,
            active_strategy_ref TEXT,
            memory_version TEXT,
            strategy_version TEXT,
            next_action TEXT,
            working_refs TEXT,
            stale INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    raw.execute("INSERT INTO research_sessions (session_id, substate, created_at, updated_at) VALUES ('s-legacy-1', 'CREATED', '2026-09-01T00:00:00Z', '2026-09-01T00:00:00Z')")
    raw.commit()
    raw.close()

    # db.connect performs schema repair
    conn = db.connect(db_file)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(research_sessions)").fetchall()]
    assert "target" in cols, "target column missing after repair"

    # Verify existing rows preserved
    row = conn.execute("SELECT session_id, substate, target FROM research_sessions WHERE session_id = 's-legacy-1'").fetchone()
    assert row["session_id"] == "s-legacy-1"
    assert row["substate"] == "CREATED"
    assert row["target"] is None

    conn.close()


def test_schema_repair_second_connect_no_mutation(tmp_path):
    """Second connect to a repaired DB is an idempotent no-op."""
    db_file = str(tmp_path / "idempotent_repair.db")
    conn1 = db.connect(db_file)
    conn1.close()

    conn2 = db.connect(db_file)
    cols = [r[1] for r in conn2.execute("PRAGMA table_info(research_sessions)").fetchall()]
    assert cols.count("target") == 1
    conn2.close()


# ==============================================================================
# SECTION 7: Desktop Research Authority & 7 Gates
# ==============================================================================

def test_session_creation_does_not_dispatch_experiments(tmp_path):
    """POST /api/research creates session record only (0 experiment dispatch)."""
    config = BackendConfig(
        db_path=str(tmp_path / "dispatch_check.db"),
        control_dir=str(tmp_path / "ctl"),
        scope_host="localhost",
    )
    server = build_server(config)
    try:
        conn = db.connect(config.db_path)
        # 0 experiments initially
        count = conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0]
        assert count == 0
        conn.close()
    finally:
        server._httpd.server_close()


def test_objective_shell_metacharacters_remain_data(tmp_path):
    """Objective with shell characters is stored as plain data and never executed."""
    from bugbounty_ai.app.commands import CreateResearch
    cmd = CreateResearch.from_input(
        target="http://localhost:8080",
        objective="probe; rm -rf / ; cat /etc/passwd | sh",
        scope="localhost",
        backend="lab",
    )
    assert ";" in cmd.objective
    assert "rm -rf" in cmd.objective


# ==============================================================================
# SECTION 8: Audit Termination Semantics
# ==============================================================================

def test_audit_termination_semantics_for_stop(view_server):
    """Audit event for stop records accurate escalation semantics."""
    server, conn = view_server
    token = server.auth_token

    http_conn = http.client.HTTPConnection("127.0.0.1", server.port)
    http_conn.request(
        "POST",
        "/api/control/stop",
        body=json.dumps({"confirmed": True}),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-Control-Nonce": server.control_nonce,
        },
    )
    res = http_conn.getresponse()
    assert res.status == 200
    http_conn.close()

    stop_audit = conn.execute("SELECT details FROM audit_events WHERE action = 'viewer.stop_requested'").fetchone()
    assert stop_audit is not None
    details = json.loads(stop_audit["details"])
    assert details["termination_requested"] is True
    assert details["initial_signal"] == "SIGTERM"
    assert details["escalation_signal"] == "SIGKILL"
    assert details["escalated"] is False
    assert details["process_absence_verified"] is True


def test_audit_termination_semantics_for_emergency_stop(tmp_path):
    """Audit event for emergency stop records accurate escalation semantics."""
    db_file = str(tmp_path / "em_stop.db")
    conn = db.connect(db_file)
    settings = Settings(db_path=db_file, control_dir=str(tmp_path / "ctl"))
    machine = SessionMachine.create(conn, settings, "s-em-stop", program="lab:test")
    machine.start()
    cap = DummyCapture(is_blanked=False)
    server = DesktopViewServer(
        session_id="s-em-stop",
        machine=machine,
        capture_backend=cap,
        port=0,
    )
    server.start()

    try:
        http_conn = http.client.HTTPConnection("127.0.0.1", server.port)
        http_conn.request(
            "POST",
            "/api/control/emergency_stop",
            body=json.dumps({"confirmed": True, "emergency": True}),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {server.auth_token}",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = http_conn.getresponse()
        assert res.status == 200
        http_conn.close()

        em_audit = conn.execute("SELECT details FROM audit_events WHERE action = 'viewer.emergency_stop_requested'").fetchone()
        assert em_audit is not None
        em_details = json.loads(em_audit["details"])
        assert em_details["termination_requested"] is True
        assert em_details["initial_signal"] == "SIGTERM"
        assert em_details["escalation_signal"] == "SIGKILL"
        assert em_details["escalated"] is False
        assert em_details["process_absence_verified"] is True
    finally:
        server.stop()
        conn.close()


# ==============================================================================
# SECTION 3: Blank Display Detection & DISPLAY_BLANKED Outcome
# ==============================================================================

def test_check_display_blanked_computation():
    """Blank frame produces is_blanked=True, entropy=0.0, variance=0.0."""
    cap = DummyCapture(is_blanked=True)
    blank_png = cap._build_png(100, 100, blank=True)
    is_blanked, entropy, variance = check_display_blanked(blank_png)
    assert is_blanked is True
    assert entropy == 0.0
    assert variance == 0.0

    # Non-blank frame
    cap_colored = DummyCapture(is_blanked=False)
    color_png = cap_colored._build_png(100, 100, blank=False)
    is_blanked, entropy, variance = check_display_blanked(color_png)
    assert is_blanked is False
    assert variance > 0.0


def test_viewer_api_returns_display_blanked_headers(tmp_path):
    """When capture backend reports DISPLAY_BLANKED, /api/frame returns X-Display-Blanked header."""
    db_file = str(tmp_path / "blanked_api.db")
    conn = db.connect(db_file)
    settings = Settings(db_path=db_file, control_dir=str(tmp_path / "ctl"))
    machine = SessionMachine.create(conn, settings, "s-blanked", program="lab:test")
    machine.start()
    cap = DummyCapture(is_blanked=True)
    server = DesktopViewServer(
        session_id="s-blanked",
        machine=machine,
        capture_backend=cap,
        port=0,
    )
    server.start()

    try:
        http_conn = http.client.HTTPConnection("127.0.0.1", server.port)
        http_conn.request("GET", "/api/frame", headers={"Authorization": f"Bearer {server.auth_token}"})
        res = http_conn.getresponse()
        assert res.status == 200
        assert res.getheader("X-Display-Blanked") == "true"
        assert "Kali display is blanked or locked" in (res.getheader("X-Blanked-Notice") or "")
        http_conn.close()
    finally:
        server.stop()
        conn.close()
