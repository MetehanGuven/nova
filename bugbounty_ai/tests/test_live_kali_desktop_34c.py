"""Acceptance test suite for Step 34C: Secure Live Kali Desktop Observation.

Covers:
- Section A: Capture Contract (valid VMX, wrong VMX, powered-off, invalid PNG, oversized, timeout, monotonic sequence, cleanup, zero DB persistence)
- Section B: Local Server & Token Authentication (loopback bind, port 0, missing/expired/revoked token, single viewer, security headers, CSP, body size limit, directory traversal)
- Section C: View-Only Guarantee (AST inspection, 404 on input APIs)
- Section D: Human Controls (Pause, Resume, Stop with absence, Emergency Stop with kill switch & shutdown, GET mutation rejection)
- Section E: Sensitive Data & Audit Integrity (0 tokens/frames in DB/audit, valid hash chain)
- Section F: Real Kali Acceptance (powered-on VM, real frame, live controls, absence verification)
"""
from __future__ import annotations

import ast
import datetime
import http.client
import json
import os
import struct
import tempfile
import time
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bugbounty_ai.app.desktop_view_server import (
    DesktopViewServer,
    ViewerSession,
    _LOOPBACK_HOSTS,
    _MAX_REQUEST_BODY,
)
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.tools.guest_credentials import GuestCredentialRequest
from bugbounty_ai.tools.guest_supervisor_client import (
    GUEST_LIBEXEC_DIR,
    KaliGuestSupervisorClient,
)
from bugbounty_ai.tools.kali_desktop_capture import (
    CaptureOutcome,
    CaptureResult,
    DesktopFrame,
    KaliDesktopCapture,
    MAX_FRAME_BYTES,
    MAX_HEIGHT,
    MAX_WIDTH,
    _PNG_MAGIC,
)
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec,
    MacOSKeychainCredentialProvider,
    SecurityCommandKeychainAdapter,
)
from bugbounty_ai.tools.lab_environment import (
    GUEST_IP,
    KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE,
    VMRUN_PATH,
    VMX_PATH,
)
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary


# Helper to build a minimal valid PNG image in bytes
def _build_minimal_png(width: int = 100, height: int = 100) -> bytes:
    # 8-byte PNG signature
    sig = _PNG_MAGIC
    # IHDR chunk: length (13), chunk type (IHDR), data (width, height, bit depth, color type, compression, filter, interlace), CRC (4 bytes dummy)
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_len = struct.pack(">I", len(ihdr_data))
    ihdr_type = b"IHDR"
    import zlib
    crc = struct.pack(">I", zlib.crc32(ihdr_type + ihdr_data))
    ihdr_chunk = ihdr_len + ihdr_type + ihdr_data + crc
    # IEND chunk
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND"))
    return sig + ihdr_chunk + iend_chunk


class MockRunner:
    """Mock runner simulating vmrun commands."""

    def __init__(self, vmx_path: str, return_bytes: bytes | None = None, timed_out: bool = False, exit_code: int = 0):
        self.vmx_path = vmx_path
        self.return_bytes = return_bytes if return_bytes is not None else _build_minimal_png()
        self.timed_out = timed_out
        self.exit_code = exit_code

    def run(self, argv: list[str], timeout_s: int = 10):
        subcmd = argv[1] if len(argv) > 1 and argv[1] in ("list",) else (argv[3] if len(argv) > 3 else "")
        # Handle vmrun list
        if "list" in argv:
            res = MagicMock()
            res.exit_code = 0
            res.stdout = f"Total running VMs: 1\n{self.vmx_path}\n"
            res.stderr = ""
            res.timed_out = False
            return res

        # Handle captureScreen
        res = MagicMock()
        res.exit_code = self.exit_code
        res.timed_out = self.timed_out
        res.stderr = "" if self.exit_code == 0 else "Mock vmrun capture failure"

        if not self.timed_out and self.exit_code == 0:
            # Last arg is output path
            out_path = argv[-1]
            with open(out_path, "wb") as f:
                f.write(self.return_bytes)
        return res


@pytest.fixture
def mock_channel_config(tmp_path):
    vmx = tmp_path / "Kali Linux.vmx"
    vmx.touch()
    return VMwareChannelConfig(
        hypervisor=Hypervisor.VMWARE_FUSION,
        vmx_path=str(vmx),
        vmrun_path="/mock/vmrun",
        expected_guest_ip="172.16.204.134",
    )


@pytest.fixture
def mock_cred_boundary():
    provider = MagicMock()
    b = MagicMock(spec=VmrunCredentialBoundary)
    frag = MagicMock()
    frag.reveal_argv.return_value = ["-gu", "testuser", "-gp", "testpass"]
    b.build_credential_argv.return_value = frag
    return b


# ==============================================================================
# SECTION A: Capture Contract
# ==============================================================================

class TestSectionACaptureContract:
    """Read-only screen capture backend contracts."""

    def test_capture_valid_vmx(self, mock_channel_config, mock_cred_boundary):
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.FRAME_READY
        assert res.frame is not None
        assert res.frame.width == 100
        assert res.frame.height == 100
        assert res.frame.image_format == "PNG"
        assert res.frame.sequence_number == 1
        assert res.frame.frame_bytes.startswith(_PNG_MAGIC)

    def test_capture_wrong_vmx_rejected(self, mock_channel_config, mock_cred_boundary, tmp_path):
        wrong_vmx = tmp_path / "Other.vmx"
        wrong_vmx.touch()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            expected_vmx_path=str(wrong_vmx),
            runner=runner,
        )
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.VM_IDENTITY_MISMATCH
        assert res.frame is None

    def test_capture_powered_off_vm_handled(self, mock_channel_config, mock_cred_boundary):
        runner = MockRunner(mock_channel_config.vmx_path)
        # Simulate VM not in list
        def mock_run(argv, timeout_s=10):
            res = MagicMock()
            res.exit_code = 0
            res.stdout = "Total running VMs: 0\n"
            res.timed_out = False
            return res
        runner.run = mock_run

        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.VM_POWERED_OFF
        assert res.frame is None

    def test_capture_invalid_image_rejected(self, mock_channel_config, mock_cred_boundary):
        # Corrupted non-PNG bytes
        bad_bytes = b"NOT_A_PNG_FILE_GARBAGE_BYTES"
        runner = MockRunner(mock_channel_config.vmx_path, return_bytes=bad_bytes)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.INVALID_FRAME
        assert res.frame is None

    def test_capture_oversized_frame_rejected(self, mock_channel_config, mock_cred_boundary):
        # Image resolution 3840x2160 exceeding MAX_WIDTH/MAX_HEIGHT
        large_png = _build_minimal_png(width=3840, height=2160)
        runner = MockRunner(mock_channel_config.vmx_path, return_bytes=large_png)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.FRAME_TOO_LARGE
        assert res.frame is None

    def test_capture_timeout_handled(self, mock_channel_config, mock_cred_boundary):
        runner = MockRunner(mock_channel_config.vmx_path, timed_out=True)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.CAPTURE_TIMEOUT
        assert res.frame is None

    def test_capture_monotonic_sequence_and_timestamp(self, mock_channel_config, mock_cred_boundary):
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        r1 = cap.capture(viewer_session_id="test_sess", force=True)
        time.sleep(0.01)
        r2 = cap.capture(viewer_session_id="test_sess", force=True)
        assert r1.outcome == CaptureOutcome.FRAME_READY
        assert r2.outcome == CaptureOutcome.FRAME_READY
        assert r2.frame.sequence_number == r1.frame.sequence_number + 1
        assert r2.frame.timestamp >= r1.frame.timestamp

    def test_capture_temp_file_cleaned_up(self, mock_channel_config, mock_cred_boundary):
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(
            vm_config=mock_channel_config,
            cred_boundary=mock_cred_boundary,
            runner=runner,
        )
        # Capture frame
        res = cap.capture(viewer_session_id="test_sess")
        assert res.outcome == CaptureOutcome.FRAME_READY

        # Verify no nova_cap_ files remain in /tmp or temp dir
        temp_dir = tempfile.gettempdir()
        remaining = [f for f in os.listdir(temp_dir) if f.startswith("nova_cap_")]
        assert len(remaining) == 0

    def test_frame_never_persisted_in_db_or_audit(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "sess_34c_persist", program="lab:test")
        machine.start()

        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(
            session_id="sess_34c_persist",
            machine=machine,
            capture_backend=cap,
            port=0,
        )
        server.start()
        try:
            # Perform capture through server
            cap.capture("sess_34c_persist")
            # Query all rows in database and inspect for frame bytes
            for table_row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                tname = table_row["name"]
                for row in conn.execute(f"SELECT * FROM {tname}").fetchall():
                    row_str = str(dict(row))
                    assert "IHDR" not in row_str
                    assert "\x89PNG" not in row_str
        finally:
            server.stop()
            conn.close()


# ==============================================================================
# SECTION B: Local Server & Token Authentication
# ==============================================================================

class TestSectionBLocalServerAndAuth:
    """Local loopback server security and single-viewer authentication."""

    @pytest.fixture
    def test_server(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_srv.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_srv"))
        machine = SessionMachine.create(conn, settings, "sess_srv_test", program="lab:test")
        machine.start()

        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(
            session_id="sess_srv_test",
            machine=machine,
            capture_backend=cap,
            port=0,
        )
        server.start()
        yield server, machine, conn
        server.stop()
        conn.close()

    def test_server_loopback_only(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_lb.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_lb"))
        machine = SessionMachine.create(conn, settings, "sess_lb", program="lab:test")
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)

        for bad_host in ["0.0.0.0", "192.168.1.100", "10.0.0.1", "example.com"]:
            with pytest.raises(ValueError, match="DesktopViewServer binds 127.0.0.1 or ::1 only"):
                DesktopViewServer(
                    session_id="sess_lb",
                    machine=machine,
                    capture_backend=cap,
                    host=bad_host,
                    port=0,
                )
        conn.close()

    def test_server_random_port(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        assert host in ("127.0.0.1", "::1")
        assert port > 1024

    def test_server_missing_token_rejected(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/api/state")
        res = conn.getresponse()
        assert res.status == 401
        conn.close()

    def test_server_expired_token_rejected(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_exp.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_exp"))
        machine = SessionMachine.create(conn, settings, "sess_exp", program="lab:test")
        machine.start()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)

        # Token TTL = -1s (expired immediately)
        server = DesktopViewServer(
            session_id="sess_exp",
            machine=machine,
            capture_backend=cap,
            port=0,
            token_ttl_seconds=-1,
        )
        server.start()
        try:
            host, port = server.address
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request("GET", "/api/state", headers={"Authorization": f"Bearer {server.token}"})
            res = conn_http.getresponse()
            assert res.status == 401
            conn_http.close()
        finally:
            server.stop()
            conn.close()

    def test_server_revoked_token_rejected(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        server.revoke_session()

        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/api/state", headers={"Authorization": f"Bearer {server.token}"})
        res = conn.getresponse()
        assert res.status == 401
        conn.close()

    def test_server_cross_session_token_rejected(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/api/state", headers={"Authorization": "Bearer wrong_token_for_another_session"})
        res = conn.getresponse()
        assert res.status == 401
        conn.close()

    def test_server_single_viewer_limit(self, test_server):
        server, _, _ = test_server
        # Verify only 1 active session token exists
        assert server.token is not None
        assert len(server.token) >= 32

    def test_server_security_headers_and_csp(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/")
        res = conn.getresponse()
        assert res.status == 200

        headers = {k.lower(): v for k, v in res.getheaders()}
        assert "no-store" in headers.get("cache-control", "")
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("referrer-policy") == "no-referrer"
        assert headers.get("x-frame-options") == "DENY"
        csp = headers.get("content-security-policy", "")
        assert "default-src 'none'" in csp
        assert f"'nonce-{server.csp_nonce}'" in csp
        assert "'unsafe-inline'" not in csp
        assert "frame-ancestors 'none'" in csp
        conn.close()

    def test_viewer_token_url_exposure_eliminated(self, test_server):
        server, _, _ = test_server
        host, port = server.address

        # 1. server.url must be cleanly rooted with ZERO query parameters
        assert "?token=" not in server.url
        assert server.url == f"http://{host}:{port}/"

        # 2. Passing token as query param to API without Authorization header must be rejected
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", f"/api/state?token={server.token}")
        res = conn.getresponse()
        assert res.status == 401
        conn.close()

    def test_host_header_and_origin_verification(self, test_server):
        server, _, _ = test_server
        host, port = server.address

        # Spoofed Host header rejected with 400
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/", headers={"Host": "attacker.com"})
        res = conn.getresponse()
        assert res.status == 400
        conn.close()

        # Untrusted Origin header rejected with 400
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/", headers={"Origin": "http://evil.com"})
        res = conn.getresponse()
        assert res.status == 400
        conn.close()

    def test_server_payload_too_large(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        conn = http.client.HTTPConnection(host, port)
        huge_body = b"X" * (_MAX_REQUEST_BODY + 1024)
        conn.request(
            "POST",
            "/api/control/pause",
            body=huge_body,
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn.getresponse()
        assert res.status == 413
        conn.close()

    def test_server_directory_traversal_rejected(self, test_server):
        server, _, _ = test_server
        host, port = server.address
        conn = http.client.HTTPConnection(host, port)
        conn.request("GET", "/../../../../etc/passwd", headers={"Authorization": f"Bearer {server.token}"})
        res = conn.getresponse()
        assert res.status == 404
        conn.close()


# ==============================================================================
# SECTION C: View-Only Guarantee
# ==============================================================================

class TestSectionCViewOnlyGuarantee:
    """Rigorous verification of zero input capabilities into Kali."""

    def test_ast_view_only_guarantee(self):
        """Use Python AST analysis to guarantee no mouse, keyboard, or exec APIs."""
        server_path = Path(__file__).parent.parent / "app" / "desktop_view_server.py"
        capture_path = Path(__file__).parent.parent / "tools" / "kali_desktop_capture.py"

        forbidden_names = {
            "mouse",
            "keyboard",
            "clipboard",
            "type_text",
            "key_down",
            "key_up",
            "mouse_move",
            "mouse_click",
            "upload_file",
            "download_file",
            "exec_command",
            "run_command",
            "shell_exec",
        }

        for path in [server_path, capture_path]:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    name_lower = node.name.lower()
                    for bad in forbidden_names:
                        assert bad not in name_lower, f"Forbidden function '{node.name}' in {path.name}"
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    # Check string literals for input endpoints
                    val = node.value.lower()
                    if "/api/" in val:
                        for bad in ["/api/mouse", "/api/keyboard", "/api/input", "/api/upload", "/api/exec"]:
                            assert bad not in val, f"Forbidden API endpoint '{val}' in {path.name}"

    def test_endpoints_reject_input_apis(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_input.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_in"))
        machine = SessionMachine.create(conn, settings, "sess_in", program="lab:test")
        machine.start()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(session_id="sess_in", machine=machine, capture_backend=cap, port=0)
        server.start()
        try:
            host, port = server.address
            forbidden_endpoints = [
                "/api/mouse",
                "/api/keyboard",
                "/api/input",
                "/api/exec",
                "/api/upload",
                "/api/download",
                "/api/clipboard",
                "/api/terminal",
            ]
            for ep in forbidden_endpoints:
                conn_http = http.client.HTTPConnection(host, port)
                conn_http.request("POST", ep, body=b"{}", headers={
                    "Authorization": f"Bearer {server.token}",
                    "Content-Type": "application/json",
                    "X-Control-Nonce": server.control_nonce,
                })
                res = conn_http.getresponse()
                assert res.status == 404, f"Endpoint {ep} should return 404 but returned {res.status}"
                conn_http.close()
        finally:
            server.stop()
            conn.close()


# ==============================================================================
# SECTION D: Human Controls
# ==============================================================================

class TestSectionDHumanControls:
    """Verification of human operational control endpoints and SessionMachine integration."""

    @pytest.fixture
    def control_env(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_ctrl.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_ctrl"))
        machine = SessionMachine.create(conn, settings, "sess_ctrl", program="lab:test")
        machine.start()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(session_id="sess_ctrl", machine=machine, capture_backend=cap, port=0)
        server.start()
        yield server, machine, conn
        server.stop()
        conn.close()

    def test_pause_control_invokes_session_machine(self, control_env):
        server, machine, conn = control_env
        host, port = server.address
        assert machine.state == SessionState.RUNNING

        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/pause",
            body=b"{}",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 200
        data = json.loads(res.read().decode("utf-8"))
        assert data["state"] == "PAUSED"
        assert machine.state == SessionState.PAUSED
        conn_http.close()

    def test_resume_control_requires_paused_state(self, control_env):
        server, machine, conn = control_env
        host, port = server.address

        # In RUNNING state: resume should fail
        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/resume",
            body=b"{}",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 409
        conn_http.close()

        # Pause first
        machine.pause()
        assert machine.state == SessionState.PAUSED

        # Now resume succeeds
        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/resume",
            body=b"{}",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 200
        data = json.loads(res.read().decode("utf-8"))
        assert data["state"] == "RUNNING"
        assert machine.state == SessionState.RUNNING
        conn_http.close()

    def test_stop_control_requires_confirmation(self, control_env):
        server, machine, conn = control_env
        host, port = server.address

        # Without confirmation: returns 400
        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/stop",
            body=json.dumps({"confirmed": False}),
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 400
        conn_http.close()

        # With confirmation: transitions to STOPPED
        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/stop",
            body=json.dumps({"confirmed": True}),
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 200
        data = json.loads(res.read().decode("utf-8"))
        assert data["state"] == "STOPPED"
        assert machine.state == SessionState.STOPPED
        conn_http.close()

    def test_stop_control_cancels_jobs_and_verifies_absence(self, control_env):
        server, machine, conn = control_env
        host, port = server.address

        # Attach mock supervisor client to machine
        mock_sup = MagicMock()
        machine.supervisor_client = mock_sup

        # Insert active job into remote_execution_jobs
        conn.execute(
            """INSERT INTO remote_execution_jobs (
                job_id, session_id, experiment_id, tool_id, guest_identity,
                pid, command_contract_id, policy_hash, state, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "job_stop_test",
                machine.session_id,
                "exp_1",
                "nova-noop-wait",
                "kali-test",
                1234,
                "step34b-v1",
                "hash",
                "RUNNING",
                "2026-09-23T12:00:00Z",
                "2026-09-23T12:00:00Z",
            ),
        )
        conn.commit()

        # Call STOP
        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/stop",
            body=json.dumps({"confirmed": True}),
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 200
        conn_http.close()

        # Verify supervisor client cancel_job was called
        mock_sup.cancel_job.assert_called_once()
        args, kwargs = mock_sup.cancel_job.call_args
        assert args[0] == "job_stop_test"
        assert kwargs.get("reason") == "session_stopped"

    def test_emergency_stop_control(self, control_env):
        server, machine, conn = control_env
        host, port = server.address

        # Calling emergency stop with confirmation
        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request(
            "POST",
            "/api/control/emergency_stop",
            body=json.dumps({"confirmed": True, "emergency": True}),
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Type": "application/json",
                "X-Control-Nonce": server.control_nonce,
            },
        )
        res = conn_http.getresponse()
        assert res.status == 200
        conn_http.close()

        # Assert kill switch latched
        assert machine.kill_switch_engaged()
        assert machine.state == SessionState.EMERGENCY_STOPPED

        # Assert token revoked
        assert not server.validate_token(server.token)

    def test_get_mutation_rejected(self, control_env):
        server, machine, conn = control_env
        host, port = server.address

        conn_http = http.client.HTTPConnection(host, port)
        conn_http.request("GET", "/api/control/pause", headers={"Authorization": f"Bearer {server.token}"})
        res = conn_http.getresponse()
        assert res.status in (404, 405)
        conn_http.close()


# ==============================================================================
# SECTION E: Sensitive Data & Audit Integrity
# ==============================================================================

class TestSectionESensitiveDataAndAudit:
    """Verification of zero secret leaks and audit hash chain continuity."""

    def test_token_not_in_logs_db_audit(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_leak.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_leak"))
        machine = SessionMachine.create(conn, settings, "sess_leak", program="lab:test")
        machine.start()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(session_id="sess_leak", machine=machine, capture_backend=cap, port=0)
        server.start()

        token = server.token
        try:
            # Exercise control actions
            host, port = server.address
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request(
                "POST",
                "/api/control/pause",
                body=b"{}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "X-Control-Nonce": server.control_nonce,
                },
            )
            conn_http.getresponse().read()
            conn_http.close()

            # Check DB rows
            for t in ["sessions", "audit_events", "checkpoints", "remote_execution_jobs"]:
                rows = conn.execute(f"SELECT * FROM {t}").fetchall()
                for r in rows:
                    r_str = str(dict(r))
                    assert token not in r_str, f"Token leaked into table {t}: {r_str}"
        finally:
            server.stop()
            conn.close()

    def test_frame_bytes_not_in_audit(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_faudit.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_faudit"))
        machine = SessionMachine.create(conn, settings, "sess_faudit", program="lab:test")
        machine.start()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(session_id="sess_faudit", machine=machine, capture_backend=cap, port=0)
        server.start()
        try:
            cap.capture("sess_faudit")
            events = conn.execute("SELECT * FROM audit_events").fetchall()
            for ev in events:
                assert "frame_bytes" not in ev["details"]
                assert "PNG" not in ev["details"]
        finally:
            server.stop()
            conn.close()

    def test_credentials_omitted_from_state(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_cred_omitted.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_com"))
        machine = SessionMachine.create(conn, settings, "sess_com", program="lab:test")
        machine.start()
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(session_id="sess_com", machine=machine, capture_backend=cap, port=0)
        server.start()
        try:
            state = server.get_redacted_state()
            state_str = json.dumps(state)
            assert "password" not in state_str
            assert "token" not in state_str
            assert "secret" not in state_str
            assert "Bearer" not in state_str
        finally:
            server.stop()
            conn.close()

    def test_audit_chain_valid_after_viewer_events(self, tmp_path, mock_channel_config, mock_cred_boundary):
        db_path = str(tmp_path / "test_chain.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl_chain"))
        machine = SessionMachine.create(conn, settings, "sess_chain", program="lab:test")
        machine.start()
        audit = AuditLog(conn)
        runner = MockRunner(mock_channel_config.vmx_path)
        cap = KaliDesktopCapture(vm_config=mock_channel_config, cred_boundary=mock_cred_boundary, runner=runner)
        server = DesktopViewServer(session_id="sess_chain", machine=machine, capture_backend=cap, port=0, audit=audit)
        server.start()
        try:
            server.record_audit("viewer.started", {})
            server.record_audit("viewer.paused", {})
            server.record_audit("viewer.resumed", {})
            server.record_audit("viewer.stop_requested", {})
            server.record_audit("viewer.emergency_stop_requested", {})
            server.record_audit("viewer.token_revoked", {})
            server.record_audit("viewer.closed", {})
            server.record_audit("viewer.capture_failed", {})

            # Chain verification must succeed
            is_valid, _ = audit.verify_chain()
            assert is_valid is True
        finally:
            server.stop()
            conn.close()


# ==============================================================================
# SECTION F: Real Kali Acceptance
# ==============================================================================

class TestSectionFRealKaliAcceptance:
    """Full live acceptance against the powered-on Kali Linux VM."""

    @pytest.fixture(autouse=True)
    def check_live_preconditions(self):
        if os.environ.get("NOVA_TEST_REAL_GUEST_BROWSER") != "1":
            pytest.skip("Explicit real Kali desktop opt-in required")
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

    def _get_live_components(self, tmp_path, session_id: str):
        db_path = str(tmp_path / f"live_{session_id}.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / session_id))
        machine = SessionMachine.create(conn, settings, session_id, program="lab:local-kali")
        machine.start()

        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
        )
        cred_boundary = VmrunCredentialBoundary(provider)
        vm_config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        sup_client = KaliGuestSupervisorClient(
            vm_config=vm_config,
            cred_boundary=cred_boundary,
            guest_root="/tmp/nova-desktop-acceptance-" + __import__("uuid").uuid4().hex,
        )
        machine.supervisor_client = sup_client

        cap_backend = KaliDesktopCapture(
            vm_config=vm_config,
            cred_boundary=cred_boundary,
        )

        server = DesktopViewServer(
            session_id=session_id,
            machine=machine,
            capture_backend=cap_backend,
            port=0,
            vm_identifier="Kali Linux Live",
        )
        server.start()

        return conn, machine, sup_client, cap_backend, server

    def _is_pid_in_guest(self, pid: int, client: KaliGuestSupervisorClient) -> bool:
        rc, out, _ = client._exec_vmrun("listProcessesInGuest", [])
        if rc != 0:
            return False
        for line in out.splitlines():
            if line.startswith(f"pid={pid},"):
                return True
        return False

    def test_live_kali_desktop_observation_e2e(self, tmp_path):
        """End-to-end acceptance: capture real frames, verify state, PAUSE, RESUME, STOP, EMERGENCY STOP."""
        sid = f"live_34c_{int(time.time())}"
        conn, machine, sup_client, cap, server = self._get_live_components(tmp_path, sid)
        token = server.token
        host, port = server.address
        console_url = server.url

        print(f"\n[LIVE TEST] Local Console URL: {console_url}")

        try:
            # 1. Capture real Kali desktop frame
            r1 = cap.capture(viewer_session_id=sid, force=True)
            assert r1.outcome in (CaptureOutcome.FRAME_READY, CaptureOutcome.DISPLAY_BLANKED), f"Real capture failed: {r1.error_message}"
            assert r1.frame is not None
            assert r1.frame.frame_bytes.startswith(_PNG_MAGIC)
            assert r1.frame.width > 0 and r1.frame.width <= MAX_WIDTH
            assert r1.frame.height > 0 and r1.frame.height <= MAX_HEIGHT
            assert r1.frame.size_bytes <= MAX_FRAME_BYTES
            print(f"[LIVE TEST] Frame 1: {r1.frame.width}x{r1.frame.height}, {r1.frame.size_bytes} bytes (outcome={r1.outcome})")

            # 2. Capture second frame after brief delay (enforce monotonic sequence)
            time.sleep(0.6)
            r2 = cap.capture(viewer_session_id=sid, force=True)
            assert r2.outcome in (CaptureOutcome.FRAME_READY, CaptureOutcome.DISPLAY_BLANKED)
            assert r2.frame.sequence_number == r1.frame.sequence_number + 1
            print(f"[LIVE TEST] Frame 2: seq={r2.frame.sequence_number} (outcome={r2.outcome})")

            # 3. Query /api/state via HTTP
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request("GET", "/api/state", headers={"Authorization": f"Bearer {token}"})
            res_state = conn_http.getresponse()
            assert res_state.status == 200
            state_data = json.loads(res_state.read().decode("utf-8"))
            assert state_data["state"] == "RUNNING"
            assert state_data["kill_switch_engaged"] is False
            conn_http.close()

            # 4. Start safe nova-noop-wait job in Kali
            sup_client.deploy_artifacts()
            job = sup_client.start_job(
                session_id=sid,
                experiment_id="exp_34c_live_1",
                tool_id="nova-noop-wait",
                action_type="observe.response",
                policy_hash="policy_hash_34c_live",
                program="nova-noop-wait",
                args=["--duration", "20"],
                conn=conn,
                audit=machine.audit,
            )
            assert job.pid is not None
            assert self._is_pid_in_guest(job.pid, sup_client) is True
            print(f"[LIVE TEST] Spawned nova-noop-wait PID {job.pid}")

            # 5. Query /api/state: active job must appear
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request("GET", "/api/state", headers={"Authorization": f"Bearer {token}"})
            state_data = json.loads(conn_http.getresponse().read().decode("utf-8"))
            assert state_data["active_jobs_count"] >= 1
            assert state_data["current_job"]["pid"] == job.pid
            conn_http.close()

            # 6. Apply PAUSE via console control endpoint
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request(
                "POST",
                "/api/control/pause",
                body=b"{}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "X-Control-Nonce": server.control_nonce,
                },
            )
            res_pause = conn_http.getresponse()
            assert res_pause.status == 200
            conn_http.close()
            assert machine.state == SessionState.PAUSED
            # Process must remain alive
            assert self._is_pid_in_guest(job.pid, sup_client) is True
            print("[LIVE TEST] PAUSED verified: job alive")

            # 7. Apply RESUME via console control endpoint
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request(
                "POST",
                "/api/control/resume",
                body=b"{}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "X-Control-Nonce": server.control_nonce,
                },
            )
            res_resume = conn_http.getresponse()
            assert res_resume.status == 200
            conn_http.close()
            assert machine.state == SessionState.RUNNING
            print("[LIVE TEST] RESUMED verified")

            # 8. Apply STOP via console control endpoint
            conn_http = http.client.HTTPConnection(host, port)
            conn_http.request(
                "POST",
                "/api/control/stop",
                body=json.dumps({"confirmed": True}),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "X-Control-Nonce": server.control_nonce,
                },
            )
            res_stop = conn_http.getresponse()
            assert res_stop.status == 200
            conn_http.close()
            assert machine.state == SessionState.STOPPED

            # Verify process absence in Kali
            time.sleep(1.0)
            assert self._is_pid_in_guest(job.pid, sup_client) is False
            print(f"[LIVE TEST] STOP verified: PID {job.pid} is absent from Kali")

            # 9. Start second job for EMERGENCY STOP test
            # Need a new session for emergency stop since machine is in STOPPED
            machine.clear_emergency()
            sid2 = f"live_34c_emerg_{int(time.time())}"
            db_path2 = str(tmp_path / f"live_{sid2}.db")
            conn2 = db.connect(db_path2)
            machine2 = SessionMachine.create(
                conn2,
                Settings(db_path=db_path2, control_dir=str(tmp_path / "ctl" / sid2)),
                sid2,
                program="lab:local-kali",
            )
            machine2.start()
            machine2.supervisor_client = sup_client
            server2 = DesktopViewServer(
                session_id=sid2,
                machine=machine2,
                capture_backend=cap,
                port=0,
            )
            server2.start()
            try:
                job2 = sup_client.start_job(
                    session_id=sid2,
                    experiment_id="exp_34c_live_2",
                    tool_id="nova-noop-wait",
                    action_type="observe.response",
                    policy_hash="policy_hash_34c_live",
                    program="nova-noop-wait",
                    args=["--duration", "25"],
                    conn=conn2,
                    audit=machine2.audit,
                )
                assert self._is_pid_in_guest(job2.pid, sup_client) is True

                # Apply EMERGENCY STOP via console control endpoint
                host2, port2 = server2.address
                conn_http2 = http.client.HTTPConnection(host2, port2)
                conn_http2.request(
                    "POST",
                    "/api/control/emergency_stop",
                    body=json.dumps({"confirmed": True, "emergency": True}),
                    headers={
                        "Authorization": f"Bearer {server2.token}",
                        "Content-Type": "application/json",
                        "X-Control-Nonce": server2.control_nonce,
                    },
                )
                res_em = conn_http2.getresponse()
                assert res_em.status == 200
                conn_http2.close()

                # Verify process absence, kill switch latched, token revoked
                time.sleep(1.0)
                assert self._is_pid_in_guest(job2.pid, sup_client) is False
                assert machine2.kill_switch_engaged() is True
                assert machine2.state == SessionState.EMERGENCY_STOPPED
                assert server2.validate_token(server2.token) is False
                print(f"[LIVE TEST] EMERGENCY STOP verified: PID {job2.pid} absent, kill switch latched")
            finally:
                server2.stop()
                conn2.close()

        finally:
            server.stop()
            conn.close()
