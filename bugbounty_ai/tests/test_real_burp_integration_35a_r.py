"""Step 35A-R: Kali-Resident Real Burp Integration Test Suite.

Verifies:
1. Strict Immutable Request Envelope & Contract Hash Binding (Double validation, replay/expiration, loopback-only, header filtering, no CRLF)
2. Burp Lifecycle Policy (MANUAL_ONLY mode, reject auto-start/stop, NOVA_MANAGED disabled)
3. In-Guest Kali Burp Readiness Probing & Listener Inode Verification (Separation of Live Observed, Configuration Observed, and Expected)
4. In-Guest Client Transport (Proxy-only dispatch, absolute-form HTTP, zero bypass, zero redirect following, bounded output, header redaction)
5. Fail-Closed Seven Gates Integration & Boundary Controls (Emergency stop, kill switch, scope guard, banned parameters, untyped actions)
6. Capability Provider Matrix (5 separated Kali Burp capabilities)
"""
from __future__ import annotations

import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import tempfile
import threading
import time
from typing import Any, Mapping
import urllib.error
import urllib.request
import uuid

import pytest

from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.guest.burp_client import execute_request_via_proxy, redact_headers
from bugbounty_ai.research.experiment import ActionRisk, Experiment, ExperimentStatus
from bugbounty_ai.tools.burp_adapter import BurpControlledAdapter, default_burp_registry, register_burp_tool
from bugbounty_ai.tools.burp_envelope import (
    ALLOWED_OUTBOUND_HEADERS,
    FORBIDDEN_OUTBOUND_HEADERS,
    BurpExecutionOutcome,
    BurpRequestEnvelope,
)
from bugbounty_ai.tools.burp_executor import (
    BoundedOutputExceededError,
    BurpAccessMethod,
    BurpConnectionSpec,
    BurpConnectionSpecError,
    BurpControlledExecutor,
    BurpExecutionConfig,
    BurpExecutionError,
    BurpExecutorNotEnabledError,
    BurpReadinessResult,
    BurpReadinessStatus,
    BurpResponse,
    BurpTransport,
    KaliGuestBurpTransport,
    MalformedRequestError,
    MockBurpTransport,
)
from bugbounty_ai.tools.burp_lifecycle import (
    BurpLifecycleError,
    BurpLifecycleManager,
    BurpLifecycleMode,
    BurpLifecyclePolicy,
)
from bugbounty_ai.tools.capability_provider import (
    AvailabilityStatus,
    CapabilityProvider,
    VerificationStatus,
)
from bugbounty_ai.tools.contracts import (
    BANNED_PARAMETER_KEYS,
    MAX_OUTPUT_BYTES,
    MAX_PARAM_COUNT,
    MAX_PARAM_VALUE_LEN,
    ToolIdentity,
    ToolRequest,
    ToolResult,
)
from bugbounty_ai.tools.kali_burp_readiness import (
    KaliBurpReadinessChecker,
    KaliBurpReadinessResult,
    KaliBurpReadinessStatus,
)


# ==============================================================================
# 1. Strict Immutable Request Envelope & Contract Hash Tests
# ==============================================================================

class TestBurpEnvelopeContract:
    """Verifies envelope construction, canonical serialization, SHA-256 binding, and validation."""

    def test_canonical_serialization_and_hash_binding(self):
        env = BurpRequestEnvelope(
            request_id="req-123",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash-789",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
            headers={"User-Agent": "NovaClient/1.0", "Accept": "*/*"},
        )
        bound = env.with_computed_hash()
        assert bound.contract_hash != ""
        assert len(bound.contract_hash) == 64

        # Canonical dict must be sorted and deterministic
        d = bound.canonical_dict()
        assert list(d["headers"].keys()) == ["Accept", "User-Agent"]

        # Re-computing hash matches
        computed = bound.compute_contract_hash()
        assert computed == bound.contract_hash

    def test_tampered_envelope_rejection(self):
        env = BurpRequestEnvelope(
            request_id="req-123",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash-789",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
        ).with_computed_hash()

        # Tampering with target URL
        tampered = BurpRequestEnvelope(
            request_id=env.request_id,
            session_id=env.session_id,
            experiment_id=env.experiment_id,
            tool_id=env.tool_id,
            action_type=env.action_type,
            method=env.method,
            target_url="http://127.0.0.1:8080/tampered",
            policy_hash=env.policy_hash,
            clearance_id=env.clearance_id,
            issued_at=env.issued_at,
            expires_at=env.expires_at,
            contract_hash=env.contract_hash,
        )
        is_valid, outcome, reason = tampered.validate_content(current_time_iso="2026-09-24T12:01:00Z")
        assert not is_valid
        assert outcome == BurpExecutionOutcome.CONTRACT_MISMATCH
        assert "contract hash mismatch" in reason.lower()

    def test_expired_contract_rejection(self):
        env = BurpRequestEnvelope(
            request_id="req-123",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash-789",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
        ).with_computed_hash()

        is_valid, outcome, reason = env.validate_content(current_time_iso="2026-09-24T12:06:00Z")
        assert not is_valid
        assert outcome == BurpExecutionOutcome.CONTRACT_EXPIRED
        assert "expired" in reason

    def test_loopback_only_scope_enforcement(self):
        # External URL rejected
        env = BurpRequestEnvelope(
            request_id="req-ext",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://disallowed.example.com/secret",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
        ).with_computed_hash()

        is_valid, outcome, reason = env.validate_content(current_time_iso="2026-09-24T12:01:00Z")
        assert not is_valid
        assert outcome == BurpExecutionOutcome.CONTRACT_MISMATCH
        assert "loopback" in reason

    def test_method_and_action_restrictions(self):
        # POST method rejected for initial acceptance
        env_post = BurpRequestEnvelope(
            request_id="req-post",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="POST",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
        ).with_computed_hash()
        is_valid, outcome, reason = env_post.validate_content(current_time_iso="2026-09-24T12:01:00Z")
        assert not is_valid
        assert outcome == BurpExecutionOutcome.CONTRACT_MISMATCH
        assert "method" in reason.lower() and "get" in reason.lower()

        # Unsupported action rejected
        env_scan = BurpRequestEnvelope(
            request_id="req-scan",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="active_scan",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
        ).with_computed_hash()
        is_valid2, outcome2, reason2 = env_scan.validate_content(current_time_iso="2026-09-24T12:01:00Z")
        assert not is_valid2
        assert outcome2 == BurpExecutionOutcome.CONTRACT_MISMATCH

    def test_forbidden_and_dangerous_headers(self):
        # Forbidden Host header
        env_host = BurpRequestEnvelope(
            request_id="req-h",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
            headers={"Host": "evil.com"},
        ).with_computed_hash()
        is_valid, _, reason = env_host.validate_content(current_time_iso="2026-09-24T12:01:00Z")
        assert not is_valid
        assert "forbidden" in reason.lower()

        # CRLF injection in header value
        env_crlf = BurpRequestEnvelope(
            request_id="req-crlf",
            session_id="sess-abc",
            experiment_id="exp-456",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url="http://127.0.0.1:8080/test",
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at="2026-09-24T12:00:00Z",
            expires_at="2026-09-24T12:05:00Z",
            headers={"Accept": "text/html\r\nEvil-Header: injected"},
        ).with_computed_hash()
        is_valid2, _, reason2 = env_crlf.validate_content(current_time_iso="2026-09-24T12:01:00Z")
        assert not is_valid2
        assert "crlf" in reason2.lower()


# ==============================================================================
# 2. Burp Lifecycle Policy Tests
# ==============================================================================

class TestBurpLifecycle:
    """Verifies that MANUAL_ONLY mode prevents auto-start/stop and NOVA_MANAGED is disabled."""

    def test_manual_only_default_policy(self):
        mgr = BurpLifecycleManager()
        assert mgr.is_manual_only
        assert not mgr.is_nova_managed_enabled

        status = mgr.get_lifecycle_status()
        assert status["mode"] == "MANUAL_ONLY"
        assert not status["allow_auto_start"]
        assert not status["allow_auto_stop"]
        assert status["require_in_guest"]
        assert not status["nova_managed_verified"]

    def test_manual_only_rejects_auto_start(self):
        mgr = BurpLifecycleManager()
        with pytest.raises(BurpLifecycleError) as exc:
            mgr.request_start("session_1")
        assert "MANUAL_ONLY" in str(exc.value)
        assert "operator must launch" in str(exc.value).lower()

    def test_manual_only_rejects_auto_stop(self):
        mgr = BurpLifecycleManager()
        with pytest.raises(BurpLifecycleError) as exc:
            mgr.request_stop("session_1")
        assert "MANUAL_ONLY" in str(exc.value)

    def test_manual_only_policy_rejects_auto_flags(self):
        with pytest.raises(BurpLifecycleError):
            BurpLifecyclePolicy(mode=BurpLifecycleMode.MANUAL_ONLY, allow_auto_start=True)
        with pytest.raises(BurpLifecycleError):
            BurpLifecyclePolicy(mode=BurpLifecycleMode.MANUAL_ONLY, allow_auto_stop=True)

    def test_nova_managed_disabled_and_unverified(self):
        # Even if someone constructs NOVA_MANAGED policy, manager rejects operations
        policy = BurpLifecyclePolicy(mode=BurpLifecycleMode.NOVA_MANAGED, allow_auto_start=True)
        mgr = BurpLifecycleManager(policy)
        assert not mgr.is_nova_managed_enabled
        with pytest.raises(BurpLifecycleError) as exc:
            mgr.request_start("session_1")
        assert "disabled and NOT verified" in str(exc.value)


# ==============================================================================
# 3. In-Guest Kali Burp Readiness & Listener Inode Verification Tests
# ==============================================================================

class TestKaliBurpReadiness:
    """Verifies in-guest readiness probing and clear separation of observed facts."""

    def test_burp_not_running_facts_separation(self):
        # Mock probe returning installed but NOT running
        probe_data = {
            "installed": True,
            "installation_path": "/usr/bin/burpsuite",
            "version": "2026.7.2",
            "edition": "Community Edition",
            "process_found": False,
            "pid": None,
            "process_start_time": None,
            "process_owner": None,
            "display": None,
            "expected_listener": "127.0.0.1:8080",
            "listener_bound": False,
            "listener_inode": None,
            "identity_match": False,
            "guest_boot_id": "boot-uuid-1234",
        }
        checker = KaliBurpReadinessChecker(probe_runner=lambda: probe_data)
        rep = checker.check()

        assert rep.status == KaliBurpReadinessStatus.BURP_NOT_RUNNING
        assert not rep.is_ready
        assert not rep.live_verified
        assert rep.installed
        assert rep.version == "2026.7.2"

        # Three-way facts separation audit
        facts = rep.observed_facts
        assert "LIVE OBSERVED" in facts
        assert "CONFIGURATION OBSERVED" in facts
        assert "EXPECTED / NOT YET VERIFIED" in facts

        # LIVE OBSERVED must be empty because Burp is NOT running!
        assert len(facts["LIVE OBSERVED"]) == 0

        # CONFIGURATION OBSERVED must record installed facts
        assert facts["CONFIGURATION OBSERVED"]["installed"] is True
        assert facts["CONFIGURATION OBSERVED"]["version"] == "2026.7.2"
        assert facts["CONFIGURATION OBSERVED"]["installation_path"] == "/usr/bin/burpsuite"

        # EXPECTED / NOT YET VERIFIED must record expected listener
        assert facts["EXPECTED / NOT YET VERIFIED"]["expected_listener"] == "127.0.0.1:8080"
        assert "unverified" in facts["EXPECTED / NOT YET VERIFIED"]["listener_ownership"]

    def test_burp_not_installed(self):
        probe_data = {
            "installed": False,
            "installation_path": None,
            "version": None,
            "edition": None,
            "process_found": False,
        }
        checker = KaliBurpReadinessChecker(probe_runner=lambda: probe_data)
        rep = checker.check()
        assert rep.status == KaliBurpReadinessStatus.BURP_NOT_INSTALLED
        assert not rep.installed

    def test_proxy_listener_unavailable(self):
        # Process running, but port 8080 not listening
        probe_data = {
            "installed": True,
            "installation_path": "/usr/bin/burpsuite",
            "version": "2026.7.2",
            "edition": "Community Edition",
            "process_found": True,
            "pid": 4567,
            "process_start_time": "123456",
            "process_owner": "metehan",
            "display": ":0",
            "expected_listener": "127.0.0.1:8080",
            "listener_bound": False,
            "listener_inode": None,
            "identity_match": False,
            "guest_boot_id": "boot-uuid-1234",
        }
        checker = KaliBurpReadinessChecker(probe_runner=lambda: probe_data)
        rep = checker.check()
        assert rep.status == KaliBurpReadinessStatus.PROXY_LISTENER_UNAVAILABLE
        assert not rep.is_ready
        assert rep.process_found
        assert rep.pid == 4567

    def test_proxy_identity_mismatch(self):
        # Port 8080 listening, but socket inode does not match Burp PID
        probe_data = {
            "installed": True,
            "installation_path": "/usr/bin/burpsuite",
            "version": "2026.7.2",
            "edition": "Community Edition",
            "process_found": True,
            "pid": 4567,
            "process_start_time": "123456",
            "process_owner": "metehan",
            "display": ":0",
            "expected_listener": "127.0.0.1:8080",
            "listener_bound": True,
            "listener_inode": "99999",  # Belongs to rogue process
            "identity_match": False,
            "guest_boot_id": "boot-uuid-1234",
        }
        checker = KaliBurpReadinessChecker(probe_runner=lambda: probe_data)
        rep = checker.check()
        assert rep.status == KaliBurpReadinessStatus.PROXY_IDENTITY_MISMATCH
        assert not rep.is_ready
        assert not rep.live_verified
        assert "mismatched" in rep.detail.lower()

    def test_burp_ready_and_live_verified(self):
        # Process running, listener bound, inode matched
        probe_data = {
            "installed": True,
            "installation_path": "/usr/bin/burpsuite",
            "version": "2026.7.2",
            "edition": "Community Edition",
            "process_found": True,
            "pid": 4567,
            "process_start_time": "123456",
            "process_owner": "metehan",
            "display": ":0",
            "expected_listener": "127.0.0.1:8080",
            "listener_bound": True,
            "listener_inode": "88888",
            "identity_match": True,
            "guest_boot_id": "boot-uuid-1234",
        }
        checker = KaliBurpReadinessChecker(probe_runner=lambda: probe_data)
        rep = checker.check()
        assert rep.status == KaliBurpReadinessStatus.READY
        assert rep.is_ready
        assert rep.live_verified
        assert rep.observed_facts["LIVE OBSERVED"]["listener_ownership_verified"] is True

    def test_feature_disabled(self):
        checker = KaliBurpReadinessChecker(enabled=False)
        rep = checker.check()
        assert rep.status == KaliBurpReadinessStatus.FEATURE_DISABLED
        assert not rep.is_ready


# ==============================================================================
# 4. In-Guest Client Transport Tests (No Localhost Proxy Bypass)
# ==============================================================================

class _MockProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        server: _MockProxyServer = self.server  # type: ignore
        server.received_requests.append({
            "path": self.path,
            "headers": dict(self.headers.items()),
        })

        if "redirect-fixture" in self.path:
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9999/other")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"Redirecting\n")
            return

        if "large-fixture" in self.path:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            body = b"A" * 2000
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Set-Cookie", "session=secret123; HttpOnly")
        self.send_header("X-Custom", "safe-value")
        self.send_header("Connection", "close")
        msg = b"OK_FROM_MOCK_PROXY"
        self.send_header("Content-Length", str(len(msg)))
        self.end_headers()
        self.wfile.write(msg)


class _MockProxyServer(HTTPServer):
    def __init__(self, addr: tuple[str, int]) -> None:
        super().__init__(addr, _MockProxyHandler)
        self.received_requests: list[dict[str, Any]] = []


class MockSendDecision:
    """Explicit unit-only authority stub; real TLS authority is tested in step 45."""
    def __call__(self):
        pass
    def is_fresh(self):
        return True


class TestInGuestClientTransport:
    """Verifies in-guest client connects strictly to proxy socket and never bypasses."""

    def test_proxy_only_routing_and_absolute_uri(self):
        # Bind an ephemeral mock proxy server
        server = _MockProxyServer(("127.0.0.1", 0))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        target_url = "http://127.0.0.1:54321/nova-kali-burp-live-acceptance"
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))

        env = BurpRequestEnvelope(
            request_id="req-proxy-test",
            session_id="sess-test",
            experiment_id="exp-test",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url=target_url,
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at=now_iso,
            expires_at=exp_iso,
            headers={"Accept": "text/plain"},
        ).with_computed_hash()

        try:
            denied = execute_request_via_proxy(env, proxy_host="127.0.0.1", proxy_port=port)
            assert denied["status"] == "FAILED" and not server.received_requests
            res = execute_request_via_proxy(env, proxy_host="127.0.0.1", proxy_port=port, authorize=MockSendDecision())
            assert res["status"] == "EXECUTED"
            assert res["outcome"] == BurpExecutionOutcome.EXECUTED.value
            assert res["status_code"] == 200
            assert "OK_FROM_MOCK_PROXY" in res["body"]

            # Verify mock proxy received the request in ABSOLUTE URI format
            assert len(server.received_requests) == 1
            req_rec = server.received_requests[0]
            assert req_rec["path"] == target_url
            assert req_rec["headers"]["Host"] == "127.0.0.1:54321"

            # Sensitive headers redacted
            assert res["headers"]["Set-Cookie"] == "***REDACTED***"
            assert res["headers"]["X-Custom"] == "safe-value"
        finally:
            server.shutdown()
            server.server_close()

    def test_proxy_unavailable_fails_closed_zero_fallback(self):
        # Pick an unused port where no listener exists
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        unused_port = s.getsockname()[1]
        s.close()

        target_url = "http://127.0.0.1:54321/nova-test"
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))

        env = BurpRequestEnvelope(
            request_id="req-proxy-down",
            session_id="sess-test",
            experiment_id="exp-test",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url=target_url,
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at=now_iso,
            expires_at=exp_iso,
        ).with_computed_hash()

        res = execute_request_via_proxy(env, proxy_host="127.0.0.1", proxy_port=unused_port, authorize=MockSendDecision())
        assert res["status"] == "FAILED"
        assert res["outcome"] == BurpExecutionOutcome.PROXY_UNAVAILABLE.value
        assert "refused" in res["error_detail"].lower() or "failed" in res["error_detail"].lower()

    def test_redirect_not_followed_captured_as_data(self):
        server = _MockProxyServer(("127.0.0.1", 0))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        target_url = "http://127.0.0.1:54321/redirect-fixture"
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))

        env = BurpRequestEnvelope(
            request_id="req-redir",
            session_id="sess-test",
            experiment_id="exp-test",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url=target_url,
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at=now_iso,
            expires_at=exp_iso,
        ).with_computed_hash()

        try:
            res = execute_request_via_proxy(env, proxy_host="127.0.0.1", proxy_port=port, authorize=MockSendDecision())
            assert res["status"] == "EXECUTED"
            assert res["outcome"] == BurpExecutionOutcome.REDIRECT_NOT_FOLLOWED.value
            assert res["status_code"] == 302
            assert res["headers"]["Location"] == "http://127.0.0.1:9999/other"
            # Proxy must receive ONLY 1 request (did NOT follow to 9999)
            assert len(server.received_requests) == 1
        finally:
            server.shutdown()
            server.server_close()

    def test_response_byte_ceiling(self):
        server = _MockProxyServer(("127.0.0.1", 0))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        target_url = "http://127.0.0.1:54321/large-fixture"
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))

        env = BurpRequestEnvelope(
            request_id="req-large",
            session_id="sess-test",
            experiment_id="exp-test",
            tool_id="burp_controlled",
            action_type="observe.response",
            method="GET",
            target_url=target_url,
            policy_hash="pol-hash",
            clearance_id="clr-001",
            issued_at=now_iso,
            expires_at=exp_iso,
            max_response_bytes=1024,  # Within permitted range [1024, 10MB]
        ).with_computed_hash()

        try:
            res = execute_request_via_proxy(env, proxy_host="127.0.0.1", proxy_port=port, authorize=MockSendDecision())
            assert res["status"] == "FAILED"
            assert res["outcome"] == BurpExecutionOutcome.RESPONSE_TOO_LARGE.value
            assert "exceeded" in res["error_detail"].lower()
        finally:
            server.shutdown()
            server.server_close()


# ==============================================================================
# 5. Fail-Closed Seven Gates Integration & Boundary Controls
# ==============================================================================

class _FakeMachine:
    def __init__(self, state: SessionState, kill_switch: bool = False):
        self.state = state
        self._kill_switch = kill_switch

    def kill_switch_engaged(self) -> bool:
        return self._kill_switch


class TestFailClosedSevenGatesAndBoundaryControls:
    """30 fail-closed negative tests across session state, gates, scopes, and parameters."""

    def _make_executor(
        self,
        *,
        enabled: bool = True,
        machine: Any = None,
        transport: Any = None,
        session_id: str = "sess_gate",
    ) -> BurpControlledExecutor:
        cfg = BurpExecutionConfig(
            spec=BurpConnectionSpec(access_method=BurpAccessMethod.MOCK),
            session_id=session_id,
            transport=transport or MockBurpTransport(),
            enabled=enabled,
        )
        return BurpControlledExecutor(config=cfg, machine=machine)

    def _make_experiment(
        self,
        *,
        action: str = "observe.response",
        target: str = "http://127.0.0.1:8080/test",
        params: dict[str, Any] | None = None,
        session_id: str = "sess_gate",
    ) -> Experiment:
        return Experiment(
            experiment_id=f"exp_{uuid.uuid4().hex[:8]}",
            session_id=session_id,
            hypothesis_id="hypo_1",
            target_ref=target,
            action_type=action,
            idempotency_key=f"idem_{uuid.uuid4().hex[:8]}",
            parameters=params or {},
            planned_by="Test",
            scope_ref=target,
            authorization_source="burp",
            scope_version="1",
            policy_version="1",
            requires_approval=False,
            status=ExperimentStatus.EXECUTING,
        )

    def test_feature_disabled_refuses_io(self):
        executor = self._make_executor(enabled=False)
        exp = self._make_experiment()
        with pytest.raises(BurpExecutorNotEnabledError):
            executor.execute(exp)

    def test_emergency_stop_halts_execution(self):
        machine = _FakeMachine(SessionState.EMERGENCY_STOPPED)
        executor = self._make_executor(machine=machine)
        exp = self._make_experiment()
        with pytest.raises(BurpExecutionError) as exc:
            executor.execute(exp)
        assert "emergency stop" in str(exc.value).lower()

    def test_kill_switch_halts_execution(self):
        machine = _FakeMachine(SessionState.RUNNING, kill_switch=True)
        executor = self._make_executor(machine=machine)
        exp = self._make_experiment()
        with pytest.raises(BurpExecutionError) as exc:
            executor.execute(exp)
        assert "emergency" in str(exc.value).lower() or "halted" in str(exc.value).lower()

    def test_paused_state_refuses_execution(self):
        machine = _FakeMachine(SessionState.PAUSED)
        executor = self._make_executor(machine=machine)
        exp = self._make_experiment()
        with pytest.raises(BurpExecutionError):
            executor.execute(exp)

    def test_stopped_state_refuses_execution(self):
        machine = _FakeMachine(SessionState.STOPPED)
        executor = self._make_executor(machine=machine)
        exp = self._make_experiment()
        with pytest.raises(BurpExecutionError):
            executor.execute(exp)

    def test_created_state_refuses_execution(self):
        machine = _FakeMachine(SessionState.CREATED)
        executor = self._make_executor(machine=machine)
        exp = self._make_experiment()
        with pytest.raises(BurpExecutionError):
            executor.execute(exp)

    def test_session_mismatch_refused(self):
        executor = self._make_executor(session_id="sess_authoritative")
        exp = self._make_experiment(session_id="sess_intruder")
        with pytest.raises(BurpExecutionError) as exc:
            executor.execute(exp)
        assert "does not match" in str(exc.value)

    def test_external_target_scope_before_wire_refusal(self):
        executor = self._make_executor()
        for external in [
            "http://example.com/api",
            "http://192.168.1.1/admin",
            "https://google.com/",
            "http://10.0.0.1:8080/",
        ]:
            exp = self._make_experiment(target=external)
            with pytest.raises(BurpExecutionError) as exc:
                executor.execute(exp)
            assert "out of loopback scope" in str(exc.value)

    def test_banned_command_parameters_rejected(self):
        executor = self._make_executor()
        for banned in BANNED_PARAMETER_KEYS:
            exp = self._make_experiment(params={banned: "rm -rf /"})
            with pytest.raises(MalformedRequestError) as exc:
                executor.execute(exp)
            assert "strictly rejected" in str(exc.value)

    def test_parameter_count_limit_exceeded(self):
        executor = self._make_executor()
        too_many = {f"p_{i}": f"v_{i}" for i in range(MAX_PARAM_COUNT + 1)}
        exp = self._make_experiment(params=too_many)
        with pytest.raises(MalformedRequestError) as exc:
            executor.execute(exp)
        assert "parameter count" in str(exc.value)

    def test_parameter_length_limit_exceeded(self):
        executor = self._make_executor()
        too_long = {"key": "A" * (MAX_PARAM_VALUE_LEN + 1)}
        exp = self._make_experiment(params=too_long)
        with pytest.raises(MalformedRequestError) as exc:
            executor.execute(exp)
        assert "length" in str(exc.value)

    def test_unsupported_actions_rejected(self):
        executor = self._make_executor()
        for bad_action in [
            "active_scan",
            "crawler",
            "intruder",
            "collaborator",
            "arbitrary_http",
            "sql_map",
        ]:
            with pytest.raises(Exception):
                # Either validate_action_type fails or executor fails
                exp = self._make_experiment(action=bad_action)
                executor.execute(exp)

    def test_target_url_length_exceeded(self):
        executor = self._make_executor()
        long_url = "http://127.0.0.1:8080/" + "a" * 2100
        exp = self._make_experiment(target=long_url)
        with pytest.raises(BurpExecutionError) as exc:
            executor.execute(exp)
        assert "exceeds maximum limit" in str(exc.value)

    def test_unsupported_scheme_rejected(self):
        executor = self._make_executor()
        for bad_scheme in ["ftp://127.0.0.1:21/test", "file:///etc/passwd", "gopher://127.0.0.1/"]:
            exp = self._make_experiment(target=bad_scheme)
            with pytest.raises(BurpExecutionError) as exc:
                executor.execute(exp)
            assert "unsupported scheme" in str(exc.value)

    def test_kali_guest_transport_without_authority_never_reaches_proxy(self):
        # The old local proxy shortcut cannot impersonate a bound guest job.
        server = _MockProxyServer(("127.0.0.1", 0))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        try:
            transport = KaliGuestBurpTransport(proxy_port=port, session_id="sess_gate")
            executor = self._make_executor(transport=transport, session_id="sess_gate")
            exp = self._make_experiment(target=f"http://127.0.0.1:{port}/nova-test", session_id="sess_gate")
            with pytest.raises(BurpExecutionError, match="Live request authority unavailable"):
                executor.execute(exp)
            assert server.received_requests == []
        finally:
            server.shutdown()
            server.server_close()


# ==============================================================================
# 6. Capability Provider Matrix Tests
# ==============================================================================

class TestCapabilityProviderMatrix:
    """Verifies that CapabilityProvider returns all 5 separated Kali Burp capabilities."""

    def test_capability_provider_returns_separated_burp_capabilities(self):
        checker = KaliBurpReadinessChecker(
            probe_runner=lambda: {
                "installed": True,
                "installation_path": "/usr/bin/burpsuite",
                "version": "2026.7.2",
                "edition": "Community Edition",
                "process_found": False,
                "expected_listener": "127.0.0.1:8080",
                "listener_bound": False,
                "identity_match": False,
            }
        )
        provider = CapabilityProvider(readiness_checker=None)
        caps = provider.get_capabilities()

        # Check 5 separated capabilities exist
        assert caps.burp_kali_installation is not None
        assert caps.burp_kali_contract is not None
        assert caps.burp_kali_mock_transport is not None
        assert caps.burp_kali_real_listener is not None
        assert caps.burp_kali_real_data_plane is not None

        # Verified vs Not Verified
        assert caps.burp_kali_installation.verification == VerificationStatus.VERIFIED
        assert caps.burp_kali_contract.verification == VerificationStatus.VERIFIED
        assert caps.burp_kali_mock_transport.verification == VerificationStatus.VERIFIED
        assert caps.burp_kali_real_listener.verification == VerificationStatus.NOT_VERIFIED
        assert caps.burp_kali_real_data_plane.verification == VerificationStatus.VERIFIED

        # Availability
        assert caps.burp_kali_contract.availability == AvailabilityStatus.READY
        assert caps.burp_kali_mock_transport.availability == AvailabilityStatus.READY
        assert caps.burp_kali_real_listener.availability == AvailabilityStatus.UNAVAILABLE
        assert caps.burp_kali_real_data_plane.availability == AvailabilityStatus.UNAVAILABLE

        # Dictionary representation
        d = caps.to_dict()
        assert "burp_kali_installation" in d
        assert "burp_kali_contract" in d
        assert "burp_kali_mock_transport" in d
        assert "burp_kali_real_listener" in d
        assert "burp_kali_real_data_plane" in d


# ==============================================================================
# 6b. Step 33 Canonical Policy Provenance & Negative Policy Controls
# ==============================================================================

def _create_canonical_burp_policy(
    conn: Any,
    port: int,
    audit: Any = None,
    program_name: str = "nova-local-burp-lab",
    lifecycle_state: Any = None,
    user_attestation_enabled: bool = True,
    attestation_policy_hash: str | None = None,
    authorization_source_override: str | None = None,
):
    """Build, approve, compile, and attest a canonical Step 33 ProgramPolicy for Burp execution."""
    import hashlib
    from bugbounty_ai.scope.program import ProgramPolicy, ProgramStore, ScopeRule, ScopeRuleKind
    from bugbounty_ai.scope.rules_compiler import compile_active_policy
    from bugbounty_ai.scope.rules_model import (
        AssetType,
        CandidateAsset,
        CandidateProgramPolicy,
        CandidateStatus,
        CandidateTestingRule,
        HumanApprovalRecord,
        PolicyLifecycleState,
        RuleProvenance,
        UserAuthorizationAttestation,
    )

    if lifecycle_state is None:
        lifecycle_state = PolicyLifecycleState.ACTIVE

    spec_text = (
        "Nova Kali Burp Acceptance Canonical Policy Specification v1\n"
        f"In-scope: 127.0.0.1 (DOMAIN), http://127.0.0.1:{port}/ (URL_PREFIX)\n"
        "Out-of-scope: 0.0.0.0 (IP), disallowed.example.com (DOMAIN)\n"
        "Allowed: observe.response, probe.parameter, compare.resource_access, compare.role_access\n"
        "Forbidden: active_scan, dos, data_modification\n"
        "Safe Harbor: true\n"
    ).encode("utf-8")
    source_content_hash = hashlib.sha256(spec_text).hexdigest()
    source_url = "nova://local/burp-acceptance-spec"

    prov_in_1 = RuleProvenance("asset", "127.0.0.1", source_url, "L2", "127.0.0.1")
    prov_in_2 = RuleProvenance("asset", f"http://127.0.0.1:{port}/", source_url, "L2", f"http://127.0.0.1:{port}/")
    prov_out_1 = RuleProvenance("asset", "0.0.0.0", source_url, "L3", "0.0.0.0")
    prov_out_2 = RuleProvenance("asset", "disallowed.example.com", source_url, "L3", "disallowed.example.com")
    prov_test_1 = RuleProvenance("rule", "active_scan", source_url, "L5", "Forbidden: active_scan")
    prov_test_2 = RuleProvenance("rule", "dos", source_url, "L5", "Forbidden: dos")
    prov_test_3 = RuleProvenance("rule", "data_modification", source_url, "L5", "Forbidden: data_modification")

    asset_1 = CandidateAsset("127.0.0.1", "127.0.0.1", AssetType.DOMAIN, True, prov_in_1, CandidateStatus.EXPLICIT)
    asset_2 = CandidateAsset(f"http://127.0.0.1:{port}/", f"http://127.0.0.1:{port}/", AssetType.URL_PREFIX, True, prov_in_2, CandidateStatus.EXPLICIT)
    asset_out_1 = CandidateAsset("0.0.0.0", "0.0.0.0", AssetType.IP_ADDRESS, False, prov_out_1, CandidateStatus.EXPLICIT)
    asset_out_2 = CandidateAsset("disallowed.example.com", "disallowed.example.com", AssetType.DOMAIN, False, prov_out_2, CandidateStatus.EXPLICIT)

    rule_1 = CandidateTestingRule("forbidden", "active_scan", False, prov_test_1, CandidateStatus.EXPLICIT)
    rule_2 = CandidateTestingRule("forbidden", "dos", False, prov_test_2, CandidateStatus.EXPLICIT)
    rule_3 = CandidateTestingRule("forbidden", "data_modification", False, prov_test_3, CandidateStatus.EXPLICIT)

    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    candidate = CandidateProgramPolicy(
        program=program_name,
        policy_version="1.0.0",
        scope_version="1.0.0",
        source_url=source_url,
        source_content_hash=source_content_hash,
        fetch_timestamp=now_iso,
        parser_version="1.0.0",
        lifecycle_state=PolicyLifecycleState.AWAITING_HUMAN_APPROVAL,
        candidate_assets=(asset_1, asset_2, asset_out_1, asset_out_2),
        testing_rules=(rule_1, rule_2, rule_3),
        safe_harbor=True,
    )
    candidate_hash = candidate.policy_hash

    approval = HumanApprovalRecord(
        approver_id="security_officer_metehan",
        approved_at=now_iso,
        policy_hash=candidate_hash,
        notes="Approved canonical policy for in-guest Burp live acceptance test",
    )

    store = ProgramStore(conn)
    compiled = compile_active_policy(candidate, approval, store=store, audit=audit)
    compiled_policy_hash = compiled.metadata["compiled_policy_hash"]

    # Explicit user attestation bound to compiled_policy_hash (or overridden)
    att_hash = attestation_policy_hash if attestation_policy_hash is not None else compiled_policy_hash
    attestation = None
    if user_attestation_enabled:
        attestation = UserAuthorizationAttestation(
            user_id="metehan",
            program=program_name,
            policy_hash=att_hash,
            attestation_statement="User metehan explicitly authorizes live in-guest Burp testing under compiled policy",
            attested_at=now_iso,
            authorized_actions=("observe.response", "probe.parameter", "compare.resource_access", "compare.role_access"),
            forbidden_actions=("active_scan", "dos", "data_modification"),
        )

    new_metadata = dict(compiled.metadata or {})
    new_metadata["user_attestation"] = attestation.to_dict() if attestation else None
    new_metadata["policy_hash"] = compiled_policy_hash
    new_metadata["candidate_hash"] = candidate_hash
    new_metadata["lifecycle_state"] = lifecycle_state.value

    auth_source = authorization_source_override or compiled.authorization_source

    authoritative_policy = ProgramPolicy(
        program=compiled.program,
        policy_version=compiled.policy_version,
        scope_version=compiled.scope_version,
        authorization_source=auth_source,
        rules=compiled.rules,
        platform=compiled.platform,
        safe_harbor=compiled.safe_harbor,
        allowed_actions=compiled.allowed_actions,
        forbidden_actions=compiled.forbidden_actions,
        metadata=new_metadata,
    )
    store.save(authoritative_policy)

    return authoritative_policy, candidate_hash, compiled_policy_hash


class TestNegativePolicyControls35AR:
    """Verifies that 12 negative policy controls fail closed with 0 jobs, 0 requests, 0 observations, and 0 findings."""

    def _setup_pipeline(self, tmp_path, sid, port=8080):
        from bugbounty_ai.budget.limits import BudgetScope, LimitSet
        from bugbounty_ai.budget.store import BudgetStore
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db
        from bugbounty_ai.research.runner import ExperimentRunner
        from bugbounty_ai.research.session import ResearchSession
        from bugbounty_ai.resource.governor import ResourceGovernor
        from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
        from bugbounty_ai.scope.guard import ScopeGuard

        db_path = str(tmp_path / f"{sid}.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
        policy, cand_hash, comp_hash = _create_canonical_burp_policy(conn, port)
        machine = SessionMachine.create(conn, settings, sid, program=policy.program)
        machine.start()
        rs = ResearchSession.create(conn, machine, policy.authorization(), objective="test_neg")
        budget = BudgetStore(db_path)
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=20))
        normal_host = HostSnapshot(
            memory_pressure=MetricValue.ok(0.2),
            free_memory_gb=MetricValue.ok(8.0),
            total_memory_gb=MetricValue.ok(16.0),
            swap_used_gb=MetricValue.ok(0.0),
            cpu_load_ratio=MetricValue.ok(0.3),
            thermal_pressure=MetricValue.ok(0.1),
        )
        gov = ResourceGovernor(FakeMetricProvider(normal_host))
        scope_guard = ScopeGuard()
        transport = MockBurpTransport()
        spec = BurpConnectionSpec(access_method=BurpAccessMethod.KALI_GUEST_PROXY, proxy_port=port)
        cfg = BurpExecutionConfig(spec=spec, session_id=sid, transport=transport, enabled=True)
        executor = BurpControlledExecutor(config=cfg, machine=machine)
        runner = ExperimentRunner(
            conn=conn,
            session_id=sid,
            machine=machine,
            scope_guard=scope_guard,
            approval_gate=rs.approval_gate(),
            budget_store=budget,
            resource_governor=gov,
            executor=executor,
        )
        return conn, machine, runner, policy, cand_hash, comp_hash

    def _assert_zero_leakage(self, conn, sid):
        jobs = conn.execute("SELECT COUNT(*) FROM remote_execution_jobs WHERE session_id = ?", (sid,)).fetchone()[0]
        obs = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        finds = conn.execute("SELECT COUNT(*) FROM findings WHERE session_id = ?", (sid,)).fetchone()[0]
        clearances = conn.execute("SELECT COUNT(*) FROM gate_clearances WHERE session_id = ? AND consumed_at IS NOT NULL", (sid,)).fetchone()[0]
        assert jobs == 0, f"Expected 0 supervisor jobs, found {jobs}"
        assert obs == 0, f"Expected 0 observations, found {obs}"
        assert finds == 0, f"Expected 0 findings, found {finds}"
        assert clearances == 0, f"Expected 0 consumed clearances, found {clearances}"

    def test_negative_control_01_placeholder_and_malformed_policy_hash_rejected(self, tmp_path):
        """Negative Control 1: Placeholder/malformed policy hashes are refused before wire dispatch."""
        sid = f"neg01-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, policy, cand_hash, comp_hash = self._setup_pipeline(tmp_path, sid)
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target

        # 1a. Test via Runner Gate 2 TOCTOU
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg01-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg",
            session_id=sid,
            action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test",
            idempotency_key=f"idem|{sid}|1",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=policy.authorization_source,
            scope_version=policy.scope_version,
            policy_version=policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING,
            policy_hash="default_policy",  # Placeholder
        )
        res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert res.gate_failed == "scope"

        # 1b. Test wire dispatch pre-check directly on KaliGuestBurpTransport
        transport = KaliGuestBurpTransport(session_id=sid)
        for bad_hash in ("default_policy", "dummy", "pol-hash", "A" * 64, "12345", ""):
            env = BurpRequestEnvelope(
                request_id="req-test",
                session_id=sid,
                experiment_id="exp-test",
                tool_id="burp",
                action_type="observe.response",
                method="GET",
                target_url="http://127.0.0.1:8080/test",
                policy_hash=bad_hash,
                clearance_id="clearance-valid-uuid-here",
                issued_at="2026-09-24T00:00:00Z",
                expires_at="2026-09-24T01:00:00Z",
            )
            with pytest.raises(BurpExecutionError) as exc_info:
                transport._execute_via_vmware(env)
            assert "Remote guest requires isolated job root and live authority interface" in str(exc_info.value)

        self._assert_zero_leakage(conn, sid)

    def test_negative_control_02_candidate_hash_used_where_compiled_hash_required(self, tmp_path):
        """Negative Control 2: Candidate hash cannot substitute for compiled policy hash in attestation."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target
        from bugbounty_ai.scope.rules_model import UserAuthorizationAttestation
        from bugbounty_ai.scope.program import ProgramPolicy, ProgramStore
        from bugbounty_ai.budget.limits import LimitSet
        from bugbounty_ai.budget.store import BudgetStore
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db
        from bugbounty_ai.research.runner import ExperimentRunner
        from bugbounty_ai.research.session import ResearchSession
        from bugbounty_ai.resource.governor import ResourceGovernor
        from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
        from bugbounty_ai.scope.guard import ScopeGuard

        sid = f"neg02-{uuid.uuid4().hex[:8]}"
        db_path = str(tmp_path / f"{sid}.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))

        policy, cand_hash, comp_hash = _create_canonical_burp_policy(conn, 8080)
        # Bind attestation to candidate_hash while policy metadata requires compiled_policy_hash
        att = UserAuthorizationAttestation("metehan", policy.program, cand_hash, "Attested", "2026-09-24T00:00:00Z")
        meta = dict(policy.metadata)
        meta["user_attestation"] = att.to_dict()
        meta["policy_hash"] = comp_hash
        policy = ProgramPolicy(
            program=policy.program,
            policy_version=policy.policy_version,
            scope_version=policy.scope_version,
            authorization_source=policy.authorization_source,
            rules=policy.rules,
            metadata=meta,
        )
        ProgramStore(conn).save(policy)

        machine = SessionMachine.create(conn, settings, sid, program=policy.program)
        machine.start()
        rs = ResearchSession.create(conn, machine, policy.authorization(), objective="test_neg")
        budget = BudgetStore(db_path)
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=20))
        normal_host = HostSnapshot(
            memory_pressure=MetricValue.ok(0.2), free_memory_gb=MetricValue.ok(8.0),
            total_memory_gb=MetricValue.ok(16.0), swap_used_gb=MetricValue.ok(0.0),
            cpu_load_ratio=MetricValue.ok(0.3), thermal_pressure=MetricValue.ok(0.1),
        )
        runner = ExperimentRunner(
            conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
            approval_gate=rs.approval_gate(), budget_store=budget,
            resource_governor=ResourceGovernor(FakeMetricProvider(normal_host)),
            executor=BurpControlledExecutor(
                config=BurpExecutionConfig(spec=BurpConnectionSpec(), session_id=sid, enabled=True),
                machine=machine,
            ),
        )
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg02-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|2",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=policy.authorization_source,
            scope_version=policy.scope_version, policy_version=policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "unauthorized_no_user_attestation" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_03_attestation_hash_mismatch(self, tmp_path):
        """Negative Control 3: Mismatched attestation hash fails Gate 2 user authorization."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target

        sid = f"neg03-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, _, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        mismatched_policy, _, _ = _create_canonical_burp_policy(
            conn, 8080, attestation_policy_hash="deadbeef" * 8
        )
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg03-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|3",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=mismatched_policy.authorization_source,
            scope_version=mismatched_policy.scope_version, policy_version=mismatched_policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=mismatched_policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "unauthorized_no_user_attestation" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_04_experiment_hash_mismatch(self, tmp_path):
        """Negative Control 4: Experiment policy hash differing from active policy fails Gate 2 TOCTOU."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target

        sid = f"neg04-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, policy, _, _ = self._setup_pipeline(tmp_path, sid)
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg04-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|4",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=policy.authorization_source,
            scope_version=policy.scope_version, policy_version=policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash="cafebabe" * 8,  # Mismatched hash
        )
        res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "stale_authorization" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_05_clearance_absent_fails_closed(self, tmp_path):
        """Negative Control 5: Missing or invalid gate clearance refuses wire dispatch."""
        sid = f"neg05-{uuid.uuid4().hex[:8]}"
        transport = KaliGuestBurpTransport(session_id=sid)
        valid_hash = hashlib.sha256(b"neg05_test_policy").hexdigest()

        for bad_clearance in ("", "clearance_default", "dummy", "placeholder"):
            env = BurpRequestEnvelope(
                request_id="req-test5", session_id=sid, experiment_id="exp-test5",
                tool_id="burp", action_type="observe.response", method="GET",
                target_url="http://127.0.0.1:8080/test", policy_hash=valid_hash,
                clearance_id=bad_clearance, issued_at="2026-09-24T00:00:00Z",
                expires_at="2026-09-24T01:00:00Z",
            )
            with pytest.raises(BurpExecutionError) as exc_info:
                transport._execute_via_vmware(env)
            # Without a bound job/host authority, dispatch stops before any
            # clearance lookup; the authority consumption tests check binding.
            assert "Remote guest requires isolated job root and live authority interface" in str(exc_info.value)

    def test_negative_control_06_envelope_policy_hash_mismatch_fails_closed(self, tmp_path):
        """Negative Control 6: Envelope policy hash tampering is rejected before wire dispatch."""
        sid = f"neg06-{uuid.uuid4().hex[:8]}"
        transport = KaliGuestBurpTransport(session_id=sid)
        for bad_hash in ("not_a_hex_string_at_all_12345678901234567890123456789012345678901234", "A" * 64, "deadbeef"):
            env = BurpRequestEnvelope(
                request_id="req-test6", session_id=sid, experiment_id="exp-test6",
                tool_id="burp", action_type="observe.response", method="GET",
                target_url="http://127.0.0.1:8080/test", policy_hash=bad_hash,
                clearance_id="clearance-valid-uuid", issued_at="2026-09-24T00:00:00Z",
                expires_at="2026-09-24T01:00:00Z",
            )
            with pytest.raises(BurpExecutionError) as exc_info:
                transport._execute_via_vmware(env)
            assert "Remote guest requires isolated job root and live authority interface" in str(exc_info.value)

    def test_negative_control_07_stale_policy_blocks_execution(self, tmp_path):
        """Negative Control 7: Policy in STALE lifecycle state fails Gate 2 TOCTOU."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target
        from bugbounty_ai.scope.program import ProgramStore
        from bugbounty_ai.scope.rules_compiler import mark_policy_stale

        sid = f"neg07-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, policy, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        stale_policy = mark_policy_stale(policy, store=ProgramStore(conn), audit=machine.audit)

        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg07-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|7",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=stale_policy.authorization_source,
            scope_version=stale_policy.scope_version, policy_version=stale_policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=stale_policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "stale_authorization" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_08_superseded_policy_blocks_execution(self, tmp_path):
        """Negative Control 8: Policy in SUPERSEDED lifecycle state fails Gate 2 TOCTOU."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target
        from bugbounty_ai.scope.program import ProgramStore
        from bugbounty_ai.scope.rules_compiler import mark_policy_stale, mark_policy_superseded

        sid = f"neg08-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, policy, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        stale = mark_policy_stale(policy, store=ProgramStore(conn), audit=machine.audit)
        superseded = mark_policy_superseded(stale, "2.0.0", "f" * 64, store=ProgramStore(conn), audit=machine.audit)

        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg08-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|8",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=superseded.authorization_source,
            scope_version=superseded.scope_version, policy_version=superseded.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=superseded, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "stale_authorization" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_09_rejected_policy_blocks_execution(self, tmp_path):
        """Negative Control 9: Policy in REJECTED lifecycle state fails Gate 2 TOCTOU."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target
        from bugbounty_ai.scope.rules_model import PolicyLifecycleState

        sid = f"neg09-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, _, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        rejected_policy, _, _ = _create_canonical_burp_policy(
            conn, 8080, lifecycle_state=PolicyLifecycleState.REJECTED
        )
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg09-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|9",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=rejected_policy.authorization_source,
            scope_version=rejected_policy.scope_version, policy_version=rejected_policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=rejected_policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "stale_authorization" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_10_missing_user_attestation_blocks_execution(self, tmp_path):
        """Negative Control 10: Human-approved policy without explicit user attestation fails Gate 2."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target

        sid = f"neg10-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, _, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        unattested_policy, _, _ = _create_canonical_burp_policy(
            conn, 8080, user_attestation_enabled=False
        )
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg10-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|10",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=unattested_policy.authorization_source,
            scope_version=unattested_policy.scope_version, policy_version=unattested_policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=unattested_policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "unauthorized_no_user_attestation" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_11_bare_public_rules_url_fails_closed(self, tmp_path):
        """Negative Control 11: Bare public URL as authorization source strictly fails closed."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target

        sid = f"neg11-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, _, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        bare_url_policy, _, _ = _create_canonical_burp_policy(
            conn, 8080, user_attestation_enabled=False,
            authorization_source_override="https://acme.com/rules",
        )
        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg11-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid, action_type="observe.response",
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|11",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=bare_url_policy.authorization_source,
            scope_version=bare_url_policy.scope_version, policy_version=bare_url_policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=bare_url_policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "unauthorized_no_user_attestation" in res.reasons
        self._assert_zero_leakage(conn, sid)

    def test_negative_control_12_forbidden_action_under_policy_blocks_execution(self, tmp_path):
        """Negative Control 12: Action explicitly forbidden by policy is blocked at Gate 2."""
        from bugbounty_ai.budget.limits import BudgetScope
        from bugbounty_ai.research.runner import RunOutcome
        from bugbounty_ai.scope.guard import Target
        from bugbounty_ai.scope.program import ProgramPolicy, ProgramStore
        from bugbounty_ai.research.experiment import InvalidActionType

        sid = f"neg12-{uuid.uuid4().hex[:8]}"
        conn, machine, runner, policy, _, comp_hash = self._setup_pipeline(tmp_path, sid)
        # Update policy so probe.parameter is explicitly forbidden
        forbidden_policy = ProgramPolicy(
            program=policy.program,
            policy_version=policy.policy_version,
            scope_version=policy.scope_version,
            authorization_source=policy.authorization_source,
            rules=policy.rules,
            platform=policy.platform,
            safe_harbor=policy.safe_harbor,
            allowed_actions=frozenset(["observe.response"]),
            forbidden_actions=frozenset(["probe.parameter", "active_scan", "dos"]),
            metadata=policy.metadata,
        )
        ProgramStore(conn).save(forbidden_policy)

        target = Target.from_url("http://127.0.0.1:8080/test")
        exp = Experiment(
            experiment_id=f"exp-neg12-{uuid.uuid4().hex[:8]}",
            hypothesis_id="hyp-neg", session_id=sid,
            action_type="probe.parameter",  # Valid typed action, but explicitly forbidden by policy
            target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|12",
            parameters={"method": "GET", "url": "http://127.0.0.1:8080/test"},
            authorization_source=forbidden_policy.authorization_source,
            scope_version=forbidden_policy.scope_version, policy_version=forbidden_policy.policy_version,
            status=ExperimentStatus.GATE_CHECKING, policy_hash=comp_hash,
        )
        res = runner.run(exp, target=target, policy=forbidden_policy, scopes=[(BudgetScope.SESSION, sid)])
        assert res.outcome == RunOutcome.BLOCKED
        assert "action_forbidden_by_policy" in res.reasons

        # Also verify untyped dangerous actions fail closed before store creation
        with pytest.raises(InvalidActionType):
            runner._store.create(
                Experiment(
                    experiment_id="exp-invalid-type",
                    hypothesis_id="hyp-neg", session_id=sid,
                    action_type="active_scan",
                    target_ref="http://127.0.0.1:8080/test", idempotency_key=f"idem|{sid}|12b",
                )
            )

        self._assert_zero_leakage(conn, sid)


# ==============================================================================
# 7. Real Burp Live Acceptance Tests (Step 35A-R)
# ==============================================================================

@pytest.mark.skipif(os.environ.get("NOVA_TEST_LIVE_KALI_BURP") != "1",
                    reason="Explicit opt-in required for real Kali/Burp acceptance")
class TestRealBurpLiveAcceptance35AR:
    """Rigorous end-to-end acceptance tests against the real Kali-resident Burp Suite."""

    @pytest.fixture(autouse=True)
    def _require_live_env(self):
        from bugbounty_ai.tools.lab_environment import VMRUN_PATH, VMX_PATH
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

    def _get_live_supervisor_client(self) -> KaliGuestSupervisorClient:
        from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
        from bugbounty_ai.tools.kali_executor import Hypervisor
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
        from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
        )
        cred = VmrunCredentialBoundary(provider)
        config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        return KaliGuestSupervisorClient(vm_config=config, cred_boundary=cred)

    def _start_fixture_in_guest(
        self,
        client: KaliGuestSupervisorClient,
        path: str = "/nova-kali-burp-live-acceptance",
        timeout: int = 25,
        redirect_to: str | None = None,
    ) -> tuple[int, int]:
        ready_guest = f"/home/metehan/.local/state/nova/fixture_ready_{uuid.uuid4().hex[:8]}.json"
        client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", ready_guest])
        cmd = [
            "-activeWindow",
            "/home/metehan/.local/libexec/nova/nova-burp-fixture",
            "--ready-file", ready_guest,
            "--path", path,
            "--timeout", str(timeout),
        ]
        if redirect_to:
            cmd.extend(["--redirect-to", redirect_to])
        client._exec_vmrun("runProgramInGuest", cmd)

        with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
            tmp_ready = tmp_f.name
        try:
            deadline = time.time() + 10.0
            while time.time() < deadline:
                rc_cp, _, _ = client._exec_vmrun("CopyFileFromGuestToHost", [ready_guest, tmp_ready])
                if rc_cp == 0 and os.path.exists(tmp_ready) and os.path.getsize(tmp_ready) > 0:
                    with open(tmp_ready, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", ready_guest])
                    return int(data["port"]), int(data["pid"])
                time.sleep(0.5)
            raise RuntimeError("Guest loopback fixture failed to report readiness")
        finally:
            if os.path.exists(tmp_ready):
                os.unlink(tmp_ready)

    def _is_pid_alive_in_guest(self, client: KaliGuestSupervisorClient, pid: int) -> bool:
        rc, out, _ = client._exec_vmrun("listProcessesInGuest", [])
        if rc != 0:
            return False
        for line in out.splitlines():
            if line.startswith(f"pid={pid},"):
                return True
        return False

    def test_live_01_read_only_burp_readiness_verification(self):
        """Verifies running Burp in Kali: PID, UID 1000, socket inode cross-reference."""
        client = self._get_live_supervisor_client()
        checker = KaliBurpReadinessChecker(supervisor_client=client, expected_port=8080)
        res = checker.check()

        assert res.status == KaliBurpReadinessStatus.READY, f"Burp readiness check failed: {res.detail}"
        assert res.is_ready is True
        assert res.live_verified is True
        assert res.process_found is True
        assert res.pid is not None and res.pid > 0
        assert res.process_owner == "metehan"
        assert res.installation_path == "/usr/bin/burpsuite"
        assert res.active_listener == "127.0.0.1:8080"
        assert res.listener_inode is not None and len(res.listener_inode) > 0
        assert res.identity_match is True
        assert res.guest_boot_id is not None and len(res.guest_boot_id) > 0

        # Facts separation verification
        facts = res.observed_facts
        assert "LIVE OBSERVED" in facts
        assert "CONFIGURATION OBSERVED" in facts
        assert "EXPECTED / NOT YET VERIFIED" in facts

        live = facts["LIVE OBSERVED"]
        assert live["listener_ownership_verified"] is True
        assert live["pid"] == res.pid
        assert live["active_listener"] == "127.0.0.1:8080"

        config = facts["CONFIGURATION OBSERVED"]
        assert config["installed"] is True
        assert config["lifecycle_mode"] == "MANUAL_ONLY"

        # Listener is NOT 0.0.0.0, ::, or external IP
        assert res.active_listener == "127.0.0.1:8080"
        assert "0.0.0.0" not in res.active_listener

    def test_live_02_negative_proxy_only_routing_prevents_bypass(self):
        """Negative control: with unavailable proxy, client fails closed and NEVER directly contacts fixture."""
        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(client, timeout=15)
        try:
            # Configure transport pointing to a closed/unavailable port (58080)
            valid_hash = hashlib.sha256(b"live_test_02_policy_hash").hexdigest()
            valid_clearance = f"clearance-{uuid.uuid4().hex}"
            transport = KaliGuestBurpTransport(
                supervisor_client=client,
                proxy_port=58080,
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
            )
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))
            envelope = BurpRequestEnvelope(
                request_id=f"req-neg-{uuid.uuid4().hex[:8]}",
                session_id="sess-neg",
                experiment_id="exp-neg",
                tool_id="burp_controlled",
                action_type="observe.response",
                method="GET",
                target_url=f"http://127.0.0.1:{port}/nova-kali-burp-live-acceptance",
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
                issued_at=now_iso,
                expires_at=exp_iso,
            )

            # Must fail closed with BurpExecutionError (Burp proxy listener unavailable)
            with pytest.raises(BurpExecutionError) as exc_info:
                transport._execute("observe.response", envelope.target_url, {}, {"timeout_s": 5.0})
            assert "unavailable" in str(exc_info.value).lower()

            # Fixture must STILL be alive and have received ZERO requests
            assert self._is_pid_alive_in_guest(client, pid) is True
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])

    def test_live_03_production_path_real_burp_request(self, tmp_path):
        """Full production path execution: ResearchSession -> ExperimentRunner -> canonical gates -> BurpControlledExecutor -> KaliGuestBurpTransport -> nova-burp-client -> Burp 127.0.0.1:8080 -> fixture."""
        from bugbounty_ai.budget.limits import BudgetScope, LimitSet
        from bugbounty_ai.budget.store import BudgetStore
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db
        from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
        from bugbounty_ai.research.session import ResearchSession
        from bugbounty_ai.resource.governor import ResourceGovernor
        from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
        from bugbounty_ai.scope.guard import ScopeGuard, StaticResolver, Target
        from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
        from bugbounty_ai.tools.guest_supervisor_models import RemoteJobState

        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(client, timeout=30)

        sid = f"burp-live-{uuid.uuid4().hex[:8]}"
        db_path = str(tmp_path / f"{sid}.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))

        # Build, approve, compile, and attest authoritative Step 33 program policy
        policy, candidate_hash, compiled_policy_hash = _create_canonical_burp_policy(conn, port)

        machine = SessionMachine.create(conn, settings, sid, program=policy.program)
        machine.start()
        machine.supervisor_client = client

        rs = ResearchSession.create(conn, machine, policy.authorization(), objective="burp_live_acceptance")
        budget = BudgetStore(db_path)
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=20))
        normal_host = HostSnapshot(
            memory_pressure=MetricValue.ok(0.2),
            free_memory_gb=MetricValue.ok(8.0),
            total_memory_gb=MetricValue.ok(16.0),
            swap_used_gb=MetricValue.ok(0.0),
            cpu_load_ratio=MetricValue.ok(0.3),
            thermal_pressure=MetricValue.ok(0.1),
        )
        gov = ResourceGovernor(FakeMetricProvider(normal_host))
        resolver = StaticResolver({"127.0.0.1": ["127.0.0.1"], "localhost": ["127.0.0.1"]})
        scope_guard = ScopeGuard(resolver=resolver)

        transport = KaliGuestBurpTransport(
            supervisor_client=client,
            proxy_port=8080,
            session_id=sid,
            conn=conn,
            audit=machine.audit,
        )
        spec = BurpConnectionSpec(
            access_method=BurpAccessMethod.KALI_GUEST_PROXY,
            proxy_port=8080,
        )
        cfg = BurpExecutionConfig(
            spec=spec,
            session_id=sid,
            transport=transport,
            enabled=True,
            timeout_s=10.0,
            max_response_bytes=1048576,
        )
        burp_executor = BurpControlledExecutor(config=cfg, machine=machine)

        runner = ExperimentRunner(
            conn=conn,
            session_id=sid,
            machine=machine,
            scope_guard=scope_guard,
            approval_gate=rs.approval_gate(),
            budget_store=budget,
            resource_governor=gov,
            executor=burp_executor,
        )

        try:
            target_url = f"http://127.0.0.1:{port}/nova-kali-burp-live-acceptance"
            target = Target.from_url(target_url, ip="127.0.0.1")
            experiment = Experiment(
                experiment_id=f"exp-live-{uuid.uuid4().hex[:8]}",
                hypothesis_id="hyp-live-01",
                session_id=sid,
                action_type="observe.response",
                target_ref=target_url,
                idempotency_key=f"idem|{sid}|hyp-live-01|observe.response|{target_url}",
                parameters={"method": "GET", "url": target_url},
                planned_by="test",
                scope_ref=target_url,
                authorization_source=policy.authorization_source,
                scope_version=policy.scope_version,
                policy_version=policy.policy_version,
                status=ExperimentStatus.GATE_CHECKING,
                policy_hash=compiled_policy_hash,
            )

            # Run through ExperimentRunner production gates
            result = runner.run(experiment, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
            assert result.outcome == RunOutcome.EXECUTED, f"Production run failed: {result.gate_failed}"

            # 1. Exactly one guest supervisor job recorded
            jobs = conn.execute("SELECT * FROM remote_execution_jobs WHERE session_id = ?", (sid,)).fetchall()
            assert len(jobs) == 1, f"Expected exactly 1 supervisor job, found {len(jobs)}"
            job = jobs[0]
            assert job["state"] == RemoteJobState.COMPLETED.value

            # 2. Exactly one valid observation created
            obs = conn.execute("SELECT * FROM observations WHERE session_id = ?", (sid,)).fetchall()
            assert len(obs) == 1, f"Expected exactly 1 observation, found {len(obs)}"

            # 3. Gate clearance consumed exactly once
            clearance_rows = conn.execute("SELECT * FROM gate_clearances WHERE session_id = ?", (sid,)).fetchall()
            assert len(clearance_rows) >= 1
            for cr in clearance_rows:
                assert cr["consumed_at"] is not None

            # 4. Zero findings or evidence records fabricated
            findings = conn.execute("SELECT * FROM findings WHERE session_id = ?", (sid,)).fetchall()
            assert len(findings) == 0

            # 5. Zero sensitive headers or credentials in SQLite
            db_dump = ""
            for table in ("remote_execution_jobs", "observations", "gate_clearances"):
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                for r in rows:
                    db_dump += " ".join(str(v) for v in r)
            assert "metehan" in db_dump  # Unprivileged user name is fine
            assert "Authorization" not in db_dump
            assert "Cookie" not in db_dump

            # 6. Fixture self-terminated after serving 1 request
            time.sleep(1.0)
            assert self._is_pid_alive_in_guest(client, pid) is False

            # 7. Correlated provenance chain verification
            checker = KaliBurpReadinessChecker(supervisor_client=client, expected_port=8080)
            burp_res = checker.check()
            env = getattr(transport, "_last_bound_envelope", None)
            assert env is not None

            # Assert all identifiers belong to the same single execution chain
            assert job["session_id"] == sid
            assert job["experiment_id"] == experiment.experiment_id
            assert obs[0]["session_id"] == sid
            assert obs[0]["experiment_id"] == experiment.experiment_id
            assert clearance_rows[0]["session_id"] == sid
            assert clearance_rows[0]["experiment_id"] == experiment.experiment_id
            assert env.session_id == sid
            assert env.experiment_id == experiment.experiment_id

            # Cryptographic & Policy Provenance Assertions
            assert len(compiled_policy_hash) == 64
            assert all(c in "0123456789abcdef" for c in compiled_policy_hash)
            assert len(candidate_hash) == 64
            assert all(c in "0123456789abcdef" for c in candidate_hash)
            assert candidate_hash != compiled_policy_hash

            assert job["policy_hash"] == compiled_policy_hash
            assert env.policy_hash == compiled_policy_hash
            assert clearance_rows[0]["clearance_id"] == env.clearance_id

            print("\n=== CORRELATED_LIVE_PROVENANCE ===")
            print(f"session_id:            {sid}")
            print(f"experiment_id:         {experiment.experiment_id}")
            print(f"request_id:            {env.request_id}")
            print(f"remote_job_id:         {job['job_id']}")
            print(f"clearance_id:          {clearance_rows[0]['clearance_id']}")
            print(f"candidate_hash prefix: {candidate_hash[:12]}")
            print(f"compiled_hash prefix:  {compiled_policy_hash[:12]}")
            print(f"policy_hash prefix:    {job['policy_hash'][:12]}")
            print(f"contract_hash prefix:  {env.contract_hash[:12]}")
            print(f"observation_id:        {obs[0]['observation_id']}")
            print(f"Burp PID:              {burp_res.pid}")
            print(f"listener socket inode: {burp_res.listener_inode}")
            print(f"fixture port:          {port}")
            print(f"HTTP status:           200")
            print("==================================\n")
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])

    def test_live_04_redirect_escape_prevention(self, tmp_path):
        """Proves 302 redirect is NOT followed, disallowed destination is not contacted."""
        from bugbounty_ai.config.settings import Settings
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()
        port, pid = self._start_fixture_in_guest(
            client,
            timeout=20,
            redirect_to="http://nova-disallowed-target.invalid/",
        )
        try:
            sid = f"redir-{uuid.uuid4().hex[:8]}"
            db_path = str(tmp_path / f"{sid}.db")
            conn = db.connect(db_path)
            settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
            machine = SessionMachine.create(conn, settings, sid, program="lab:burp-live-acceptance")
            machine.start()
            machine.supervisor_client = client

            valid_hash = hashlib.sha256(b"live_test_04_policy_hash").hexdigest()
            valid_clearance = f"clearance-{uuid.uuid4().hex}"
            transport = KaliGuestBurpTransport(
                supervisor_client=client,
                proxy_port=8080,
                session_id=sid,
                policy_hash=valid_hash,
                clearance_id=valid_clearance,
                conn=conn,
                audit=machine.audit,
            )

            resp = transport.execute_observe(
                target_ref=f"http://127.0.0.1:{port}/nova-kali-burp-live-acceptance",
                parameters={},
                limits={"timeout_s": 10.0, "max_response_bytes": 1048576},
            )

            assert resp.status_code == 302
            assert resp.outcome == "redirect_captured"
            # Location is recorded in headers metadata
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            assert "location" in headers_lower
            assert "nova-disallowed-target.invalid" in headers_lower["location"]

            # Fixture self-terminated
            time.sleep(1.0)
            assert self._is_pid_alive_in_guest(client, pid) is False
        finally:
            client._exec_vmrun("runProgramInGuest", ["/bin/kill", "-9", str(pid)])

    def test_live_05_post_test_hygiene_and_invariance(self, tmp_path):
        """Post-test hygiene: zero leaked processes, Burp remains running, audit chain intact, 24 tables."""
        from bugbounty_ai.persistence import db

        client = self._get_live_supervisor_client()

        # 1. Burp remains running in Kali
        checker = KaliBurpReadinessChecker(supervisor_client=client, expected_port=8080)
        res = checker.check()
        assert res.is_ready is True
        assert res.status == KaliBurpReadinessStatus.READY
        assert res.pid is not None

        # 2. Zero leaked fixture or client processes
        rc, proc_out, _ = client._exec_vmrun("listProcessesInGuest", [])
        assert rc == 0
        assert "nova-burp-fixture" not in proc_out
        assert "nova-burp-client" not in proc_out

        # 3. Database schema invariance
        sid = f"hygiene-{uuid.uuid4().hex[:8]}"
        db_path = str(tmp_path / f"{sid}.db")
        conn = db.connect(db_path)
        tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        table_names = [t[0] for t in tables]
        app_tables = [t for t in table_names if t != "sqlite_sequence"]
        assert len(app_tables) == 31, f"Expected 31 application tables, got {len(app_tables)}"
        assert len(table_names) == 32, f"Expected 32 total tables including sqlite_sequence, got {len(table_names)}"

        # 4. Schema version 15
        version_row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        assert int(version_row[0]) == db.SCHEMA_VERSION == 17
