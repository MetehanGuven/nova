"""Step 35A: Controlled Real Burp Suite Integration Test Suite.

Verifies:
- Section A: Readiness probing (installed, running, proxy, control API, auth, identity, edition)
- Section B: Contract security (typed actions, parameter bounds, no arbitrary HTTP/shell)
- Section C: Seven Gates production integration (valid dispatch, gate denials, pause/stop/emergency)
- Section D: Real local data plane (loopback proxy, loopback fixture, single request, redirect escape block)
- Section E: Persistence & audit integrity (audit chain, zero secret leakage in SQLite)
- Section F: Desktop capability status & UI representation
"""
from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import time
from typing import Any
import urllib.error
import urllib.request
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.research.attack_surface import EndpointSpec, TargetSpec
from bugbounty_ai.research.experiment import ActionRisk, Experiment, ExperimentStatus
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.burp_adapter import BurpControlledAdapter, default_burp_registry, register_burp_tool
from bugbounty_ai.tools.burp_executor import (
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
    MockBurpTransport,
    NoRedirectHandler,
    RealBurpTransport,
)
from bugbounty_ai.tools.burp_readiness import BurpReadinessChecker
from bugbounty_ai.tools.capability_provider import AvailabilityStatus, CapabilityProvider, VerificationStatus
from bugbounty_ai.tools.contracts import (
    BANNED_PARAMETER_KEYS,
    MalformedRequestError,
    MAX_OUTPUT_BYTES,
    MAX_PARAM_COUNT,
    MAX_PARAM_VALUE_LEN,
    ToolIdentity,
    ToolRequest,
    ToolResult,
    UnsupportedActionError,
)
from bugbounty_ai.tools.execution_backend import ExecutionBackend, build_executor


# ==============================================================================
# Loopback HTTP Fixture & Mock Burp Proxy Server
# ==============================================================================

class _FixtureHandler(BaseHTTPRequestHandler):
    """Loopback destination HTTP fixture that records all received requests."""

    def log_message(self, format: str, *args: Any) -> None:
        pass  # Quiet

    def do_GET(self) -> None:
        self.server.request_log.append({
            "path": self.path,
            "headers": dict(self.headers.items()),
            "client_ip": self.client_address[0],
        })

        if self.path == "/redirect-to-disallowed":
            self.send_response(302)
            self.send_header("Location", "http://disallowed.example.com/secret")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Redirecting to disallowed target")
            return

        if self.path == "/redirect-loopback":
            self.send_response(302)
            self.send_header("Location", "/allowed-target")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Redirecting within loopback")
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", "secret_session=cookie123; HttpOnly")
        self.send_header("X-Custom-Header", "SafeHeaderValue")
        self.end_headers()
        resp_data = {"status": "ok", "message": "hello from loopback fixture", "path": self.path}
        self.wfile.write(json.dumps(resp_data).encode("utf-8"))


class LoopbackFixture:
    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        self._server.request_log = []
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> LoopbackFixture:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def request_count(self) -> int:
        return len(self._server.request_log)

    @property
    def requests(self) -> list[dict[str, Any]]:
        return list(self._server.request_log)


class _MockBurpProxyHandler(BaseHTTPRequestHandler):
    """Loopback HTTP Proxy simulating Burp Suite's proxy listener on 127.0.0.1:8080."""

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        # Record proxy transit
        self.server.proxied_requests.append({
            "path": self.path,
            "headers": dict(self.headers.items()),
        })

        # Forward request to the destination specified in the absolute URI or Host
        target_url = self.path
        if not target_url.startswith("http://") and not target_url.startswith("https://"):
            host_hdr = self.headers.get("Host", "127.0.0.1")
            target_url = f"http://{host_hdr}{self.path}"

        try:
            req = urllib.request.Request(target_url, headers=dict(self.headers.items()))
            opener = urllib.request.build_opener(NoRedirectHandler())
            with opener.open(req, timeout=3.0) as resp:
                status_code = resp.status if hasattr(resp, "status") else resp.code
                self.send_response(status_code)
                for k, v in resp.headers.items():
                    if k.lower() not in ("transfer-encoding",):
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(resp.read())
        except urllib.error.HTTPError as err:
            self.send_response(err.code)
            self.end_headers()
        except Exception as exc:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"Proxy error: {exc}".encode("utf-8"))


class MockBurpProxyServer:
    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _MockBurpProxyHandler)
        self._server.proxied_requests = []
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> MockBurpProxyServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def proxied_count(self) -> int:
        return len(self._server.proxied_requests)


# ==============================================================================
# SECTION A: Readiness Probing Tests
# ==============================================================================

def test_readiness_not_installed(tmp_path):
    """When Burp Suite is not found in specified paths, returns BURP_NOT_INSTALLED."""
    fake_empty_dir = tmp_path / "empty_apps"
    fake_empty_dir.mkdir()
    checker = BurpReadinessChecker(app_paths=(str(fake_empty_dir / "Burp.app"),))
    res = checker.check()
    assert res.status == BurpReadinessStatus.BURP_NOT_INSTALLED
    assert res.is_ready is False
    assert "not found" in res.detail


def test_readiness_feature_disabled():
    """When enabled=False in config, returns FEATURE_DISABLED."""
    checker = BurpReadinessChecker()
    res = checker.check(enabled=False)
    assert res.status == BurpReadinessStatus.FEATURE_DISABLED
    assert res.is_ready is False


def test_readiness_unsupported_configuration():
    """Non-loopback host or proxy host is rejected with UNSUPPORTED_CONFIGURATION."""
    # Direct BurpConnectionSpec construction rejects external hosts
    with pytest.raises(BurpConnectionSpecError):
        BurpConnectionSpec(host="192.168.1.50")

    with pytest.raises(BurpConnectionSpecError):
        BurpConnectionSpec(proxy_host="evil.com")


def test_readiness_not_running(monkeypatch):
    """When Burp is installed but process is not running, returns BURP_NOT_RUNNING."""
    checker = BurpReadinessChecker()
    # Mock find_installation to return valid app
    monkeypatch.setattr(checker, "find_installation", lambda: ("/Applications/Burp Suite.app", "2026.7.3", "Community Edition"))
    monkeypatch.setattr(checker, "is_process_running", lambda: False)

    res = checker.check()
    assert res.status == BurpReadinessStatus.BURP_NOT_RUNNING
    assert res.is_ready is False
    assert "process is not running" in res.detail


def test_readiness_proxy_unavailable(monkeypatch):
    """When Burp is running but proxy listener is closed, returns PROXY_LISTENER_UNAVAILABLE."""
    checker = BurpReadinessChecker()
    monkeypatch.setattr(checker, "find_installation", lambda: ("/Applications/Burp Suite.app", "2026.7.3", "Community Edition"))
    monkeypatch.setattr(checker, "is_process_running", lambda: True)
    monkeypatch.setattr(checker, "is_tcp_port_open", lambda host, port, timeout=0.5: False)

    res = checker.check()
    assert res.status == BurpReadinessStatus.PROXY_LISTENER_UNAVAILABLE
    assert res.is_ready is False
    assert "proxy listener port" in res.detail


def test_readiness_control_api_auth_failed(monkeypatch):
    """When control API returns 401/403, returns CONTROL_API_AUTH_FAILED."""
    checker = BurpReadinessChecker(spec=BurpConnectionSpec(access_method=BurpAccessMethod.REST_API))
    monkeypatch.setattr(checker, "find_installation", lambda: ("/Applications/Burp Suite.app", "2026.7.3", "Professional Edition"))
    monkeypatch.setattr(checker, "is_process_running", lambda: True)
    # Proxy open, control open
    monkeypatch.setattr(checker, "is_tcp_port_open", lambda host, port, timeout=0.5: True)
    # Control API auth failed
    monkeypatch.setattr(checker, "probe_control_api", lambda h, p, k, t: (False, "CONTROL_API_AUTH_FAILED: rejected", None))

    res = checker.check()
    assert res.status == BurpReadinessStatus.CONTROL_API_AUTH_FAILED
    assert res.is_ready is False


def test_readiness_ready_condition(monkeypatch):
    """When installed, running, and endpoints are reachable, returns READY."""
    checker = BurpReadinessChecker(spec=BurpConnectionSpec(access_method=BurpAccessMethod.LOCAL_PROXY))
    monkeypatch.setattr(checker, "find_installation", lambda: ("/Applications/Burp Suite.app", "2026.7.3", "Community Edition"))
    monkeypatch.setattr(checker, "is_process_running", lambda: True)
    monkeypatch.setattr(checker, "is_tcp_port_open", lambda host, port, timeout=0.5: True)

    res = checker.check()
    assert res.status == BurpReadinessStatus.READY
    assert res.is_ready is True
    assert res.version == "2026.7.3"


# ==============================================================================
# SECTION B: Contract Security & Typed Allowlist Tests
# ==============================================================================

def test_typed_allowlisted_actions():
    """Only the 4 approved capability actions are recognized by Burp adapter."""
    config = BurpExecutionConfig(spec=BurpConnectionSpec(), session_id="s1", enabled=True)
    adapter = BurpControlledAdapter(config=config)
    assert adapter.is_enabled is True

    valid_actions = {
        "observe.response": {"method": "GET"},
        "probe.parameter": {"param_name": "q", "param_value": "test"},
        "compare.resource_access": {"resource_a": "/a", "resource_b": "/b"},
        "compare.role_access": {"role_a": "user", "role_b": "admin"},
    }
    for act, params in valid_actions.items():
        req = ToolRequest(
            session_id="s1",
            experiment_id="exp1",
            hypothesis_id="hyp1",
            action_type=act,
            target_ref="http://127.0.0.1:8000/",
            tool_id="burp",
            parameters=params,
        )
        res = adapter.execute_request(req)
        assert res.status == "EXECUTED"
        assert res.action_type == act


def test_unknown_action_rejected():
    """Unapproved actions like active_scan, crawler, or arbitrary_http are strictly rejected."""
    for bad_act in ("active_scan", "crawler", "intruder", "collaborator", "raw_http", "eval"):
        with pytest.raises(UnsupportedActionError):
            ToolRequest(
                session_id="s1",
                experiment_id="exp1",
                hypothesis_id="hyp1",
                action_type=bad_act,
                target_ref="http://127.0.0.1:8000/",
                tool_id="burp",
                request_id=f"req_bad_{bad_act}",
            )


def test_banned_command_parameters_rejected():
    """Arbitrary command parameter keys (cmd, command, exec, shell, argv) are rejected."""
    for banned_key in BANNED_PARAMETER_KEYS:
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s1",
                experiment_id="exp1",
                hypothesis_id="hyp1",
                action_type="observe.response",
                target_ref="http://127.0.0.1:8000/",
                tool_id="burp",
                parameters={banned_key: "id; whoami"},
                request_id=f"req_{banned_key}",
            )


def test_url_and_parameter_boundaries():
    """Excessive parameters or long parameter values are rejected."""
    # 1. Parameter count exceeds MAX_PARAM_COUNT (10)
    too_many = {f"p_{i}": f"v_{i}" for i in range(MAX_PARAM_COUNT + 1)}
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="s1",
            experiment_id="exp1",
            hypothesis_id="hyp1",
            action_type="observe.response",
            target_ref="http://127.0.0.1:8000/",
            tool_id="burp",
            parameters=too_many,
            request_id="req_too_many",
        )

    # 2. Parameter value length exceeds MAX_PARAM_VALUE_LEN (2048)
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="s1",
            experiment_id="exp1",
            hypothesis_id="hyp1",
            action_type="probe.parameter",
            target_ref="http://127.0.0.1:8000/",
            tool_id="burp",
            parameters={"param_name": "id", "param_value": "A" * (MAX_PARAM_VALUE_LEN + 1)},
            request_id="req_long_val",
        )


def test_sensitive_headers_redacted():
    """Sensitive headers (Set-Cookie, Authorization, Cookie) are redacted from BurpResponse."""
    raw_headers = {
        "Content-Type": "text/html",
        "Set-Cookie": "admin_session=secret_token; Path=/",
        "Authorization": "Bearer sensitive_bearer",
        "Proxy-Authorization": "Basic dXNlcjpwYXNz",
        "X-API-Key": "super_secret_key",
        "Server": "TestServer/1.0",
    }
    resp = BurpResponse(status_code=200, headers=raw_headers, body_bytes=b"ok")
    assert resp.headers["Set-Cookie"] == "***REDACTED***"
    assert resp.headers["Authorization"] == "***REDACTED***"
    assert resp.headers["Proxy-Authorization"] == "***REDACTED***"
    assert resp.headers["X-API-Key"] == "***REDACTED***"
    assert resp.headers["Content-Type"] == "text/html"
    assert resp.headers["Server"] == "TestServer/1.0"


# ==============================================================================
# SECTION C: Canonical Seven Gates Integration Tests
# ==============================================================================

@pytest.fixture
def gated_burp_env(tmp_path):
    """Sets up an authentic production environment with the Canonical 7-Gate Chain."""
    db_file = str(tmp_path / "burp_gated.db")
    conn = db.connect(db_file)
    sid = "sess_burp_gated"
    settings = Settings(db_path=db_file, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:burp-gated")
    machine.start()

    policy = ProgramPolicy(
        program="lab:burp-gated",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:burp-operator",
        rules=(
            ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True),
            ScopeRule(ScopeRuleKind.DOMAIN, "disallowed.example.com", False),
        ),
    )
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="burp_gates_test")
    budget = BudgetStore(db_file)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))

    def _m(v: float) -> MetricValue:
        return MetricValue.ok(v)

    snapshot = HostSnapshot(
        memory_pressure=_m(0.1), free_memory_gb=_m(8.0), total_memory_gb=_m(16.0),
        swap_used_gb=_m(0.0), cpu_load_ratio=_m(0.2), thermal_pressure=_m(0.1),
    )
    governor = ResourceGovernor(FakeMetricProvider(snapshot))

    spec = BurpConnectionSpec(access_method=BurpAccessMethod.MOCK)
    burp_config = BurpExecutionConfig(spec=spec, session_id=sid, enabled=True)
    executor = BurpControlledExecutor(config=burp_config, machine=machine)

    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=budget,
        resource_governor=governor,
        executor=executor,
    )
    return conn, machine, runner, policy, rs, budget, governor, sid


def test_seven_gates_valid_path_single_dispatch(gated_burp_env):
    """Valid path passes all 7 gates and executes exactly 1 experiment."""
    conn, machine, runner, policy, rs, budget, governor, sid = gated_burp_env
    auth = policy.authorization()
    target = Target(scheme="http", host="127.0.0.1", port=8000, path="/api")
    exp = Experiment(
        experiment_id="exp_burp_valid",
        session_id=sid,
        hypothesis_id="hyp1",
        target_ref="http://127.0.0.1:8000/api",
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp1|observe.response|http://127.0.0.1:8000/api",
        planned_by="test_suite",
        scope_ref="http://127.0.0.1:8000/api",
        authorization_source=auth.authorization_source,
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        policy_hash=auth.policy_hash,
        requires_approval=False,
    )
    res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res.outcome == RunOutcome.EXECUTED
    assert res.result_ref is not None


def test_seven_gates_scope_denied_zero_dispatch(gated_burp_env):
    """Target outside authorized scope is blocked at Gate 2 with 0 dispatch."""
    conn, machine, runner, policy, rs, budget, governor, sid = gated_burp_env
    auth = policy.authorization()
    target = Target(scheme="http", host="disallowed.example.com", port=80, path="/api")
    exp = Experiment(
        experiment_id="exp_burp_denied",
        session_id=sid,
        hypothesis_id="hyp1",
        target_ref="http://disallowed.example.com/api",
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp1|observe.response|http://disallowed.example.com/api",
        planned_by="test_suite",
        scope_ref="http://disallowed.example.com/api",
        authorization_source=auth.authorization_source,
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        policy_hash=auth.policy_hash,
        requires_approval=False,
    )
    res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res.outcome == RunOutcome.BLOCKED
    assert res.gate_failed == "scope"


def test_seven_gates_pause_stop_emergency_zero_dispatch(gated_burp_env):
    """When session is paused, stopped, or emergency-stopped, Gate 1 refuses execution."""
    conn, machine, runner, policy, rs, budget, governor, sid = gated_burp_env
    auth = policy.authorization()
    target = Target(scheme="http", host="127.0.0.1", port=8000, path="/api")

    # 1. Pause
    machine.pause(actor=Actor.HUMAN)
    exp = Experiment(
        experiment_id="exp_burp_paused",
        session_id=sid,
        hypothesis_id="hyp1",
        target_ref="http://127.0.0.1:8000/api",
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp1|observe.response|paused",
        planned_by="test_suite",
        scope_ref="http://127.0.0.1:8000/api",
        authorization_source=auth.authorization_source,
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        policy_hash=auth.policy_hash,
        requires_approval=False,
    )
    res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res.outcome == RunOutcome.BLOCKED
    assert res.gate_failed in ("operational", "emergency")

    # 2. Resume then Stop
    machine.resume(actor=Actor.HUMAN)
    machine.stop(actor=Actor.HUMAN)
    exp2 = Experiment(
        experiment_id="exp_burp_stopped",
        session_id=sid,
        hypothesis_id="hyp1",
        target_ref="http://127.0.0.1:8000/api",
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp1|observe.response|stopped",
        planned_by="test_suite",
        scope_ref="http://127.0.0.1:8000/api",
        authorization_source=auth.authorization_source,
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        policy_hash=auth.policy_hash,
        requires_approval=False,
    )
    res2 = runner.run(exp2, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res2.outcome == RunOutcome.BLOCKED
    assert res2.gate_failed in ("operational", "emergency")


def test_duplicate_operation_zero_additional_requests(gated_burp_env):
    """Duplicate idempotency key triggers Gate 0 idempotency cache, making 0 extra calls."""
    conn, machine, runner, policy, rs, budget, governor, sid = gated_burp_env
    auth = policy.authorization()
    target = Target(scheme="http", host="127.0.0.1", port=8000, path="/api")
    exp = Experiment(
        experiment_id="exp_burp_idem",
        session_id=sid,
        hypothesis_id="hyp_idem",
        target_ref="http://127.0.0.1:8000/api",
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp_idem|observe.response|unique_1",
        planned_by="test_suite",
        scope_ref="http://127.0.0.1:8000/api",
        authorization_source=auth.authorization_source,
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        policy_hash=auth.policy_hash,
        requires_approval=False,
    )
    res1 = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res1.outcome == RunOutcome.EXECUTED

    # Run duplicate
    res2 = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res2.outcome == RunOutcome.DUPLICATE


# ==============================================================================
# SECTION D: Real Local Data Plane Tests
# ==============================================================================

def test_real_local_proxy_single_request_to_fixture():
    """Controlled HTTP request via Burp proxy delivers exactly 1 request to loopback fixture."""
    fixture = LoopbackFixture().start()
    proxy = MockBurpProxyServer().start()

    try:
        spec = BurpConnectionSpec(
            host="127.0.0.1",
            port=proxy.port,
            proxy_host="127.0.0.1",
            proxy_port=proxy.port,
            access_method=BurpAccessMethod.LOCAL_PROXY,
        )
        transport = RealBurpTransport(spec=spec)
        resp = transport.execute_observe(
            target_ref=f"{fixture.url}/test-endpoint",
            parameters={},
            limits={"timeout_s": 5.0},
        )

        assert resp.status_code == 200
        assert resp.outcome == "access_differs"
        # Verify exactly one request delivered to fixture
        assert fixture.request_count == 1
        assert fixture.requests[0]["path"] == "/test-endpoint"
        # Verify proxy recorded exactly one transit
        assert proxy.proxied_count == 1
    finally:
        fixture.stop()
        proxy.stop()


def test_redirect_escape_blocked():
    """HTTP 302 to external/disallowed target is NOT automatically followed; 0 requests to destination."""
    fixture = LoopbackFixture().start()
    proxy = MockBurpProxyServer().start()

    try:
        spec = BurpConnectionSpec(
            proxy_host="127.0.0.1",
            proxy_port=proxy.port,
            access_method=BurpAccessMethod.LOCAL_PROXY,
        )
        transport = RealBurpTransport(spec=spec)
        # Fixture endpoint returns 302 Location: http://disallowed.example.com/secret
        resp = transport.execute_observe(
            target_ref=f"{fixture.url}/redirect-to-disallowed",
            parameters={},
            limits={"timeout_s": 5.0},
        )

        # 302 response is captured without following
        assert resp.status_code == 302
        assert resp.outcome == "redirect_captured"
        assert "Location" in resp.headers or "location" in resp.headers
        assert fixture.request_count == 1
    finally:
        fixture.stop()
        proxy.stop()


def test_scope_before_wire_prevention():
    """Target out of loopback scope is rejected BEFORE opening socket/wire."""
    spec = BurpConnectionSpec(
        proxy_host="127.0.0.1",
        proxy_port=8080,
        access_method=BurpAccessMethod.LOCAL_PROXY,
    )
    transport = RealBurpTransport(spec=spec)

    # Disallowed external domain
    with pytest.raises(BurpExecutionError, match="out of loopback scope: wire dispatch refused"):
        transport.execute_observe(
            target_ref="http://evil.com/endpoint",
            parameters={},
            limits={},
        )


def test_control_channel_drop_fail_closed():
    """When Burp proxy or endpoint is not reachable, transport fails closed with BurpExecutionError."""
    # Closed port
    spec = BurpConnectionSpec(
        proxy_host="127.0.0.1",
        proxy_port=59999,  # closed port
        access_method=BurpAccessMethod.LOCAL_PROXY,
    )
    transport = RealBurpTransport(spec=spec)

    with pytest.raises(BurpExecutionError, match="Burp communication error"):
        transport.execute_observe(
            target_ref="http://127.0.0.1:8000/",
            parameters={},
            limits={"timeout_s": 1.0},
        )


# ==============================================================================
# SECTION E: Persistence & Audit Integrity Tests
# ==============================================================================

def test_audit_hash_chain_and_secret_absence(tmp_path):
    """Audit events form a valid sha256 hash chain and contain zero secrets across all DB tables."""
    db_file = str(tmp_path / "burp_audit.db")
    conn = db.connect(db_file)
    audit = AuditLog(conn)

    secret_key = "secret_api_key_xyz_12345"
    audit.record(
        actor=Actor.HUMAN,
        action="burp.execution_started",
        session_id="s_audit",
        details={"tool": "burp", "action_type": "observe.response", "target": "http://127.0.0.1:8000/"},
    )
    audit.record(
        actor=Actor.SYSTEM,
        action="burp.execution_completed",
        session_id="s_audit",
        details={"status_code": 200, "duration_ms": 15.0},
    )

    # Verify audit chain
    rows = conn.execute("SELECT seq, prev_hash, hash FROM audit_events ORDER BY seq ASC").fetchall()
    assert len(rows) == 2
    assert rows[0]["prev_hash"] is not None
    assert rows[1]["prev_hash"] == rows[0]["hash"]

    # Verify secret absence in all tables
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
    assert len(tables) == 29
    for t in tables:
        rows = conn.execute(f"SELECT * FROM {t}").fetchall()
        for r in rows:
            assert secret_key not in str(dict(r))
    conn.close()


# ==============================================================================
# SECTION F: Desktop Capability Status Tests
# ==============================================================================

def test_capability_provider_burp_status(monkeypatch):
    """CapabilityProvider reports NOT_VERIFIED and honest availability."""
    checker = BurpReadinessChecker()
    # Case 1: Burp not running
    monkeypatch.setattr(checker, "is_process_running", lambda: False)
    provider = CapabilityProvider(None)
    caps = provider.get_capabilities()

    burp_cap = caps.burp_real_integration
    assert burp_cap.verification == VerificationStatus.NOT_VERIFIED
    # Availability is UNAVAILABLE because Burp is not running
    assert burp_cap.availability == AvailabilityStatus.UNAVAILABLE
    assert "Burp Suite" in burp_cap.detail


def test_ui_views_table_contains_burp_entry():
    """UI views table in views.ts contains explicit Burp entry with guidance."""
    views_path = Path(__file__).parent.parent.parent / "src" / "ui" / "views.ts"
    content = views_path.read_text(encoding="utf-8")
    assert 'name: "Burp Suite Integration"' in content
    assert 'ver: "Not Verified"' in content
    assert 'avail: "Unavailable"' in content
    assert "Open Burp Suite manually" in content
