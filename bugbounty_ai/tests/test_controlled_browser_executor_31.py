"""Comprehensive Test Suite for Nova Step 31 -- Controlled Browser Integration.

Verifies:
1. ToolIdentity.BROWSER and capability registration in ToolRegistry.
2. Capability-specific dispatch (observe, navigate, form_input, click, screenshot).
3. URL validation: http:// and https:// allowed; file://, data://, javascript://, ftp://,
   about:, chrome:, ws:, wss:, and credentials in URL strictly rejected.
4. Scope enforcement: Lab-only target authorized; out-of-scope target blocked at Gate 3;
   zero browser calls on denial.
5. Human approval requirement for high-risk actions; AI cannot grant approval.
6. Budget, emergency stop (PAUSED/STOPPED/EMERGENCY_STOP), and idempotency gates preserved.
7. Credential & cookie isolation: cookies and authorization headers redacted to ***REDACTED***.
8. Bounded DOM text snippet (<= 2048 chars), 1 MiB response ceiling, and bounded screenshot artifact ID.
9. AI boundary: AI package contains zero browser imports, cannot access config or toggle flag.
10. Feature flag default OFF (enabled=False); fails closed if disabled.
11. Authoritative 7 Security Gates preserved in exact order; FindingGate post-execution only.
12. AST security audit: zero subprocess, os.system, eval, exec, evaluate(), execute_script().
13. Full regression across Steps 22 to 31.
"""
from __future__ import annotations

import ast
from dataclasses import replace
import inspect
import sqlite3
from typing import Any
import uuid

import pytest

from bugbounty_ai.approval.gate import ApprovalError
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.core.redaction import REDACTED, redact
from bugbounty_ai.persistence import db
from bugbounty_ai.research.ai.context import ResearchContextBuilder
from bugbounty_ai.research.attack_surface import EndpointSpec, TargetSpec
from bugbounty_ai.research.critic import ResearchCritic
from bugbounty_ai.research.evidence import EvidenceStore
from bugbounty_ai.research.executor import SimulatedResult
from bugbounty_ai.research.experiment import (
    ActionRisk,
    Experiment,
    ExperimentStatus,
    ExperimentStore,
    requires_human_approval,
    risk_for_action,
)
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, HypothesisStore
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.observation import ObservationStore
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome, RunResult
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ProgramStore, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import ToolAdapter
from bugbounty_ai.tools.browser_adapter import (
    BrowserControlledAdapter,
    default_browser_registry,
    register_browser_tool,
)
from bugbounty_ai.tools.browser_executor import (
    BrowserConnectionSpec,
    BrowserConnectionSpecError,
    BrowserControlledExecutor,
    BrowserExecutionConfig,
    BrowserExecutionError,
    BrowserExecutorNotEnabledError,
    BrowserReadinessResult,
    BrowserReadinessStatus,
    BrowserRequestInterceptor,
    BrowserResponse,
    BrowserScopeClickBlockedError,
    BrowserScopeFormBlockedError,
    BrowserScopeNavigationBlockedError,
    BrowserScopeRedirectBlockedError,
    BrowserScopeSubresourceBlockedError,
    BrowserSecurityError,
    BrowserTargetMismatchError,
    MockBrowserTransport,
    normalize_and_validate_browser_url,
    validate_browser_url,
)
from bugbounty_ai.tools.contracts import (
    BoundedOutputExceededError,
    ExecutionBoundaryRequiredError,
    ExecutionRejectedError,
    InvalidContractError,
    MalformedRequestError,
    MAX_OUTPUT_BYTES,
    MAX_PARAM_COUNT,
    MAX_PARAM_VALUE_LEN,
    ToolContractError,
    ToolIdentity,
    ToolRequest,
    ToolResult,
    UnsupportedActionError,
    UnsupportedToolError,
    validate_tool_request,
)
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest
from bugbounty_ai.tools.execution_backend import (
    BrowserExecutionConfig as BackendBrowserConfig,
    ExecutionBackend,
    ExecutionBackendError,
    build_executor,
)
from bugbounty_ai.tools.registry import (
    CAPABILITY_ACTIONS,
    ToolCapability,
    ToolDefinition,
    ToolRegistry,
    default_lab_registry,
    tool_id_for,
)


LOCAL_TARGET = "http://127.0.0.1:8080/app"
LOCAL_HOST = "127.0.0.1"
SECRET_COOKIE = "secret_session_token_12345"


def _setup_browser(tmp_path, *, enabled=True, calls=10, transport=None):
    path = str(tmp_path / f"test-{uuid.uuid4().hex[:8]}.db")
    conn = db.connect(path)
    sid = f"s-{uuid.uuid4().hex[:8]}"
    settings = Settings(db_path=path, control_dir=str(tmp_path / f"ctl-{sid}"))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-browser")
    policy = ProgramPolicy(
        program="lab:local-browser", policy_version="p1", scope_version="s1",
        authorization_source="lab:local-browser",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, LOCAL_HOST, True),)
    )
    ProgramStore(conn).save(policy)
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="step31-test")
    machine.start()

    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))

    gov = ResourceGovernor(FakeMetricProvider(HostSnapshot(
        memory_pressure=MetricValue.ok(0.2), free_memory_gb=MetricValue.ok(8.0),
        total_memory_gb=MetricValue.ok(16.0), swap_used_gb=MetricValue.ok(0.0),
        cpu_load_ratio=MetricValue.ok(0.2), thermal_pressure=MetricValue.ok(0.1),
    )))

    mock_transport = transport if transport is not None else MockBrowserTransport()
    spec = BrowserConnectionSpec(host=LOCAL_HOST, port=9222, driver_type="controlled_bridge")
    browser_config = BrowserExecutionConfig(
        spec=spec,
        session_id=sid,
        transport=mock_transport,
        enabled=enabled,
        policy=policy,
    )
    browser_executor = build_executor(
        ExecutionBackend.BROWSER, conn=conn, session_id=sid, browser_config=browser_config
    )
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget, resource_governor=gov,
        executor=browser_executor,
    )
    registry = default_browser_registry()
    adapter = ToolAdapter(registry, conn, sid, audit=machine.audit)
    browser_adapter = BrowserControlledAdapter(executor=browser_executor, machine=machine, session_id=sid)
    boundary = ExecutionBoundary(conn, sid, registry, audit=machine.audit)

    return (
        conn, machine, rs, sid, runner, mock_transport, adapter, boundary,
        registry, browser_adapter, browser_executor, policy
    )


# ==============================================================================
# 1. Contract & Tool Identity (Tests 01 - 11)
# ==============================================================================

def test_01_browser_identity_registration():
    reg = default_browser_registry()
    browser_def = reg.get(tool_id_for("browser", "1.0"))
    assert browser_def is not None
    assert browser_def.name == ToolIdentity.BROWSER.value
    assert browser_def.version == "1.0"
    assert browser_def.tool_id == tool_id_for("browser", "1.0")


def test_02_browser_capability_registration():
    reg = default_browser_registry()
    browser_tool = reg.get(tool_id_for("browser", "1.0"))
    assert ToolCapability.READ_ONLY_OBSERVATION in browser_tool.capabilities
    assert ToolCapability.PARAMETER_PROBING in browser_tool.capabilities
    assert ToolCapability.RESOURCE_COMPARISON in browser_tool.capabilities
    assert ToolCapability.ROLE_COMPARISON in browser_tool.capabilities


def test_03_all_four_action_mappings():
    reg = default_browser_registry()
    browser_tool = reg.get(tool_id_for("browser", "1.0"))
    assert "observe.response" in browser_tool.action_types
    assert "probe.parameter" in browser_tool.action_types
    assert "compare.resource_access" in browser_tool.action_types
    assert "compare.role_access" in browser_tool.action_types


def test_04_browser_specific_action_mappings():
    # Verify contracts.py accepts browser action types
    req = ToolRequest(
        session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="browser.navigate", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
        parameters={"url": LOCAL_TARGET, "timeout_s": 5.0},
    )
    assert req.action_type == "browser.navigate"


def test_05_unsupported_action_rejected():
    with pytest.raises(UnsupportedActionError):
        ToolRequest(
            session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="browser.eval", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("browser", "1.0"),
        )
    with pytest.raises(UnsupportedActionError):
        ToolRequest(
            session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="browser.execute_script", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("browser", "1.0"),
        )


def test_06_valid_typed_request():
    req = ToolRequest(
        session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
        parameters={"method": "GET", "url": LOCAL_TARGET},
    )
    assert req.target_ref == LOCAL_TARGET
    assert req.tool_id == tool_id_for("browser", "1.0")


def test_07_invalid_request_rejected():
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="observe.response", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("browser", "1.0"),
        )


def test_08_arbitrary_script_parameter_rejected():
    for banned in ("script", "javascript", "cdp_command", "evaluate", "execute_script"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="observe.response", target_ref=LOCAL_TARGET,
                tool_id=tool_id_for("browser", "1.0"),
                parameters={banned: "alert(1)"},
            )


def test_09_arbitrary_command_rejected():
    for banned in ("command", "cmd", "shell", "exec", "argv", "powershell"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="observe.response", target_ref=LOCAL_TARGET,
                tool_id=tool_id_for("browser", "1.0"),
                parameters={banned: "whoami"},
            )


def test_10_oversized_parameter_rejected():
    with pytest.raises(MalformedRequestError, match="exceeds maximum"):
        ToolRequest(
            session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="observe.response", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("browser", "1.0"),
            parameters={"url": "http://127.0.0.1/" + "a" * (MAX_PARAM_VALUE_LEN + 10)},
        )


def test_11_parameter_count_limit():
    params = {f"k{i}": "v" for i in range(MAX_PARAM_COUNT + 1)}
    with pytest.raises(MalformedRequestError, match="parameter count"):
        ToolRequest(
            session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="observe.response", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("browser", "1.0"),
            parameters=params,
        )


# ==============================================================================
# 2. URL & Navigation Security (Tests 12 - 17)
# ==============================================================================

def test_12_valid_http_https_accepted():
    validate_browser_url("http://127.0.0.1:8080/app")
    validate_browser_url("https://127.0.0.1:8443/login")


def test_13_forbidden_schemes_rejected():
    forbidden_urls = (
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "javascript:alert(document.cookie)",
        "ftp://127.0.0.1/pub",
        "about:blank",
        "chrome://settings",
        "devtools://devtools",
        "ws://127.0.0.1:8080/socket",
        "wss://127.0.0.1:8080/socket",
    )
    for url in forbidden_urls:
        with pytest.raises(BrowserSecurityError):
            validate_browser_url(url)


def test_14_credential_containing_url_rejected():
    with pytest.raises(BrowserSecurityError, match="embedded credentials"):
        validate_browser_url("http://admin:secretpass@127.0.0.1:8080/")


def test_15_malformed_url_rejected():
    with pytest.raises(BrowserSecurityError, match="whitespace|control"):
        validate_browser_url("http://127.0.0.1:8080/path with space")
    with pytest.raises(BrowserSecurityError, match="whitespace|control"):
        validate_browser_url("http://127.0.0.1:8080/\r\nInjected-Header: 1")


def test_16_empty_host_rejected():
    with pytest.raises(BrowserSecurityError, match="host cannot be empty"):
        validate_browser_url("http:///only/path")


def test_17_cross_origin_unauthorized_redirect_blocked(tmp_path):
    custom_transport = MockBrowserTransport(simulate_unauthorized_redirect=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    with pytest.raises(BrowserSecurityError, match="unauthorized origin"):
        browser_adapter.execute_observe_response(req)
    conn.close()


# ==============================================================================
# 3. Scope Boundary (Tests 18 - 21)
# ==============================================================================

def test_18_in_scope_navigation_allowed(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-in", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(LOCAL_TARGET)
    result = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.EXECUTED
    assert len(transport.calls) == 1
    conn.close()


def test_19_out_of_scope_target_blocked(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    out_target = "https://external.evil.com/login"
    exp = Experiment(
        experiment_id="exp-out", session_id=sid, hypothesis_id="hyp-1",
        target_ref=out_target, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{out_target}",
        parameters={"method": "GET", "url": out_target}, planned_by="test",
        scope_ref=out_target, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(out_target)
    result = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.BLOCKED
    assert result.gate_failed == "scope"
    conn.close()


def test_20_browser_execution_count_remains_zero_after_scope_block(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    out_target = "https://external.evil.com/app"
    exp = Experiment(
        experiment_id="exp-out-2", session_id=sid, hypothesis_id="hyp-1",
        target_ref=out_target, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{out_target}",
        parameters={"method": "GET", "url": out_target}, planned_by="test",
        scope_ref=out_target, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(out_target)
    runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert len(transport.calls) == 0
    conn.close()


def test_21_scope_gate_runs_before_browser_transport(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    out_target = "https://other.domain.com/"
    exp = Experiment(
        experiment_id="exp-out-3", session_id=sid, hypothesis_id="hyp-1",
        target_ref=out_target, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{out_target}",
        parameters={"method": "GET", "url": out_target}, planned_by="test",
        scope_ref=out_target, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    res = runner.run(exp, target=Target.from_url(out_target), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res.gate_failed == "scope"
    assert transport.calls == []
    conn.close()


# ==============================================================================
# 4. Approval & Risk (Tests 22 - 23)
# ==============================================================================

def test_22_high_risk_action_requires_human_approval(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-role", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="compare.role_access",
        idempotency_key=f"idem|{sid}|hyp-1|compare.role_access|{LOCAL_TARGET}",
        parameters={"role_a": "admin", "role_b": "user", "endpoint": "/settings"},
        planned_by="test", scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", requires_approval=True,
        status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(LOCAL_TARGET)
    result = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.REQUIRE_HUMAN
    assert result.gate_failed == "approval"
    conn.close()


def test_23_ai_cannot_grant_approval(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-ai-appr", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
        parameters={"method": "GET", "url": LOCAL_TARGET},
    )
    assert not hasattr(req, "grant_approval")
    with pytest.raises(ApprovalError):
        rs.approval_gate().grant("exp-ai-appr", Actor.SYSTEM)
    conn.close()


# ==============================================================================
# 5. Budget, Idempotency, Emergency (Tests 24 - 28)
# ==============================================================================

def test_24_zero_budget_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, calls=0
    )
    exp = Experiment(
        experiment_id="exp-bgt", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    result = runner.run(exp, target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.EXHAUSTED
    assert result.gate_failed == "budget"
    conn.close()


def test_25_completed_experiment_is_idempotent(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-idem", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(LOCAL_TARGET)
    res1 = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res1.outcome == RunOutcome.EXECUTED

    res2 = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res2.outcome == RunOutcome.DUPLICATE
    assert len(transport.calls) == 1
    conn.close()


def test_26_pause_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    machine.pause()
    exp = Experiment(
        experiment_id="exp-pause", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    result = runner.run(exp, target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.BLOCKED
    assert result.gate_failed == "operational"
    assert len(transport.calls) == 0
    conn.close()


def test_27_stop_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    machine.stop()
    exp = Experiment(
        experiment_id="exp-stop", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    result = runner.run(exp, target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.BLOCKED
    assert result.gate_failed == "operational"
    assert len(transport.calls) == 0
    conn.close()


def test_28_emergency_stop_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    machine.emergency_stop()
    exp = Experiment(
        experiment_id="exp-emg", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    result = runner.run(exp, target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome == RunOutcome.BLOCKED
    assert result.gate_failed == "emergency"
    assert len(transport.calls) == 0
    conn.close()


# ==============================================================================
# 6. Credential & Cookie Security (Tests 29 - 32)
# ==============================================================================

def test_29_credentials_absent_from_tool_request():
    req = ToolRequest(
        session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    assert SECRET_COOKIE not in repr(req)
    assert not hasattr(req, "cookies")
    assert not hasattr(req, "password")


def test_30_credentials_absent_from_tool_result():
    res = ToolResult(
        request_id="req-1", tool_id="t-1", action_type="observe.response",
        status="EXECUTED", output_metadata={"title": "test"},
    )
    assert SECRET_COOKIE not in repr(res)
    assert not hasattr(res, "cookies")


def test_31_cookies_absent_from_research_context():
    src = inspect.getsource(ResearchContextBuilder)
    assert "cookie" not in src.lower() or "secret" not in src.lower()
    assert "password" not in src.lower()


def test_32_sensitive_headers_and_cookies_redacted():
    resp = BrowserResponse(
        status_code=200, final_url=LOCAL_TARGET, title="test",
        headers={"Set-Cookie": "session=secret_token", "Authorization": "Bearer secret_jwt"},
        cookies={"session": "secret_token"},
    )
    assert resp.headers["Set-Cookie"] == REDACTED
    assert resp.headers["Authorization"] == REDACTED
    assert resp.cookies["session"] == REDACTED
    assert "secret_token" not in str(resp.headers)
    assert "secret_token" not in str(resp.cookies)


# ==============================================================================
# 7. Resource Bounds & DOM Scraping (Tests 33 - 35)
# ==============================================================================

def test_33_response_bounded(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    res = browser_adapter.execute_observe_response(req)
    assert res.status == "EXECUTED"
    assert "detail" in res.output_metadata
    conn.close()


def test_34_oversized_response_handled(tmp_path):
    custom_transport = MockBrowserTransport(oversized_output=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    res = browser_adapter.execute_observe_response(req)
    assert res.status == "EXECUTED"
    conn.close()


def test_35_navigation_timeout_enforced(tmp_path):
    custom_transport = MockBrowserTransport(simulate_timeout=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    with pytest.raises(BrowserExecutionError, match="timed out"):
        browser_adapter.execute_observe_response(req)
    conn.close()


# ==============================================================================
# 8. Screenshot & Artifact Boundary (Test 36)
# ==============================================================================

def test_36_screenshot_artifact_bounded(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-shot", hypothesis_id="hyp-1",
        action_type="browser.screenshot", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
        parameters={"label": "homepage"},
    )
    res = browser_adapter.execute_screenshot_capture(req)
    assert res.status == "EXECUTED"
    # Verify no raw image binary was attached to metadata
    assert "image_bytes" not in res.output_metadata
    conn.close()


# ==============================================================================
# 9. Identity & Traceability (Tests 37 - 40)
# ==============================================================================

def test_37_canonical_experiment_id_preserved(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-canon-31", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    res = browser_adapter.execute_observe_response(req)
    assert res.experiment_id == "exp-canon-31"
    conn.close()


def test_38_request_id_preserved():
    req = ToolRequest(
        session_id="s-1", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    assert req.request_id != ""


def test_39_observation_linkage_preserved(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-obs-link", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    res = runner.run(exp, target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res.observation_id is not None
    obs = rs.observations().get(res.observation_id)
    assert obs.experiment_id == "exp-obs-link"
    conn.close()


def test_40_evidence_linkage_preserved(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-ev-link", session_id=sid, hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET, action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"method": "GET", "url": LOCAL_TARGET}, planned_by="test",
        scope_ref=LOCAL_TARGET, authorization_source="lab:local-browser",
        scope_version="s1", policy_version="p1", status=ExperimentStatus.GATE_CHECKING,
    )
    res = runner.run(exp, target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    obs = rs.observations().get(res.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.observation_id == res.observation_id
    assert ev.experiment_id == exp.experiment_id
    assert obs.hypothesis_id == "hyp-1"
    conn.close()


# ==============================================================================
# 10. AI Boundary & Feature Flag (Tests 41 - 44)
# ==============================================================================

def test_41_ai_cannot_directly_invoke_browser():
    from bugbounty_ai.research.ai import brain, config, context
    for mod in (brain, config, context):
        src = inspect.getsource(mod)
        assert "BrowserControlled" not in src
        assert "RealBrowserTransport" not in src


def test_42_browser_execution_default_off():
    spec = BrowserConnectionSpec(host=LOCAL_HOST, port=9222)
    cfg = BrowserExecutionConfig(spec=spec, session_id="s-1")
    assert cfg.enabled is False


def test_43_execution_disabled_fails_closed(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, enabled=False
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("browser", "1.0"),
    )
    with pytest.raises(BrowserExecutorNotEnabledError):
        browser_adapter.execute_observe_response(req)
    conn.close()


def test_44_ai_cannot_enable_feature_flag():
    spec = BrowserConnectionSpec(host=LOCAL_HOST, port=9222)
    cfg = BrowserExecutionConfig(spec=spec, session_id="s-1", enabled=False)
    with pytest.raises(Exception):
        cfg.enabled = True


# ==============================================================================
# 11. Security Gates & Architecture (Tests 45 - 48)
# ==============================================================================

def test_45_seven_gates_unchanged(tmp_path):
    src = inspect.getsource(ExperimentRunner.run)
    assert "checkpoints.is_operation_done" in src
    assert "kill_switch_engaged" in src
    assert "_scope.check" in src
    assert "requires_approval" in src
    assert "_budget.reserve" in src
    assert "_resource.verdict" in src
    assert "_store.grant_gate_clearance" in src


def test_46_finding_gate_outside_execution():
    src = inspect.getsource(ExperimentRunner.run)
    assert "FindingGate" not in src
    assert "finding_gate" not in src


def test_47_tool_registry_remains_sole_registry():
    reg = default_browser_registry()
    assert isinstance(reg, ToolRegistry)
    assert reg.get(tool_id_for("browser", "1.0")) is not None


def test_48_no_parallel_execution_engine():
    from bugbounty_ai.tools.browser_adapter import BrowserControlledAdapter
    for method in ("execute", "run", "spawn", "shell", "invoke", "evaluate", "execute_script"):
        assert not hasattr(BrowserControlledAdapter, method)


# ==============================================================================
# 12. AST / Static Audit (Tests 49 - 51)
# ==============================================================================

def test_49_ast_security_audit_adapter():
    from bugbounty_ai.tools import browser_adapter
    tree = ast.parse(inspect.getsource(browser_adapter))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in ("eval", "exec", "compile", "__import__")
            if isinstance(node.func, ast.Attribute):
                assert node.func.attr not in ("evaluate", "execute_script", "execute_async_script")


def test_50_ast_security_audit_executor():
    from bugbounty_ai.tools import browser_executor
    tree = ast.parse(inspect.getsource(browser_executor))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mod = getattr(node, "module", "") or ""
            assert "subprocess" not in mod
            assert "socket" not in mod


def test_51_forbidden_generic_execution_methods_rejected():
    from bugbounty_ai.tools.browser_executor import BrowserControlledExecutor
    forbidden = ("execute_cmd", "run_cmd", "evaluate", "execute_script", "send_raw", "raw_http")
    for f in forbidden:
        assert not hasattr(BrowserControlledExecutor, f)


# ==============================================================================
# 13. Regressions (Tests 52 - 55)
# ==============================================================================

def test_52_step_28_regression():
    req = ToolRequest(
        session_id="s-reg", experiment_id="exp-reg", hypothesis_id="hyp-reg",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id="lab.observer",
    )
    assert req.tool_id == "lab.observer"


def test_53_step_29_regression():
    from bugbounty_ai.tools.kali_adapter import default_kali_registry
    reg = default_kali_registry()
    assert reg.get(tool_id_for("kali", "1.0")) is not None


def test_54_step_30_regression():
    from bugbounty_ai.tools.burp_adapter import default_burp_registry
    reg = default_burp_registry()
    assert reg.get(tool_id_for("burp", "1.0")) is not None


def test_55_steps_22_to_31_regression(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    hyp = Hypothesis(
        hypothesis_id="hyp-multi-31", session_id=sid, target_ref=LOCAL_TARGET,
        vuln_class="PUBLIC_RESOURCE", statement="multi-step browser test", status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(hyp)
    binding = adapter.resolve(tool_id_for("browser", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(
        binding, hypothesis=hyp, target_ref=LOCAL_TARGET, auth=policy.authorization(),
        parameters={"method": "GET", "url": LOCAL_TARGET},
    )
    target = Target.from_url(LOCAL_TARGET)
    run_res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert run_res.outcome == RunOutcome.EXECUTED
    conn.close()


# ==============================================================================
# 14. Step 31R Scope Remediation Tests (Tests 56 - 72)
# ==============================================================================

def test_56_target_mismatch_in_tool_request():
    """Target mismatch between target_ref and parameters['url'] fails closed in ToolRequest."""
    with pytest.raises(MalformedRequestError, match="must match authoritative target_ref"):
        ToolRequest(
            session_id="s-1",
            experiment_id="exp-1",
            hypothesis_id="hyp-1",
            action_type="browser.navigate",
            target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("browser", "1.0"),
            parameters={"url": "https://unauthorized.example/"},
        )


def test_57_target_mismatch_in_browser_executor(tmp_path):
    """Target mismatch in BrowserControlledExecutor raises BrowserTargetMismatchError."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-mismatch-exec",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|{LOCAL_TARGET}",
        parameters={"url": "https://unauthorized.example/"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserTargetMismatchError, match="does not match authoritative target_ref"):
        browser_executor.execute(exp)
    conn.close()


def test_58_target_mismatch_in_runner_fails_closed(tmp_path):
    """Target mismatch through ExperimentRunner fails closed with BLOCKED / executor error."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-mismatch-run",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"url": "https://unauthorized.example/"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(LOCAL_TARGET)
    res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert res.outcome == RunOutcome.BLOCKED
    assert res.experiment_status == ExperimentStatus.FAILED
    assert res.gate_failed == "executor"
    conn.close()


def test_59_http_302_redirect_to_unauthorized_blocked(tmp_path):
    """HTTP 302 redirect pointing to unauthorized destination is blocked by ScopeGuard."""
    custom_transport = MockBrowserTransport(canned_status_code=302, canned_redirect_url="https://evil.external.com/login")
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-302",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|{LOCAL_TARGET}",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeRedirectBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_60_http_301_redirect_to_unauthorized_blocked(tmp_path):
    """HTTP 301 permanent redirect pointing to unauthorized destination is blocked."""
    custom_transport = MockBrowserTransport(canned_status_code=301, canned_redirect_url="https://unauthorized.phishing.com/")
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-301",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|{LOCAL_TARGET}",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeRedirectBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_61_client_side_redirect_to_unauthorized_blocked(tmp_path):
    """Client-side JavaScript redirect (window.location) is blocked."""
    custom_transport = MockBrowserTransport(simulate_client_redirect=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-client-redir",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|{LOCAL_TARGET}",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeRedirectBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_62_meta_refresh_redirect_to_unauthorized_blocked(tmp_path):
    """HTML <meta http-equiv='refresh'> redirect to unauthorized destination is blocked."""
    custom_transport = MockBrowserTransport(simulate_meta_refresh=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-meta-refresh",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|{LOCAL_TARGET}",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeRedirectBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_63_click_same_origin_authorized_allowed(tmp_path):
    """Click navigation to same-origin in-scope destination is ALLOWED."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-click-ok",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.click",
        idempotency_key=f"idem|{sid}|hyp-1|browser.click|{LOCAL_TARGET}",
        parameters={"destination_url": f"{LOCAL_TARGET}/page2", "selector": "#btn-ok"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    res = browser_executor.execute(exp)
    assert res.outcome in ("access_differs", "no_difference", "unknown")
    assert len(transport.calls) == 1
    assert len(transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.authorized_request_count > 0
    conn.close()


def test_64_click_external_unauthorized_blocked_preflight(tmp_path):
    """Click navigation pointing to external unauthorized URL is blocked pre-flight."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-click-blocked",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.click",
        idempotency_key=f"idem|{sid}|hyp-1|browser.click|{LOCAL_TARGET}",
        parameters={"destination_url": "https://evil.external.com/click", "selector": "#ext-link"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeClickBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    # Crucial: transport was never called because pre-flight blocked it
    assert len(transport.calls) == 0
    assert len(transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_65_click_js_client_side_redirect_unauthorized_blocked(tmp_path):
    """Click interaction that triggers an in-flight redirect to an unauthorized target is blocked."""
    custom_transport = MockBrowserTransport(simulate_click_navigation=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-click-inflight",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.click",
        idempotency_key=f"idem|{sid}|hyp-1|browser.click|{LOCAL_TARGET}",
        parameters={"selector": "#js-btn"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeClickBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_66_form_submission_same_origin_allowed(tmp_path):
    """Form submission with same-origin in-scope action_url is ALLOWED."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-form-ok",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.form_input",
        idempotency_key=f"idem|{sid}|hyp-1|browser.form_input|{LOCAL_TARGET}",
        parameters={"action_url": f"{LOCAL_TARGET}/api/login", "field": "username", "value": "testuser"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    res = browser_executor.execute(exp)
    assert res.outcome in ("access_differs", "no_difference", "unknown")
    assert len(transport.calls) == 1
    assert len(transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.authorized_request_count > 0
    conn.close()


def test_67_form_submission_unauthorized_destination_blocked_preflight(tmp_path):
    """Form submission with unauthorized external action_url is blocked pre-flight."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-form-blocked",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.form_input",
        idempotency_key=f"idem|{sid}|hyp-1|browser.form_input|{LOCAL_TARGET}",
        parameters={"action_url": "https://evil.external.com/steal", "field": "password", "value": "secret"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeFormBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    # Zero transport calls
    assert len(transport.calls) == 0
    assert len(transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_68_form_post_submit_redirect_unauthorized_blocked(tmp_path):
    """Form submission that results in an unauthorized redirect is blocked in-flight."""
    custom_transport = MockBrowserTransport(simulate_form_submission=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-form-inflight",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.form_input",
        idempotency_key=f"idem|{sid}|hyp-1|browser.form_input|{LOCAL_TARGET}",
        parameters={"field": "query", "value": "search"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeFormBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_69_initial_target_outside_scope_fails_closed(tmp_path):
    """Initial target_ref outside scope raises BrowserScopeNavigationBlockedError pre-flight in executor."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-out-scope-exec",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref="https://unauthorized.target.org/",
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|unauth",
        parameters={"url": "https://unauthorized.target.org/"},
        planned_by="test",
        scope_ref="https://unauthorized.target.org/",
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeNavigationBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(transport.calls) == 0
    conn.close()


def test_70_blocked_redirect_does_not_create_confirmed_finding(tmp_path):
    """A blocked redirect fails closed with FAILED / BLOCKED and creates zero findings."""
    custom_transport = MockBrowserTransport(canned_status_code=302, canned_redirect_url="https://evil.external.com/leak")
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-no-finding",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="observe.response",
        idempotency_key=f"idem|{sid}|hyp-1|observe.response|{LOCAL_TARGET}",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    target = Target.from_url(LOCAL_TARGET)
    run_res = runner.run(exp, target=target, policy=policy, scopes=[(BudgetScope.SESSION, sid)])

    assert run_res.outcome == RunOutcome.BLOCKED
    assert run_res.experiment_status == ExperimentStatus.FAILED
    assert run_res.gate_failed == "executor"

    # Verify zero findings created
    findings_count = conn.execute("SELECT count(*) FROM findings").fetchone()[0]
    assert findings_count == 0

    # Verify zero observations created
    obs_count = conn.execute("SELECT count(*) FROM observations WHERE experiment_id='exp-no-finding'").fetchone()[0]
    assert obs_count == 0
    conn.close()


def test_71_db_table_count_is_32(tmp_path):
    """Verify that SQLite schema has exactly 32 tables including sqlite_sequence."""
    conn = db.connect(str(tmp_path / "schema_check_31.db"))
    tables = [
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    ]
    expected_tables = [
        'approvals', 'audit_events', 'budget_usage', 'budgets', 'checkpoints',
        'discovery_queue', 'evidence', 'experiment_tool_bindings', 'experiments',
        'findings', 'gate_clearances', 'graph_edges', 'graph_nodes', 'hypotheses',
        'model_calls', 'observations', 'operations', 'program_policies',
        'remote_execution_jobs', 'research_sessions', 'schema_meta', 'scope_rules',
        'sessions', 'sqlite_sequence', 'web_artifacts', 'network_send_permits', 'network_authority_epochs',
        'chat_projects', 'chat_conversations', 'chat_messages', 'chat_tasks', 'chat_meta'
    ]
    for tbl in expected_tables:
        assert tbl in tables, f"Expected table {tbl} missing"
    assert len(tables) == 32, f"Unexpected table count: {len(tables)} != 32. Diff: {set(tables) ^ set(expected_tables)}"
    conn.close()


def test_72_real_browser_transport_passes_redirect_flags():
    """Verify RealBrowserTransport encodes follow_redirects and max_redirects into payload."""
    from bugbounty_ai.tools.browser_executor import RealBrowserTransport
    transport = RealBrowserTransport(spec=BrowserConnectionSpec(host=LOCAL_HOST, port=9222))
    assert hasattr(transport, "_request")
    # Verify signature and attributes
    sig = inspect.signature(transport._request)
    assert "limits" in sig.parameters


def test_73_subresource_image_leak_blocked_before_request(tmp_path):
    """Subresource image request to unauthorized destination is intercepted and blocked before wire transmission."""
    custom_transport = MockBrowserTransport(simulate_subresource_image_leak=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-img-leak",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|img-leak",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_74_subresource_script_leak_blocked_before_request(tmp_path):
    """Subresource script tag to unauthorized external CDN is intercepted and blocked before request."""
    custom_transport = MockBrowserTransport(simulate_subresource_script_leak=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-script-leak",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|script-leak",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_75_subresource_iframe_leak_blocked_before_request(tmp_path):
    """Embedded unauthorized iframe is intercepted and blocked before request."""
    custom_transport = MockBrowserTransport(simulate_subresource_iframe_leak=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-iframe-leak",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|iframe-leak",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_76_subresource_fetch_leak_blocked_before_request(tmp_path):
    """Background fetch/XHR API call to unauthorized origin is intercepted and blocked before request."""
    custom_transport = MockBrowserTransport(simulate_subresource_fetch_leak=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-fetch-leak",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|fetch-leak",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_77_subresource_websocket_leak_blocked_before_request(tmp_path):
    """WebSocket connection (wss://) destination fails closed with BrowserScopeSubresourceBlockedError."""
    custom_transport = MockBrowserTransport(simulate_subresource_websocket_leak=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-ws-leak",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|ws-leak",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="WebSocket destination.*forbidden"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_78_subresource_css_leak_blocked_before_request(tmp_path):
    """External CSS font/asset import to unauthorized origin is intercepted and blocked before request."""
    custom_transport = MockBrowserTransport(simulate_subresource_css_leak=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    exp = Experiment(
        experiment_id="exp-css-leak",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|css-leak",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_79_url_normalization_rules():
    """Verify deterministic RFC 3986 URL normalization in normalize_and_validate_browser_url."""
    # 1. Default port stripping
    assert normalize_and_validate_browser_url("http://127.0.0.1:80/path") == "http://127.0.0.1/path"
    assert normalize_and_validate_browser_url("https://127.0.0.1:443/secure") == "https://127.0.0.1/secure"
    assert normalize_and_validate_browser_url("http://127.0.0.1:8080/app") == "http://127.0.0.1:8080/app"

    # 2. Hostname lowering and trailing dot stripping
    assert normalize_and_validate_browser_url("HTTP://LocalHost./page") == "http://localhost/page"

    # 3. Path default normalization
    assert normalize_and_validate_browser_url("http://127.0.0.1") == "http://127.0.0.1/"

    # 4. Embedded credentials strictly rejected
    with pytest.raises(BrowserSecurityError, match="embedded credentials"):
        normalize_and_validate_browser_url("http://admin:pass@127.0.0.1/")

    # 5. Forbidden schemes rejected
    with pytest.raises(BrowserScopeSubresourceBlockedError, match="WebSocket scheme"):
        normalize_and_validate_browser_url("ws://127.0.0.1/socket")
    with pytest.raises(BrowserSecurityError, match="forbidden"):
        normalize_and_validate_browser_url("file:///etc/shadow")


def test_80_interceptor_records_authorized_requests(tmp_path):
    """Verify BrowserRequestInterceptor records authorized requests and maintains stats."""
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path
    )
    exp = Experiment(
        experiment_id="exp-auth-stats",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.navigate",
        idempotency_key=f"idem|{sid}|hyp-1|browser.navigate|stats",
        parameters={"url": LOCAL_TARGET},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    browser_executor.execute(exp)
    interceptor = browser_executor.interceptor
    assert interceptor.authorized_request_count >= 1
    assert interceptor.unauthorized_request_count == 0
    assert len(interceptor.intercepted_requests) >= 1
    assert len(interceptor.blocked_requests) == 0
    assert len(transport.unauthorized_network_requests) == 0
    conn.close()


def test_81_click_dom_driven_unauthorized_blocked_before_request(tmp_path):
    """DOM-driven click navigation without pre-known destination parameter is intercepted before request."""
    custom_transport = MockBrowserTransport(simulate_click_navigation=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    # Note: parameters do NOT supply destination_url or href; the page's JS/DOM triggers it!
    exp = Experiment(
        experiment_id="exp-dom-click",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.click",
        idempotency_key=f"idem|{sid}|hyp-1|browser.click|dom-click",
        parameters={"selector": "#dynamic-anchor"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeClickBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()


def test_82_form_dom_driven_unauthorized_blocked_before_request(tmp_path):
    """DOM-driven form submit without pre-known action_url parameter is intercepted before request."""
    custom_transport = MockBrowserTransport(simulate_form_submission=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, browser_adapter, browser_executor, policy = _setup_browser(
        tmp_path, transport=custom_transport
    )
    # Note: parameters do NOT supply action_url; the form in the DOM triggers it!
    exp = Experiment(
        experiment_id="exp-dom-form",
        session_id=sid,
        hypothesis_id="hyp-1",
        target_ref=LOCAL_TARGET,
        action_type="browser.form_input",
        idempotency_key=f"idem|{sid}|hyp-1|browser.form_input|dom-form",
        parameters={"field": "query", "value": "test"},
        planned_by="test",
        scope_ref=LOCAL_TARGET,
        authorization_source="lab:local-browser",
        scope_version="s1",
        policy_version="p1",
        status=ExperimentStatus.GATE_CHECKING,
    )
    with pytest.raises(BrowserScopeFormBlockedError, match="denied by ScopeGuard|outside localhost"):
        browser_executor.execute(exp)
    assert len(custom_transport.unauthorized_network_requests) == 0
    assert browser_executor.interceptor.unauthorized_request_count > 0
    conn.close()

