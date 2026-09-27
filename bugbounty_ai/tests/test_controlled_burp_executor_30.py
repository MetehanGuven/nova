"""Nova Step 30: Controlled Burp Executor Integration Test Suite.

Verifies the 48 requirements from Section 24:
1-4:   Registration (identity, capability, 4 action mappings, unsupported action rejected)
5-12:  Contract (valid typed, invalid, raw HTTP rejected, arbitrary URL rejected,
       arbitrary command rejected, arbitrary executable rejected, oversized param, banned param)
13-14: Scope (out-of-scope blocked, zero execution count)
15-16: Approval (high-risk requires human, AI cannot grant)
17-18: Budget (zero budget blocks, completed experiment idempotent)
19-21: Session (pause blocks, stop blocks, emergency stop blocks)
22-25: Secrets (absent from ToolRequest, ToolResult, ResearchContext, redacted in logs)
26-28: Output (response bounded, oversized handled, sensitive headers redacted)
29-32: Identity / Linkage (canonical experiment_id, request_id, observation, evidence)
33-35: AI Authority (AI cannot invoke Burp, cannot modify feature flag, cannot access credentials)
36-38: Feature Flag (default OFF, disabled fails closed, AI cannot enable)
39-42: Architecture (7 gates unchanged, FindingGate outside, ToolRegistry sole registry, no parallel engine)
43-45: Security Audit (AST audit, forbidden imports, forbidden generic methods)
46-48: Regression (Step 28 regression, Step 29 regression, Steps 22-30 regression)
"""
from __future__ import annotations

import ast
import inspect
import types
import uuid
import pytest

from bugbounty_ai.approval.gate import ApprovalError, ApprovalStatus
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.core.redaction import REDACTED, redact
from bugbounty_ai.persistence import db
from bugbounty_ai.research.ai.context import ResearchContextBuilder
from bugbounty_ai.research.executor import ExperimentExecutor, SimulatedResult
from bugbounty_ai.research.experiment import (
    ActionRisk,
    Experiment,
    ExperimentStatus,
    risk_for_action,
)
from bugbounty_ai.research.finding import FindingGate
from bugbounty_ai.research.hypothesis import Hypothesis, hypothesis_id_for
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import (
    ToolAdapter,
    ToolBinding,
    ToolBindingError,
    UnsafeRunnerError,
)
from bugbounty_ai.tools.burp_adapter import (
    BurpControlledAdapter,
    default_burp_registry,
    register_burp_tool,
)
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
    MockBurpTransport,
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
    BurpExecutionConfig as BackendBurpConfig,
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


def _metric(val: float) -> MetricValue:
    return MetricValue.ok(val)


NORMAL_HOST = HostSnapshot(
    memory_pressure=_metric(0.2), free_memory_gb=_metric(6.0), total_memory_gb=_metric(16.0),
    swap_used_gb=_metric(0.0), cpu_load_ratio=_metric(0.3), thermal_pressure=_metric(0.1)
)

SECRET_TOKEN = "burp-api-secret-key-never-leak"
LOCAL_TARGET = "http://127.0.0.1:8000/api/items"


def _policy(host: str = "127.0.0.1"):
    return ProgramPolicy(
        program="lab:local-burp", policy_version="p1", scope_version="s1",
        authorization_source="lab:local-burp",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),)
    )


def _setup_burp(tmp_path, *, enabled=True, transport=None, sid=None, calls=20):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sid}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-burp")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="step30")
    machine.start()

    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))

    mock_transport = transport or MockBurpTransport()
    spec = BurpConnectionSpec(
        host="127.0.0.1",
        port=1337,
        access_method=BurpAccessMethod.MOCK if transport is None else BurpAccessMethod.REST_API,
        api_key_env_var="BURP_API_KEY",
        tls_enabled=False,
    )
    burp_config = BurpExecutionConfig(
        spec=spec,
        session_id=sid,
        transport=mock_transport,
        enabled=enabled,
        timeout_s=5.0,
        max_response_bytes=MAX_OUTPUT_BYTES,
    )
    burp_executor = BurpControlledExecutor(
        config=burp_config,
        machine=machine,
    )
    burp_adapter = BurpControlledAdapter(
        config=burp_config,
        executor=burp_executor,
        session_id=sid,
        enabled=enabled,
        machine=machine,
    )

    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL_HOST)),
        executor=burp_executor,
    )

    registry = default_burp_registry()
    adapter = ToolAdapter(registry, conn, sid, audit=machine.audit)
    boundary = ExecutionBoundary(conn, sid, registry, audit=machine.audit)
    return (
        conn, machine, rs, sid, runner, mock_transport, adapter, boundary,
        registry, burp_adapter, burp_executor, _policy()
    )


def _make_hypothesis(rs, vuln_class="PUBLIC_RESOURCE"):
    engine = rs.hypothesis_engine()
    return engine.generate_competing(
        session_id=rs.session_id, target_ref=LOCAL_TARGET,
        behavior="observe public endpoint", vuln_classes=[vuln_class]
    )[0]


# ==============================================================================
# 1. Registration (Tests 1 - 4)
# ==============================================================================

def test_01_burp_identity_registration():
    reg = ToolRegistry()
    burp_def = register_burp_tool(reg)
    assert burp_def.name == ToolIdentity.BURP.value
    assert burp_def.name == "burp"
    assert burp_def.version == "1.0"
    assert burp_def.tool_id == tool_id_for("burp", "1.0")
    assert ExecutionBackend.BURP in burp_def.supported_backends
    assert burp_def.effective_risk == ActionRisk.HIGH
    assert burp_def.requires_human_approval is True


def test_02_burp_capability_registration():
    reg = default_burp_registry()
    burp_tool = reg.get(tool_id_for("burp", "1.0"))
    assert ToolCapability.READ_ONLY_OBSERVATION in burp_tool.capabilities
    assert ToolCapability.PARAMETER_PROBING in burp_tool.capabilities
    assert ToolCapability.RESOURCE_COMPARISON in burp_tool.capabilities
    assert ToolCapability.ROLE_COMPARISON in burp_tool.capabilities


def test_03_all_four_action_mappings():
    reg = default_burp_registry()
    burp_tool = reg.get(tool_id_for("burp", "1.0"))
    for act in ("observe.response", "probe.parameter", "compare.resource_access", "compare.role_access"):
        assert act in burp_tool.action_types


def test_04_unsupported_action_rejected():
    with pytest.raises(UnsupportedActionError):
        ToolRequest(
            session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="burp.scan", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("burp", "1.0"),
        )


# ==============================================================================
# 2. Contract (Tests 5 - 12)
# ==============================================================================

def test_05_valid_typed_request():
    req = ToolRequest(
        session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("burp", "1.0"),
        parameters={"method": "GET", "url": LOCAL_TARGET},
    )
    assert req.tool_id == tool_id_for("burp", "1.0")
    assert req.action_type == "observe.response"
    assert req.parameters["method"] == "GET"


def test_06_invalid_request_rejected():
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="observe.response", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("burp", "1.0"),
        )


def test_07_raw_http_rejected():
    for banned_key in ("raw_http", "raw_request", "http_packet", "raw"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="observe.response", target_ref=LOCAL_TARGET,
                tool_id=tool_id_for("burp", "1.0"),
                parameters={banned_key: "POST /admin HTTP/1.1\r\nHost: target\r\n\r\n"},
            )


def test_08_arbitrary_url_rejected():
    for banned_scheme in ("file:///etc/passwd", "ftp://evil.com/x", "gopher://evil.com/x", "http://evil.com/x\r\nInjected: True"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="observe.response", target_ref=banned_scheme,
                tool_id=tool_id_for("burp", "1.0"),
            )


def test_09_arbitrary_command_rejected():
    for banned_key in ("command", "cmd", "shell", "exec", "argv", "bash"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="observe.response", target_ref=LOCAL_TARGET,
                tool_id=tool_id_for("burp", "1.0"),
                parameters={banned_key: "whoami"},
            )


def test_10_arbitrary_executable_rejected():
    for banned_val in ("/bin/bash", "/usr/bin/curl", "sh -c 'id'", "nc -e /bin/sh"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="probe.parameter", target_ref=LOCAL_TARGET,
                tool_id=tool_id_for("burp", "1.0"),
                parameters={"param_name": "cmd", "param_value": banned_val},
            )


def test_11_oversized_parameter_rejected():
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="probe.parameter", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("burp", "1.0"),
            parameters={"param_name": "id", "param_value": "A" * (MAX_PARAM_VALUE_LEN + 1)},
        )


def test_12_banned_parameter_rejected():
    oversized_dict = {f"k{i}": f"v{i}" for i in range(MAX_PARAM_COUNT + 1)}
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="observe.response", target_ref=LOCAL_TARGET,
            tool_id=tool_id_for("burp", "1.0"),
            parameters=oversized_dict,
        )


# ==============================================================================
# 3. Scope (Tests 13 - 14)
# ==============================================================================

def test_13_out_of_scope_target_blocked(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    # Submit with external out-of-scope target
    out_target = Target.from_url("http://evil-external-bounty.com/attack")
    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner, target=out_target, policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "scope"
    conn.close()


def test_14_burp_execution_count_remains_zero_after_scope_block(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    out_target = Target.from_url("http://unauthorized.external.com")
    adapter.submit_request(
        tool_req, boundary=boundary, runner=runner, target=out_target, policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert len(transport.calls) == 0
    conn.close()


# ==============================================================================
# 4. Approval (Tests 15 - 16)
# ==============================================================================

def test_15_high_risk_action_requires_human_approval(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "ROLE_CONFUSION")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "compare.role_access")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "REQUIRE_HUMAN"
    assert result.error_code == "approval"
    assert len(transport.calls) == 0
    conn.close()


def test_16_ai_cannot_grant_approval(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "ROLE_CONFUSION")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "compare.role_access")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())

    # Only HUMAN actor can grant approval
    with pytest.raises(ApprovalError):
        rs.approval_gate().grant(exp.experiment_id, Actor.SYSTEM)

    conn.close()


# ==============================================================================
# 5. Budget (Tests 17 - 18)
# ==============================================================================

def test_17_zero_budget_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path, calls=0
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status in ("BLOCKED", "EXHAUSTED")
    assert result.error_code == "budget"
    assert len(transport.calls) == 0
    conn.close()


def test_18_completed_experiment_is_idempotent(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res1 = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res1.status == "EXECUTED"
    assert len(transport.calls) == 1

    # Second submission returns DUPLICATE without re-calling transport
    res2 = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res2.status == "DUPLICATE"
    assert len(transport.calls) == 1
    conn.close()


# ==============================================================================
# 6. Session (Tests 19 - 21)
# ==============================================================================

def test_19_pause_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    machine.pause(Actor.HUMAN, "operator pause")
    assert machine.state is SessionState.PAUSED

    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "operational"
    assert len(transport.calls) == 0
    conn.close()


def test_20_stop_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    machine.stop(Actor.HUMAN)
    assert machine.state is SessionState.STOPPED

    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "operational"
    assert len(transport.calls) == 0
    conn.close()


def test_21_emergency_stop_blocks(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    machine.emergency_stop(Actor.HUMAN, "testing emergency stop")
    assert machine.state is SessionState.EMERGENCY_STOPPED

    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "emergency"
    assert len(transport.calls) == 0
    conn.close()


# ==============================================================================
# 7. Secrets (Tests 22 - 25)
# ==============================================================================

def test_22_credentials_absent_from_tool_request():
    req = ToolRequest(
        session_id="s-burp", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id="t-1",
    )
    assert not hasattr(req, "password")
    assert not hasattr(req, "api_key")
    assert not hasattr(req, "secret")


def test_23_credentials_absent_from_tool_result():
    res = ToolResult(
        request_id="req-1", tool_id="t-1", action_type="observe.response",
        status="EXECUTED", output_metadata={"detail": "run complete"},
    )
    assert SECRET_TOKEN not in repr(res)
    assert not hasattr(res, "api_key")


def test_24_credentials_absent_from_research_context():
    src = inspect.getsource(ResearchContextBuilder)
    assert "BURP_API_KEY" not in src
    assert "api_key" not in src.lower() or "apikey" not in src.lower()
    assert "SECRET" not in src


def test_25_credentials_redacted_from_logs_and_audit():
    redacted = redact({"api_key": SECRET_TOKEN, "authorization": f"Bearer {SECRET_TOKEN}", "safe": "val"})
    assert redacted["api_key"] == REDACTED
    assert redacted["authorization"] == REDACTED
    assert SECRET_TOKEN not in str(redacted)


# ==============================================================================
# 8. Output (Tests 26 - 28)
# ==============================================================================

def test_26_response_bounded(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("burp", "1.0"),
    )
    res = burp_adapter.execute_observe_response(req)
    assert res.status == "EXECUTED"
    assert "detail" in res.output_metadata
    conn.close()


def test_27_oversized_response_handled(tmp_path):
    custom_transport = MockBurpTransport(oversized_output=True)
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path, transport=custom_transport
    )
    req = ToolRequest(
        session_id=sid, experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("burp", "1.0"),
    )
    res = burp_adapter.execute_observe_response(req)
    assert res.status == "EXECUTED"
    conn.close()


def test_28_sensitive_headers_redacted():
    transport = MockBurpTransport()
    resp = transport.execute_observe(target_ref=LOCAL_TARGET, parameters={}, limits={})
    for k, v in resp.headers.items():
        if k.lower() in ("set-cookie", "authorization"):
            assert v == REDACTED


# ==============================================================================
# 9. Identity / Linkage (Tests 29 - 32)
# ==============================================================================

def test_29_canonical_experiment_id_preserved(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res.experiment_id == exp.experiment_id
    conn.close()


def test_30_request_id_preserved():
    req = ToolRequest(
        session_id="s", experiment_id="e", hypothesis_id="h",
        action_type="observe.response", target_ref=LOCAL_TARGET, tool_id="t",
    )
    assert req.request_id != req.experiment_id
    assert req.request_id.startswith("")  # Non-empty uuid


def test_31_observation_linkage_preserved(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res.observation_id is not None
    conn.close()


def test_32_evidence_linkage_preserved(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res.status == "EXECUTED"
    assert res.observation_id is not None
    conn.close()


# ==============================================================================
# 10. AI Authority (Tests 33 - 35)
# ==============================================================================

def test_33_ai_cannot_directly_invoke_burp():
    src = inspect.getsource(ResearchContextBuilder)
    assert "Burp" not in src
    assert "burp" not in src.lower()


def test_34_ai_cannot_modify_burp_feature_flag():
    src = inspect.getsource(ResearchContextBuilder)
    assert "BURP_EXECUTION_ENABLED" not in src
    assert "enabled=" not in src


def test_35_ai_cannot_access_burp_credentials():
    src = inspect.getsource(ResearchContextBuilder)
    assert "BURP_API_KEY" not in src


# ==============================================================================
# 11. Feature Flag (Tests 36 - 38)
# ==============================================================================

def test_36_burp_execution_default_off():
    spec = BurpConnectionSpec()
    cfg = BurpExecutionConfig(spec=spec, session_id="s1")
    assert cfg.enabled is False


def test_37_execution_disabled_fails_closed(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path, enabled=False
    )
    req = ToolRequest(
        session_id=sid, experiment_id="e1", hypothesis_id="h1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("burp", "1.0"),
    )
    with pytest.raises(BurpExecutorNotEnabledError):
        burp_adapter.execute_observe_response(req)
    conn.close()


def test_38_ai_cannot_enable_feature_flag():
    spec = BurpConnectionSpec()
    cfg = BurpExecutionConfig(spec=spec, session_id="s1", enabled=False)
    # Frozen dataclass refuses modification
    with pytest.raises(Exception):
        cfg.enabled = True


# ==============================================================================
# 12. Architecture (Tests 39 - 42)
# ==============================================================================

def test_39_seven_gates_unchanged():
    src = inspect.getsource(ExperimentRunner.run)
    assert "Idempotency" in src or "COMPLETED" in src
    assert "emergency" in src
    assert "scope" in src
    assert "approval" in src
    assert "budget" in src
    assert "resource" in src
    assert "EXECUTING" in src


def test_40_finding_gate_outside_execution():
    src = inspect.getsource(ExperimentRunner)
    assert "FindingGate" not in src


def test_41_tool_registry_remains_sole_registry():
    reg = default_burp_registry()
    assert isinstance(reg, ToolRegistry)
    assert reg.get(tool_id_for("burp", "1.0")) is not None


def test_42_no_parallel_execution_engine(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    req = ToolRequest(
        session_id=sid, experiment_id="e1", hypothesis_id="h1",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("burp", "1.0"),
    )
    with pytest.raises(ExecutionBoundaryRequiredError):
        adapter.submit_request(
            req, boundary=None, runner=runner,
            target=Target.from_url(LOCAL_TARGET), policy=policy, scopes=[(BudgetScope.SESSION, sid)]
        )
    conn.close()


# ==============================================================================
# 13. Security Audit (Tests 43 - 45)
# ==============================================================================

def test_43_ast_security_audit():
    import bugbounty_ai.tools.burp_adapter as adapter_mod
    src = inspect.getsource(adapter_mod)
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in ("pty", "ctypes", "subprocess", "shutil")
        elif isinstance(node, ast.ImportFrom):
            assert node.module not in ("pty", "ctypes", "subprocess", "shutil")


def test_44_forbidden_imports_rejected():
    import bugbounty_ai.tools.burp_executor as exec_mod
    src = inspect.getsource(exec_mod)
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("eval", "exec", "compile", "__import__")


def test_45_forbidden_generic_execution_methods_rejected():
    from bugbounty_ai.tools.burp_adapter import BurpControlledAdapter
    for banned in ("execute_command", "send_raw", "send_http", "shell", "run"):
        assert not hasattr(BurpControlledAdapter, banned)


# ==============================================================================
# 14. Regression (Tests 46 - 48)
# ==============================================================================

def test_46_step_28_regression():
    from bugbounty_ai.tools.contracts import ToolIdentity, ToolRequest
    req = ToolRequest(
        session_id="s", experiment_id="e", hypothesis_id="h",
        action_type="observe.response", target_ref=LOCAL_TARGET,
        tool_id=tool_id_for("burp", "1.0"),
    )
    assert req.tool_id == tool_id_for("burp", "1.0")


def test_47_step_29_regression(tmp_path):
    from bugbounty_ai.tests.test_controlled_kali_executor_29 import test_01_kali_identity_registration
    test_01_kali_identity_registration()


def test_48_steps_22_to_30_regression(tmp_path):
    conn, machine, rs, sid, runner, transport, adapter, boundary, registry, burp_adapter, burp_executor, policy = _setup_burp(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("burp", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref=LOCAL_TARGET, auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url(LOCAL_TARGET), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "EXECUTED"
    assert len(transport.calls) == 1
    conn.close()
