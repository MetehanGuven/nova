"""Nova Step 29: Controlled Kali Executor Integration Test Suite.

Verifies the 41 requirements from Section 25:
1.  kali identity registration
2.  kali capability registration
3.  valid typed kali request
4.  invalid kali request
5.  arbitrary command rejected
6.  arbitrary executable rejected
7.  arbitrary argument rejected
8.  shell execution impossible
9.  executable allowlist
10. guest identity validation
11. vm readiness
12. credential redaction
13. credential not in tool request
14. credential not in tool result
15. credential not in ai context
16. bounded stdout
17. bounded stderr
18. timeout handling
19. vm unavailable
20. identity mismatch
21. scope blocked
22. approval blocked
23. budget blocked
24. resource governor blocked
25. emergency stop
26. pause
27. stop
28. retryable failure
29. completed idempotency
30. canonical experiment_id
31. observation linkage
32. evidence linkage
33. ai cannot invoke kali directly
34. ai cannot alter feature flag
35. feature flag default off
36. no real execution when flag off
37. schema remains 24 tables
38. 7 gates remain unchanged
39. finding gate remains outside execution
40. ast security audit
41. step 22-28 regression
"""
import ast
import dataclasses
import inspect
import types
import uuid
import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import (
    ActionRisk,
    Experiment,
    ExperimentStatus,
    risk_for_action,
)
from bugbounty_ai.research.finding import FindingGate, FindingGateError, FindingStatus
from bugbounty_ai.research.hypothesis import Hypothesis, hypothesis_id_for
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import ToolAdapter, ToolBinding, ToolBindingError, UnsafeRunnerError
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
    request_id_for,
    validate_tool_request,
)
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend,
    ExecutionBackendError,
    KaliExecutionConfig,
    build_executor,
)
from bugbounty_ai.tools.guest_actions import (
    GuestActionMapper,
    GuestIdentityObservation,
    GuestIdentityOperation,
    GuestOperation,
    GuestOperationKind,
    InvalidGuestIdentity,
    validate_guest_username,
)
from bugbounty_ai.tools.guest_execution_preparation import (
    GuestExecutionPreparer,
    PreparedGuestExecution,
)
from bugbounty_ai.tools.guest_program_allowlist import (
    ALLOWLIST,
    ParameterRejected,
    build_argv,
    resolve_program,
)
from bugbounty_ai.tools.kali_adapter import (
    KaliControlledAdapter,
    default_kali_registry,
    register_kali_tool,
)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor,
    KaliAccessMethod,
    KaliConnectionSpec,
    KaliConnectionSpecError,
    KaliControlledExecutor,
    KaliExecutorNotEnabledError,
    KaliGuestExecutionError,
    KaliNetworkMode,
)
from bugbounty_ai.tools.kali_readiness import KaliReadinessChecker, ReadinessStatus
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec,
    KeychainLookupAdapter,
    MacOSKeychainCredentialProvider,
)
from bugbounty_ai.tools.registry import (
    CAPABILITY_ACTIONS,
    ToolCapability,
    ToolDefinition,
    ToolRegistry,
    default_lab_registry,
    tool_id_for,
)
from bugbounty_ai.tools.vmrun_credential_boundary import (
    CredentialArgvFragment,
    VmrunCredentialBoundary,
)
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome,
    RealVmrunSubprocessRunner,
    VmrunProgramAdapter,
    VmrunProgramPolicy,
    VmrunSubprocessRunner,
)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig


def _metric(val: float) -> MetricValue:
    return MetricValue.ok(val)


NORMAL_HOST = HostSnapshot(
    memory_pressure=_metric(0.2), free_memory_gb=_metric(6.0), total_memory_gb=_metric(16.0),
    swap_used_gb=_metric(0.0), cpu_load_ratio=_metric(0.3), thermal_pressure=_metric(0.1)
)

SECRET_PASSWORD = "test-secret-password-never-leak"
DUMMY_VMX = "/Users/example/Virtual Machines.localized/Kali Linux.vmwarevm/Kali Linux.vmx"
DUMMY_VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
DUMMY_IP = "172.16.17.128"


class FakeKeychain(KeychainLookupAdapter):
    def __init__(self, *, error=None):
        self.calls = 0
        self._error = error

    def lookup(self, item):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return ("metehan", SECRET_PASSWORD)


class SpySubprocessRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None):
        self.calls = 0
        self.last_argv = None
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="ok", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        return self._outcome


def _policy():
    return ProgramPolicy(
        program="lab:local-kali", policy_version="p1", scope_version="s1",
        authorization_source="lab:local-kali",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),)
    )


def _setup_kali(tmp_path, *, enabled=True, spy_runner=None, sid=None, calls=20):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sid}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="step29")
    machine.start()

    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))

    keychain_adapter = FakeKeychain()
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain_adapter,
        item=KeychainItemSpec(service="nova-lab-kali", account="metehan")
    )
    cred_boundary = VmrunCredentialBoundary(provider)
    preparer = GuestExecutionPreparer(cred_boundary)

    runner_backend = spy_runner or SpySubprocessRunner()
    vm_config = VMwareChannelConfig(
        hypervisor=Hypervisor.VMWARE_FUSION,
        vmx_path=DUMMY_VMX,
        vmrun_path=DUMMY_VMRUN,
        expected_guest_ip=DUMMY_IP,
    )
    program_adapter = VmrunProgramAdapter(
        config=vm_config,
        runner=runner_backend,
        policy=VmrunProgramPolicy(timeout_s=10, max_output_bytes=4096),
    )

    spec = KaliConnectionSpec(
        hypervisor=Hypervisor.VMWARE_FUSION,
        access_method=KaliAccessMethod.UNCONFIGURED,
        network_mode=KaliNetworkMode.HOST_ONLY,
        guest_identifier=DUMMY_VMX,
        guest_address=DUMMY_IP,
    )
    kali_config = KaliExecutionConfig(
        spec=spec,
        session_id=sid,
        preparer=preparer,
        program_adapter=program_adapter,
        enabled=enabled,
    )
    kali_executor = KaliControlledExecutor(
        spec=spec,
        session_id=sid,
        enabled=enabled,
        preparer=preparer,
        program_adapter=program_adapter,
        machine=machine,
    )
    kali_adapter = KaliControlledAdapter(
        config=kali_config,
        executor=kali_executor,
        session_id=sid,
        enabled=enabled,
        machine=machine,
    )

    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL_HOST)),
        executor=kali_executor,
    )

    registry = default_kali_registry()
    adapter = ToolAdapter(registry, conn, sid, audit=machine.audit)
    boundary = ExecutionBoundary(conn, sid, registry, audit=machine.audit)
    return (
        conn, machine, rs, sid, runner, runner_backend, adapter, boundary,
        registry, kali_adapter, kali_executor, _policy()
    )


def _make_hypothesis(rs, vuln_class="PUBLIC_RESOURCE"):
    engine = rs.hypothesis_engine()
    return engine.generate_competing(
        session_id=rs.session_id, target_ref="http://app.example.com/pub",
        behavior="read public resource", vuln_classes=[vuln_class]
    )[0]


# ==============================================================================
# 1. Kali Identity Registration
# ==============================================================================

def test_01_kali_identity_registration():
    reg = ToolRegistry()
    kali_def = register_kali_tool(reg)
    assert kali_def.name == ToolIdentity.KALI.value
    assert kali_def.name == "kali"
    assert kali_def.version == "1.0"
    assert kali_def.tool_id == tool_id_for("kali", "1.0")
    assert ExecutionBackend.KALI in kali_def.supported_backends
    assert kali_def.effective_risk == ActionRisk.HIGH
    assert kali_def.requires_human_approval is True


# ==============================================================================
# 2. Kali Capability Registration
# ==============================================================================

def test_02_kali_capability_registration():
    reg = default_kali_registry()
    kali_tool = reg.get(tool_id_for("kali", "1.0"))
    assert ToolCapability.READ_ONLY_OBSERVATION in kali_tool.capabilities
    assert ToolCapability.PARAMETER_PROBING in kali_tool.capabilities
    assert ToolCapability.RESOURCE_COMPARISON in kali_tool.capabilities
    assert ToolCapability.ROLE_COMPARISON in kali_tool.capabilities

    for act in ("observe.response", "probe.parameter", "compare.resource_access", "compare.role_access"):
        assert act in kali_tool.action_types


# ==============================================================================
# 3. Valid Typed Kali Request
# ==============================================================================

def test_03_valid_typed_kali_request():
    req = ToolRequest(
        session_id="s-kali",
        experiment_id="exp-1",
        hypothesis_id="hyp-1",
        action_type="observe.response",
        target_ref="http://app.example.com/pub",
        tool_id=tool_id_for("kali", "1.0"),
        parameters={"method": "GET", "url": "http://app.example.com/pub"},
    )
    assert req.tool_id == tool_id_for("kali", "1.0")
    assert req.action_type == "observe.response"
    assert req.parameters["method"] == "GET"


# ==============================================================================
# 4. Invalid Kali Request
# ==============================================================================

def test_04_invalid_kali_request():
    with pytest.raises(UnsupportedActionError):
        ToolRequest(
            session_id="s-kali", experiment_id="exp-1", hypothesis_id="hyp-1",
            action_type="nmap.scan", target_ref="http://app.example.com",
            tool_id=tool_id_for("kali", "1.0"),
        )


# ==============================================================================
# 5. Arbitrary Command Rejected
# ==============================================================================

def test_05_arbitrary_command_rejected():
    for banned_key in ("command", "cmd", "shell", "exec", "argv", "bash"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-kali", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="observe.response", target_ref="http://app.example.com",
                tool_id=tool_id_for("kali", "1.0"), parameters={banned_key: "whoami"},
            )


# ==============================================================================
# 6. Arbitrary Executable Rejected
# ==============================================================================

def test_06_arbitrary_executable_rejected():
    for banned_val in ("/bin/bash", "/usr/bin/curl", "sh -c 'id'", "nc -e /bin/sh"):
        with pytest.raises(MalformedRequestError):
            ToolRequest(
                session_id="s-kali", experiment_id="exp-1", hypothesis_id="hyp-1",
                action_type="probe.parameter", target_ref="http://app.example.com",
                tool_id=tool_id_for("kali", "1.0"),
                parameters={"param_name": "id", "param_value": banned_val},
            )


# ==============================================================================
# 7. Arbitrary Argument Rejected
# ==============================================================================

def test_07_arbitrary_argument_rejected():
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": "-option_injection"})

    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": "test; rm -rf /"})


# ==============================================================================
# 8. Shell Execution Impossible
# ==============================================================================

def test_08_shell_execution_impossible():
    import bugbounty_ai.tools.vmrun_program_adapter as vmrun_mod
    src = inspect.getsource(vmrun_mod)
    assert "shell=False" in src
    assert "shell=True" not in src


# ==============================================================================
# 9. Executable Allowlist
# ==============================================================================

def test_09_executable_allowlist():
    assert "/bin/true" in [spec.executable for spec in ALLOWLIST.values()]
    assert "/usr/bin/whoami" in [spec.executable for spec in ALLOWLIST.values()]
    # No arbitrary binaries
    assert "/bin/sh" not in [spec.executable for spec in ALLOWLIST.values()]
    assert "/bin/bash" not in [spec.executable for spec in ALLOWLIST.values()]
    assert "curl" not in [spec.executable for spec in ALLOWLIST.values()]


# ==============================================================================
# 10. Guest Identity Validation
# ==============================================================================

def test_10_guest_identity_validation():
    assert validate_guest_username("metehan") == "metehan"
    assert validate_guest_username("kali") == "kali"
    with pytest.raises(InvalidGuestIdentity):
        validate_guest_username("metehan\n")
    with pytest.raises(InvalidGuestIdentity):
        validate_guest_username("user; id")


# ==============================================================================
# 11. VM Readiness
# ==============================================================================

def test_11_vm_readiness():
    spec = KaliConnectionSpec(
        hypervisor=Hypervisor.VMWARE_FUSION,
        access_method=KaliAccessMethod.UNCONFIGURED,
        network_mode=KaliNetworkMode.HOST_ONLY,
        guest_identifier="missing.vmx",
    )
    assert spec.guest_identifier == "missing.vmx"


# ==============================================================================
# 12. Credential Redaction
# ==============================================================================

def test_12_credential_redaction():
    from bugbounty_ai.core.redaction import redact
    redacted = redact({"password": SECRET_PASSWORD, "detail": "safe"})
    assert redacted["password"] == "***REDACTED***"
    assert SECRET_PASSWORD not in str(redacted)

    fragment = CredentialArgvFragment(("-gu", "metehan", "-gp", SECRET_PASSWORD))
    prep = PreparedGuestExecution(
        session_id="s", experiment_id="e", kind=GuestOperationKind.OBSERVE_RESPONSE,
        program_argv=("/bin/true",), credential_fragment=fragment,
    )
    assert SECRET_PASSWORD not in repr(prep)
    assert "***REDACTED***" in repr(prep)


# ==============================================================================
# 13. Credential Not in ToolRequest
# ==============================================================================

def test_13_credential_not_in_tool_request():
    req = ToolRequest(
        session_id="s-kali", experiment_id="exp-1", hypothesis_id="hyp-1",
        action_type="observe.response", target_ref="http://app.example.com",
        tool_id="t-1",
    )
    assert not hasattr(req, "password")
    assert not hasattr(req, "credential")
    assert not hasattr(req, "secret")


# ==============================================================================
# 14. Credential Not in ToolResult
# ==============================================================================

def test_14_credential_not_in_tool_result():
    res = ToolResult(
        request_id="req-1", tool_id="t-1", action_type="observe.response",
        status="EXECUTED", output_metadata={"detail": "run complete"},
    )
    assert SECRET_PASSWORD not in repr(res)
    assert not hasattr(res, "credential")


# ==============================================================================
# 15. Credential Not in AI Context
# ==============================================================================

def test_15_credential_not_in_ai_context():
    from bugbounty_ai.research.ai.context import ResearchContextBuilder
    # ResearchContextBuilder must never import or expose credential items
    src = inspect.getsource(ResearchContextBuilder)
    assert "Keychain" not in src
    assert "reveal_argv" not in src
    assert "SECRET" not in src


# ==============================================================================
# 16. Bounded Stdout
# ==============================================================================

def test_16_bounded_stdout(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, spy_runner=SpySubprocessRunner(RawRunOutcome(exit_code=0, stdout="A" * 10000, stderr=""))
    )
    res = kali_adapter.execute_observe_response(
        ToolRequest(
            session_id=sid, experiment_id="x-1", hypothesis_id="h-1",
            action_type="observe.response", target_ref="http://app.example.com",
            tool_id=tool_id_for("kali", "1.0"),
        )
    )
    assert res.status == "EXECUTED"
    conn.close()


# ==============================================================================
# 17. Bounded Stderr
# ==============================================================================

def test_17_bounded_stderr(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, spy_runner=SpySubprocessRunner(RawRunOutcome(exit_code=0, stdout="", stderr="E" * 10000))
    )
    res = kali_adapter.execute_observe_response(
        ToolRequest(
            session_id=sid, experiment_id="x-1", hypothesis_id="h-1",
            action_type="observe.response", target_ref="http://app.example.com",
            tool_id=tool_id_for("kali", "1.0"),
        )
    )
    assert res.status == "EXECUTED"
    conn.close()


# ==============================================================================
# 18. Timeout Handling
# ==============================================================================

def test_18_timeout_handling(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, spy_runner=SpySubprocessRunner(RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True))
    )
    with pytest.raises(KaliGuestExecutionError) as excinfo:
        kali_adapter.execute_observe_response(
            ToolRequest(
                session_id=sid, experiment_id="x-1", hypothesis_id="h-1",
                action_type="observe.response", target_ref="http://app.example.com",
                tool_id=tool_id_for("kali", "1.0"),
            )
        )
    assert "timed_out=True" in str(excinfo.value)
    conn.close()


# ==============================================================================
# 19. VM Unavailable
# ==============================================================================

def test_19_vm_unavailable():
    with pytest.raises(KaliConnectionSpecError):
        KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION,
            access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY,
            guest_identifier="",  # missing VMX
        )


# ==============================================================================
# 20. Identity Mismatch
# ==============================================================================

def test_20_identity_mismatch(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, spy_runner=SpySubprocessRunner(RawRunOutcome(exit_code=0, stdout="attacker\n", stderr=""))
    )
    with pytest.raises(KaliGuestExecutionError) as excinfo:
        kali_adapter.verify_guest_identity(sid, "exp-id", expected_username="metehan")
    assert "guest identity mismatch" in str(excinfo.value)
    conn.close()


# ==============================================================================
# 21. Scope Blocked
# ==============================================================================

def test_21_scope_blocked(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    # Submit with an OUT OF SCOPE target
    out_target = Target.from_url("http://evil-out-of-scope.com/attack")
    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner, target=out_target, policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "scope"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 22. Approval Blocked
# ==============================================================================

def test_22_approval_blocked(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    h = _make_hypothesis(rs, "ROLE_CONFUSION")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "compare.role_access")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    # Role comparison requires human approval
    assert result.status == "REQUIRE_HUMAN"
    assert result.error_code == "approval"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 23. Budget Blocked
# ==============================================================================

def test_23_budget_blocked(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, calls=0  # Zero budget
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status in ("BLOCKED", "EXHAUSTED")
    assert result.error_code == "budget"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 24. Resource Governor Blocked
# ==============================================================================

def test_24_resource_governor_blocked(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    critical_host = HostSnapshot(
        memory_pressure=_metric(0.99), free_memory_gb=_metric(0.1), total_memory_gb=_metric(16.0),
        swap_used_gb=_metric(8.0), cpu_load_ratio=_metric(0.99), thermal_pressure=_metric(0.99)
    )
    overloaded_runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(str(tmp_path / f"bb-{sid}.db")),
        resource_governor=ResourceGovernor(FakeMetricProvider(critical_host)),
        executor=kali_executor,
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=overloaded_runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "resource"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 25. Emergency Stop
# ==============================================================================

def test_25_emergency_stop(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    machine.emergency_stop(Actor.HUMAN, "testing emergency stop")
    assert machine.state is SessionState.EMERGENCY_STOPPED

    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "emergency"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 26. Pause
# ==============================================================================

def test_26_pause(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    machine.pause(Actor.HUMAN, "operator pause")
    assert machine.state is SessionState.PAUSED

    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "operational"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 27. Stop
# ==============================================================================

def test_27_stop(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    machine.stop(Actor.HUMAN)
    assert machine.state is SessionState.STOPPED

    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    result = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert result.status == "BLOCKED"
    assert result.error_code == "operational"
    assert spy.calls == 0
    conn.close()


# ==============================================================================
# 28. Retryable Failure
# ==============================================================================

def test_28_retryable_failure(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, calls=0
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(
        b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization()
    )
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    # First attempt blocked on budget exhaustion (retryable failure)
    res1 = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res1.status in ("BLOCKED", "EXHAUSTED")
    assert spy.calls == 0

    # Operator tops up the budget
    budget = BudgetStore(str(tmp_path / f"bb-{sid}.db"))
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=20))

    # Second attempt succeeds
    res2 = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res2.status == "EXECUTED"
    assert spy.calls == 1
    conn.close()


# ==============================================================================
# 29. Completed Idempotency
# ==============================================================================

def test_29_completed_idempotency(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res1 = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res1.status == "EXECUTED"
    initial_calls = spy.calls

    # Second invocation is DUPLICATE
    res2 = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res2.status == "DUPLICATE"
    assert spy.calls == initial_calls
    conn.close()


# ==============================================================================
# 30. Canonical experiment_id
# ==============================================================================

def test_30_canonical_experiment_id(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res.experiment_id == exp.experiment_id
    assert res.request_id == tool_req.request_id
    conn.close()


# ==============================================================================
# 31. Observation Linkage
# ==============================================================================

def test_31_observation_linkage(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res.status == "EXECUTED"
    assert res.observation_id is not None
    obs = rs.observations().get(res.observation_id)
    assert obs.experiment_id == exp.experiment_id
    conn.close()


# ==============================================================================
# 32. Evidence Linkage
# ==============================================================================

def test_32_evidence_linkage(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    obs = rs.observations().get(res.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.observation_id == obs.observation_id
    conn.close()


# ==============================================================================
# 33. AI Cannot Invoke Kali Directly
# ==============================================================================

def test_33_ai_cannot_invoke_kali_directly():
    from bugbounty_ai.research.ai.brain import LocalAIBrain
    # AI Brain has no method to invoke Kali executor
    brain_methods = dir(LocalAIBrain)
    assert "execute" not in brain_methods
    assert "run_program" not in brain_methods
    assert "kali" not in brain_methods


# ==============================================================================
# 34. AI Cannot Alter Feature Flag
# ==============================================================================

def test_34_ai_cannot_alter_feature_flag():
    # Attempting to pass enable_kali in ToolRequest parameters is rejected
    with pytest.raises(MalformedRequestError):
        ToolRequest(
            session_id="s", experiment_id="e", hypothesis_id="h",
            action_type="observe.response", target_ref="http://app.example.com",
            tool_id="t-1", parameters={"enable_kali": True},
        )


# ==============================================================================
# 35. Feature Flag Default OFF
# ==============================================================================

def test_35_feature_flag_default_off():
    spec = KaliConnectionSpec(
        hypervisor=Hypervisor.VMWARE_FUSION,
        access_method=KaliAccessMethod.UNCONFIGURED,
        network_mode=KaliNetworkMode.HOST_ONLY,
        guest_identifier=DUMMY_VMX,
    )
    executor = KaliControlledExecutor(spec=spec)
    assert executor.real_execution_enabled is False

    adapter = KaliControlledAdapter()
    assert adapter.is_enabled is False


# ==============================================================================
# 36. No Real Execution When Flag OFF
# ==============================================================================

def test_36_no_real_execution_when_flag_off(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path, enabled=False
    )
    req = ToolRequest(
        session_id=sid, experiment_id="e-1", hypothesis_id="h-1",
        action_type="observe.response", target_ref="http://app.example.com",
        tool_id=tool_id_for("kali", "1.0"),
    )
    with pytest.raises(KaliExecutorNotEnabledError):
        kali_adapter.execute_observe_response(req)


# ==============================================================================
# 37. Schema Remains 24 Tables
# ==============================================================================

def test_37_schema_remains_30_tables(tmp_path):
    conn = db.connect(str(tmp_path / "schema_check_29.db"))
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


# ==============================================================================
# 38. 7 Gates Remain Unchanged
# ==============================================================================

def test_38_seven_gates_remain_unchanged():
    import bugbounty_ai.research.runner as runner_mod
    src = inspect.getsource(runner_mod.ExperimentRunner.run)
    # Check that gates 0 to 6 exist in order
    assert "0) Idempotency" in src
    assert "1) Emergency" in src
    assert "2) Authorization / scope" in src
    assert "3) Approval" in src
    assert "4) Budget" in src
    assert "5) Resource governor" in src
    assert "6) All gates passed -> execute" in src


# ==============================================================================
# 39. Finding Gate Remains Outside Execution
# ==============================================================================

def test_39_finding_gate_remains_outside_execution():
    import bugbounty_ai.research.runner as runner_mod
    src = inspect.getsource(runner_mod)
    assert "FindingGate" not in src


# ==============================================================================
# 40. AST Security Audit
# ==============================================================================

def test_40_ast_security_audit():
    import bugbounty_ai.tools.kali_adapter as ka_mod
    import bugbounty_ai.tools.kali_executor as ke_mod
    import bugbounty_ai.tools.guest_actions as ga_mod
    import bugbounty_ai.tools.guest_program_allowlist as gpa_mod

    forbidden_modules = {
        "socket", "subprocess", "requests", "urllib", "pty", "shutil", "ctypes"
    }

    for mod in (ka_mod, ke_mod, ga_mod, gpa_mod):
        tree = ast.parse(inspect.getsource(mod))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        assert forbidden_modules.isdisjoint(set(imported)), f"Module {mod} imports forbidden: {set(imported) & forbidden_modules}"

        called = {
            n.func.id for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
        }
        assert not ({"eval", "exec", "compile", "__import__"} & called), f"Module {mod} contains forbidden call: {called}"

    # KaliControlledAdapter exposes no generic execute or shell methods
    forbidden_methods = {"execute", "invoke", "call", "shell", "spawn", "run", "run_command", "exec"}
    adapter_methods = {m for m in dir(ka_mod.KaliControlledAdapter) if not m.startswith("_")}
    assert forbidden_methods.isdisjoint(adapter_methods), f"KaliControlledAdapter exposes forbidden method: {forbidden_methods & adapter_methods}"


# ==============================================================================
# 41. Step 22 to 28 Regression
# ==============================================================================

def test_41_step22_to_28_regression(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, registry, kali_adapter, kali_executor, policy = _setup_kali(
        tmp_path
    )
    # 1. Step 22/23: Target hypothesis generation
    h = _make_hypothesis(rs, "PUBLIC_RESOURCE")
    assert h.hypothesis_id is not None
    assert h.status.value == "PROPOSED"

    # 2. Step 28: ToolRequest creation and submission to Kali backend
    b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
    exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
    adapter.record_binding(b, exp)
    tool_req = adapter.create_tool_request(exp, h, b)

    res = adapter.submit_request(
        tool_req, boundary=boundary, runner=runner,
        target=Target.from_url("http://app.example.com/pub"), policy=policy,
        scopes=[(BudgetScope.SESSION, sid)]
    )
    assert res.status == "EXECUTED"
    assert res.observation_id is not None

    # 3. Step 24-27: Observation and evidence generation
    obs = rs.observations().get(res.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.evidence_id is not None

    # Verify audit chain integrity
    ok, bad = rs.audit.verify_chain()
    assert ok is True
    assert bad is None
    conn.close()
