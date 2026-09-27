"""Phase 6.14 -- gated VMware guest execution integration.

The KaliControlledExecutor is driven through the REAL ExperimentRunner 7-gate
pipeline. Everything below the executor is faked: fake Keychain adapter, fake
subprocess runner. No real VMware/Kali/Keychain/subprocess is touched.
"""
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus, ExperimentStore
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec, KeychainLookupAdapter, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor,
    KaliExecutorNotEnabledError, KaliNetworkMode)
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome, VmrunProgramAdapter, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

SECRET = "dummy-PASSWORD-not-real"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                      swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))
CRITICAL = HostSnapshot(memory_pressure=M(0.99), free_memory_gb=M(0.1), total_memory_gb=M(16.0),
                        swap_used_gb=M(8.0), cpu_load_ratio=M(0.99), thermal_pressure=M(0.99))


class FakeKeychain(KeychainLookupAdapter):
    def __init__(self, *, error=None):
        self.calls, self._error = 0, error

    def lookup(self, item):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return ("kali", SECRET)


class SpyRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None):
        self.calls, self.last_argv = 0, None
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="ok", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        return self._outcome


def _policy():
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),))


def _spec():
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                             access_method=KaliAccessMethod.UNCONFIGURED,
                             network_mode=KaliNetworkMode.HOST_ONLY,
                             guest_identifier="kali-lab")


def _kali_executor(sid, *, keychain=None, runner=None, enabled=True):
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(),
        item=KeychainItemSpec(service="nova-lab", account="kali"))
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(provider))
    adapter = VmrunProgramAdapter(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                   vmx_path=VMX, vmrun_path=VMRUN),
        runner=runner or SpyRunner())
    return KaliControlledExecutor(spec=_spec(), session_id=sid, enabled=enabled,
                                  preparer=preparer, program_adapter=adapter)


def _env(tmp_path, *, executor=None, snapshot=NORMAL, calls=20, sub="a"):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="audit")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(snapshot)),
        executor=executor if executor is not None else _kali_executor(sid))
    return conn, machine, rs, sid, runner


def _experiment(sid, *, action="observe.response", params=None, requires_approval=False,
                key="k1"):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref="app.example.com", action_type=action,
        idempotency_key=key, parameters=params or {},
        authorization_source=auth.authorization_source,
        scope_version=auth.scope_version, policy_version=auth.policy_version,
        requires_approval=requires_approval)


T = Target(scheme="https", host="app.example.com", path="/api/users/1")
EVIL = Target(scheme="https", host="evil.com", path="/")


def _run(runner, sid, x, *, target=T):
    return runner.run(x, target=target, policy=_policy(),
                      scopes=[(BudgetScope.SESSION, sid)])


# =========================== A) GATE INTEGRATION ================================

def test_all_gates_pass_reaches_adapter_and_creates_observation(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, runner = _env(tmp_path, executor=None)
    # rebuild executor bound to this sid with our spy runner
    runner._executor = _kali_executor(sid, runner=spy)
    x = _experiment(sid)
    result = _run(runner, sid, x)
    assert result.outcome is RunOutcome.EXECUTED
    assert spy.calls == 1
    assert spy.last_argv[:5] == [VMRUN, "-gu", "kali", "-gp", SECRET]
    assert spy.last_argv[5:7] == ["runProgramInGuest", VMX]
    assert spy.last_argv[7] == "/bin/true"   # Phase 6.16 safe real program
    obs = rs.observations().all()
    # Phase 6.19A: a placeholder program produces NO security observation --
    # distinct from "unknown" (an inconclusive security observation).
    assert len(obs) == 1 and obs[0].outcome == "no_observation"
    conn.close()


def test_scope_failure_never_reaches_adapter_or_credential(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, keychain=kc, runner=spy)
    x = _experiment(sid)
    result = _run(runner, sid, x, target=EVIL)         # out of scope
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "scope"
    assert spy.calls == 0 and kc.calls == 0            # no exec, no credential
    assert rs.observations().all() == []
    conn.close()


def test_emergency_stop_never_reaches_adapter(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, keychain=kc, runner=spy)
    machine.emergency_stop(reason="human")
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "emergency"
    assert spy.calls == 0 and kc.calls == 0
    conn.close()


def test_approval_failure_never_reaches_adapter(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, keychain=kc, runner=spy)
    x = _experiment(sid, requires_approval=True)       # not approved
    result = _run(runner, sid, x)
    assert result.outcome is RunOutcome.REQUIRE_HUMAN and result.gate_failed == "approval"
    assert spy.calls == 0 and kc.calls == 0
    conn.close()


def test_budget_failure_never_reaches_adapter(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, runner = _env(tmp_path, calls=0)   # no budget
    runner._executor = _kali_executor(sid, keychain=kc, runner=spy)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.EXHAUSTED and result.gate_failed == "budget"
    assert spy.calls == 0 and kc.calls == 0
    conn.close()


def test_resource_failure_never_reaches_adapter(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, runner = _env(tmp_path, snapshot=CRITICAL)
    runner._executor = _kali_executor(sid, keychain=kc, runner=spy)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "resource"
    assert spy.calls == 0 and kc.calls == 0
    conn.close()


# =========================== B) EXECUTOR =======================================

def test_default_kali_executor_is_fail_closed(tmp_path):
    # enabled defaults False -> refuses even after gates pass.
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = KaliControlledExecutor(spec=_spec(), session_id=sid)  # no deps
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == []
    conn.close()


def test_invalid_action_is_rejected_before_persistence(tmp_path):
    conn, machine, rs, sid, runner = _env(tmp_path)
    with pytest.raises(Exception):
        _run(runner, sid, _experiment(sid, action="rm -rf /"))
    conn.close()


# =========================== C) CREDENTIAL =====================================

def test_credential_lookup_only_on_full_gate_pass(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, keychain=kc, runner=spy)
    _run(runner, sid, _experiment(sid))
    assert kc.calls == 1                               # exactly once, at executor stage
    conn.close()


def test_missing_credential_is_execution_failure_not_observation(tmp_path):
    from bugbounty_ai.tools.keychain_credential_provider import KeychainCredentialNotFound
    spy = SpyRunner()
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(
        sid, keychain=FakeKeychain(error=KeychainCredentialNotFound("none")), runner=spy)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 0                              # credential failed before run
    assert rs.observations().all() == []
    conn.close()


def test_secret_not_in_observation_or_result(tmp_path):
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid)
    result = _run(runner, sid, _experiment(sid))
    assert SECRET not in repr(result)
    obs = rs.observations().all()[0]
    assert SECRET not in obs.detail and SECRET not in repr(obs)
    conn.close()


# =========================== D) SESSION / EXPERIMENT ISOLATION ==================

def test_cross_session_experiment_is_fail_closed(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, runner = _env(tmp_path)
    # executor bound to a DIFFERENT session id than the runner's
    runner._executor = _kali_executor("other-session", runner=spy)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 0
    assert rs.observations().all() == []
    conn.close()


# =========================== E) IDEMPOTENCY / RESUME ===========================

def test_second_run_does_not_execute_again(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, runner=spy)
    x = _experiment(sid)
    first = _run(runner, sid, x)
    assert first.outcome is RunOutcome.EXECUTED and spy.calls == 1
    second = _run(runner, sid, x)
    assert second.outcome is RunOutcome.DUPLICATE
    assert spy.calls == 1                              # no second real execution
    assert len(rs.observations().all()) == 1
    conn.close()


# =========================== F) FAILURE SEMANTICS ==============================

def test_non_zero_exit_is_failure_not_success(tmp_path):
    spy = SpyRunner(RawRunOutcome(exit_code=7, stdout="", stderr="boom"))
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, runner=spy)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 1
    assert rs.observations().all() == []              # no observation on failure
    assert rs.evidence().all() == []
    conn.close()


def test_timeout_is_failure_not_success(tmp_path):
    spy = SpyRunner(RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True))
    conn, machine, rs, sid, runner = _env(tmp_path)
    runner._executor = _kali_executor(sid, runner=spy)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == []
    conn.close()


# =========================== G) DEFAULT SAFETY =================================

def test_lab_default_executor_still_works(tmp_path):
    # No executor injected -> ExperimentRunner's default LAB executor is used.
    conn = db.connect(str(tmp_path / "lab.db"))
    sid = f"s-{uuid.uuid4().hex[:8]}"
    settings = Settings(db_path=str(tmp_path / "lab.db"), control_dir=str(tmp_path / "c" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="a")
    machine.start()
    budget = BudgetStore(str(tmp_path / "lab.db"))
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=5))
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)))
    assert type(runner._executor).__name__ == "LabControlledToolExecutor"
    result = _run(runner, sid, _experiment(sid, action="compare.resource_access"))
    assert result.outcome is RunOutcome.EXECUTED
    conn.close()


def test_kali_executor_without_enable_is_fail_closed_directly():
    # Even with deps present, enabled=False refuses; and enabled=True with no
    # deps also refuses.
    from bugbounty_ai.tools.keychain_credential_provider import (
        KeychainItemSpec, MacOSKeychainCredentialProvider)
    provider = MacOSKeychainCredentialProvider(
        adapter=FakeKeychain(), item=KeychainItemSpec(service="nova-lab", account="kali"))
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(provider))
    adapter = VmrunProgramAdapter(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                   vmx_path=VMX, vmrun_path=VMRUN))  # null runner
    disabled = KaliControlledExecutor(spec=_spec(), session_id="s1", enabled=False,
                                      preparer=preparer, program_adapter=adapter)
    assert disabled.real_execution_enabled is False
    no_deps = KaliControlledExecutor(spec=_spec(), session_id="s1", enabled=True)
    assert no_deps.real_execution_enabled is False
    with pytest.raises(KaliExecutorNotEnabledError):
        no_deps.execute(_experiment("s1"))


# =========================== I) HOST SAFETY (static) ===========================

def test_kali_executor_imports_no_subprocess_or_shell():
    import ast
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "tools" / "kali_executor.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}
    assert imported & {"subprocess", "socket", "os", "paramiko", "pty"} == set()
