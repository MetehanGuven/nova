"""Phase 6.15 -- explicit Kali ResearchLoop integration (adversarial).

Default stays LAB. Kali is opt-in through the typed execution-backend selector,
still behind the existing 7-gate route. No real VMware/Kali/Keychain/subprocess:
fake keychain adapter, spy subprocess runner, and (for loop-route proof) a
counting wrapper over the real Kali executor.
"""
import pathlib
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.executor import ExperimentExecutor, SimulatedResult
from bugbounty_ai.research.experiment import Experiment, ExperimentStore
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, ExecutionBackendError, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec, KeychainLookupAdapter, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor,
    KaliNetworkMode)
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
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
        self.calls = 0
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="ok", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        return self._outcome


class Counting(ExperimentExecutor):
    def __init__(self, inner):
        self.calls, self._inner = 0, inner

    def execute(self, experiment):
        self.calls += 1
        return self._inner.execute(experiment)


def _policy(host="app.example.com"):
    return ProgramPolicy(program="lab:juice-shop", policy_version="p1", scope_version="s1",
                         authorization_source="lab:juice-shop",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _surface_spec():
    return TargetSpec(program="lab:juice-shop", host="app.example.com", application="web",
                      endpoints=(EndpointSpec(path="/api/account", method="GET",
                                              parameters=(ParameterSpec(name="user_id"),),
                                              behaviors=("authorization",)),))


def _spec():
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                             access_method=KaliAccessMethod.UNCONFIGURED,
                             network_mode=KaliNetworkMode.HOST_ONLY, guest_identifier="kali")


def _kali_config(sid, *, keychain=None, runner=None, enabled=True):
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(),
        item=KeychainItemSpec(service="nova-lab", account="kali"))
    return KaliExecutionConfig(
        spec=_spec(), session_id=sid,
        preparer=GuestExecutionPreparer(VmrunCredentialBoundary(provider)),
        program_adapter=VmrunProgramAdapter(
            config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                       vmx_path=VMX, vmrun_path=VMRUN),
            runner=runner or SpyRunner()),
        enabled=enabled)


def _session(tmp_path, *, snapshot=NORMAL, calls=50, sub="a"):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="p615")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    return conn, machine, rs, sid, budget, ResourceGovernor(FakeMetricProvider(snapshot))


def _runner(conn, machine, rs, sid, budget, gov, executor=None):
    return ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                            budget_store=budget, resource_governor=gov, executor=executor)


def _experiment(sid, *, action="compare.resource_access", params=None,
                requires_approval=False, key="k1"):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref="app.example.com", action_type=action, idempotency_key=key,
        parameters=params if params is not None else {"resource_id": "res42"},
        authorization_source=auth.authorization_source, scope_version=auth.scope_version,
        policy_version=auth.policy_version, requires_approval=requires_approval)


T = Target(scheme="https", host="app.example.com", path="/api/users/1")
EVIL = Target(scheme="https", host="evil.com", path="/")


def _run(runner, sid, x, *, target=T):
    return runner.run(x, target=target, policy=_policy(),
                      scopes=[(BudgetScope.SESSION, sid)])


# ============================ BUILD / SELECTION =================================

def test_lab_is_the_default_backend(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.LAB, conn=conn, session_id=sid)
    assert isinstance(ex, LabControlledToolExecutor)
    conn.close()


def test_kali_backend_builds_real_kali_executor(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid))
    assert isinstance(ex, KaliControlledExecutor)
    assert ex.real_execution_enabled is True
    conn.close()


def test_raw_string_backend_is_rejected(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    for bad in ("kali", "lab", "KALI", 1, None, object()):
        with pytest.raises(ExecutionBackendError):
            build_executor(bad, conn=conn, session_id=sid)  # type: ignore[arg-type]
    conn.close()


def test_kali_backend_without_config_fails_closed(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    with pytest.raises(ExecutionBackendError):
        build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid)
    conn.close()


def test_malformed_kali_config_fails_closed(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    # arbitrary executor / command / argv cannot be smuggled in as config fields
    with pytest.raises(ExecutionBackendError):
        KaliExecutionConfig(spec="not-a-spec", session_id=sid,
                            preparer=object(), program_adapter=object())
    conn.close()


def test_kali_config_session_mismatch_rejected(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    cfg = _kali_config("other-session")
    with pytest.raises(ExecutionBackendError):
        build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid, kali_config=cfg)
    conn.close()


def test_kali_backend_enabled_false_is_fail_closed(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, enabled=False))
    assert ex.real_execution_enabled is False
    conn.close()


# ============================ GATES (Kali backend) =============================

@pytest.mark.parametrize("scenario", ["scope", "approval", "budget", "resource", "emergency"])
def test_gate_failures_never_reach_subprocess(tmp_path, scenario):
    spy, kc = SpyRunner(), FakeKeychain()
    snapshot = CRITICAL if scenario == "resource" else NORMAL
    calls = 0 if scenario == "budget" else 50
    conn, machine, rs, sid, budget, gov = _session(tmp_path, snapshot=snapshot, calls=calls)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    if scenario == "emergency":
        machine.emergency_stop(reason="human")
    x = _experiment(sid, requires_approval=(scenario == "approval"))
    result = _run(runner, sid, x, target=EVIL if scenario == "scope" else T)
    assert result.outcome in (RunOutcome.BLOCKED, RunOutcome.REQUIRE_HUMAN, RunOutcome.EXHAUSTED)
    assert spy.calls == 0 and kc.calls == 0          # no subprocess, no credential
    assert rs.observations().all() == []
    conn.close()


def test_full_gate_pass_reaches_subprocess_via_backend(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.EXECUTED
    assert spy.calls == 1 and kc.calls == 1
    obs = rs.observations().all()
    assert len(obs) == 1 and SECRET not in obs[0].detail
    conn.close()


# ============================ SESSION / IDEMPOTENCY / FAILURE ==================

def test_cross_session_prepared_execution_fails_closed(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    # Kali config/executor bound to a different session than the runner
    ex = KaliControlledExecutor(
        spec=_spec(), session_id="other-session", enabled=True,
        preparer=_kali_config("other-session", runner=spy).preparer,
        program_adapter=_kali_config("other-session", runner=spy).program_adapter)
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == []
    conn.close()


def test_idempotent_resume_no_duplicate_execution(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    x = _experiment(sid)
    assert _run(runner, sid, x).outcome is RunOutcome.EXECUTED
    assert _run(runner, sid, x).outcome is RunOutcome.DUPLICATE
    assert spy.calls == 1
    assert len(rs.observations().all()) == 1
    conn.close()


@pytest.mark.parametrize("outcome", [
    RawRunOutcome(exit_code=7, stdout="", stderr="boom"),
    RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True),
])
def test_execution_failure_is_not_fake_success(tmp_path, outcome):
    spy = SpyRunner(outcome)
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == [] and rs.evidence().all() == []
    conn.close()


# ============================ LOOP: default LAB + route ========================

def _loop(tmp_path, executor=None, snapshot=NORMAL):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, snapshot=snapshot, sub="loop")
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=executor)
    loop = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=4))
    return conn, rs, sid, runner, loop


def test_default_loop_uses_lab_executor_and_runs(tmp_path):
    conn, rs, sid, runner, loop = _loop(tmp_path)          # no executor -> default LAB
    assert type(runner._executor).__name__ == "LabControlledToolExecutor"
    report = loop.run(_surface_spec())
    assert report.executed > 0                              # LAB path works unchanged
    conn.close()


def test_loop_routes_to_kali_executor_when_configured(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="loop")
    kali = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                          kali_config=_kali_config(sid))
    counting = Counting(kali)                               # observe executor is reached
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=counting)
    loop = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=4))
    loop.run(_surface_spec())
    assert counting.calls > 0                               # loop reached the Kali executor
    conn.close()


def test_loop_source_has_no_subprocess_or_direct_executor_call():
    src = pathlib.Path("bugbounty_ai/research/loop.py").read_text().lower()
    for banned in ("subprocess", "vmrun", "runprograminguest", "os.system",
                   "._executor", "shell=true", "kalicontrolledexecutor"):
        assert banned not in src, banned
