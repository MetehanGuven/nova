"""Phase 6.16 -- controlled real-Kali guest execution chain (adversarial, faked).

Proves the safe program /bin/true flows through the whole gated chain, using a
fake Keychain adapter and a spy subprocess runner. No real VMware/Kali/Keychain/
subprocess is touched here (the real proof lives in the manual smoke harness).
"""
import inspect
import pathlib
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.executor import ExperimentExecutor
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_actions import GuestOperationKind
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer, PreparedGuestExecution
from bugbounty_ai.tools.guest_program_allowlist import (
    ParameterRejected, build_argv, resolve_program)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec, KeychainLookupAdapter, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor, KaliNetworkMode)
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
from bugbounty_ai.tools.vmrun_credential_boundary import CredentialArgvFragment, VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome, VmrunInvalidPreparation, VmrunProgramAdapter, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

SECRET = "dummy-PASSWORD-not-real"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
SAFE = "/bin/true"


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
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        return self._outcome


class Counting(ExperimentExecutor):
    def __init__(self, inner):
        self.calls, self._inner = 0, inner

    def execute(self, experiment):
        self.calls += 1
        return self._inner.execute(experiment)


def _policy():
    return ProgramPolicy(program="lab:juice-shop", policy_version="p1", scope_version="s1",
                         authorization_source="lab:juice-shop",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),))


def _surface():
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
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="p616")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    gov = ResourceGovernor(FakeMetricProvider(snapshot))
    return conn, machine, rs, sid, budget, gov


def _runner(conn, machine, rs, sid, budget, gov, executor=None):
    return ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                            budget_store=budget, resource_governor=gov, executor=executor)


def _experiment(sid, *, action="observe.response", params=None, requires_approval=False, key="k1"):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref="app.example.com", action_type=action, idempotency_key=key,
        parameters=params if params is not None else {},
        authorization_source=auth.authorization_source, scope_version=auth.scope_version,
        policy_version=auth.policy_version, requires_approval=requires_approval)


T = Target(scheme="https", host="app.example.com", path="/api/users/1")
EVIL = Target(scheme="https", host="evil.com", path="/")


def _run(runner, sid, x, *, target=T):
    return runner.run(x, target=target, policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])


# ============================ A) DEFAULT =======================================

def test_default_loop_is_lab_no_vmrun_no_keychain(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="lab")
    runner = _runner(conn, machine, rs, sid, budget, gov)      # no executor -> LAB
    assert isinstance(runner._executor, LabControlledToolExecutor)
    loop = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=4))
    report = loop.run(_surface())
    assert report.executed > 0
    conn.close()


# ============================ B) ALLOWLIST =====================================

def test_safe_program_is_bin_true_zero_arg():
    spec = resolve_program(GuestOperationKind.OBSERVE_RESPONSE)
    assert spec.executable == SAFE and spec.slots == ()
    assert build_argv(GuestOperationKind.OBSERVE_RESPONSE).as_list() == [SAFE]


@pytest.mark.parametrize("rogue", ["/bin/sh", "/bin/bash", "bash", "/usr/bin/python3",
                                   "python", "/bin/true; id"])
def test_arbitrary_executable_rejected_by_adapter(rogue):
    frag = CredentialArgvFragment(("-gu", "kali", "-gp", SECRET))
    prepared = PreparedGuestExecution(
        session_id="s1", experiment_id="x1", kind=GuestOperationKind.OBSERVE_RESPONSE,
        program_argv=(rogue,), credential_fragment=frag)
    adapter = VmrunProgramAdapter(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                   vmx_path=VMX, vmrun_path=VMRUN),
        runner=SpyRunner())
    with pytest.raises(VmrunInvalidPreparation):
        adapter.run_prepared(prepared)


def test_executable_path_not_overridable_by_caller():
    assert list(inspect.signature(build_argv).parameters) == ["kind", "parameters"]
    for banned in ("executable", "argv", "command", "program"):
        assert banned not in inspect.signature(build_argv).parameters


# ============================ C) ARGUMENT SAFETY ===============================

def test_extra_argument_rejected_for_zero_arg_program():
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.OBSERVE_RESPONSE, {"x": "y"})


@pytest.mark.parametrize("hostile", ["; id", "$(id)", "-rf", "a b", "x/y"])
def test_shell_metacharacters_rejected(hostile):
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": hostile})


# ============================ D) GATES =========================================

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
    result = _run(runner, sid, _experiment(sid, requires_approval=(scenario == "approval")),
                  target=EVIL if scenario == "scope" else T)
    assert result.outcome in (RunOutcome.BLOCKED, RunOutcome.REQUIRE_HUMAN, RunOutcome.EXHAUSTED)
    assert spy.calls == 0 and kc.calls == 0
    assert rs.observations().all() == []
    conn.close()


def test_full_pass_runs_bin_true_via_full_chain(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.EXECUTED
    assert spy.last_argv == [VMRUN, "-gu", "kali", "-gp", SECRET,
                             "runProgramInGuest", VMX, SAFE]
    assert kc.calls == 1
    conn.close()


def test_idempotency_no_duplicate_subprocess(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    x = _experiment(sid)
    assert _run(runner, sid, x).outcome is RunOutcome.EXECUTED
    assert _run(runner, sid, x).outcome is RunOutcome.DUPLICATE
    assert spy.calls == 1
    conn.close()


# ============================ E) CREDENTIAL ====================================

def test_secret_not_in_observation(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    _run(runner, sid, _experiment(sid))
    obs = rs.observations().all()[0]
    assert SECRET not in obs.detail and SECRET not in repr(obs)
    conn.close()


# ============================ F) FAILURE =======================================

@pytest.mark.parametrize("outcome", [
    RawRunOutcome(exit_code=1, stdout="", stderr="x"),
    RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True),
])
def test_execution_failure_no_fake_success(tmp_path, outcome):
    spy = SpyRunner(outcome)
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == [] and rs.evidence().all() == []
    conn.close()


# ============================ G) SESSION =======================================

def test_cross_session_execution_fails_closed(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = KaliControlledExecutor(spec=_spec(), session_id="other", enabled=True,
                                preparer=_kali_config("other", runner=spy).preparer,
                                program_adapter=_kali_config("other", runner=spy).program_adapter)
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 0
    conn.close()


# ============================ I) ROUTE =========================================

def test_loop_routes_to_kali_executor(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="loop")
    kali = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                          kali_config=_kali_config(sid))
    counting = Counting(kali)
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=counting)
    loop = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=4))
    loop.run(_surface())
    assert counting.calls > 0
    conn.close()


def test_loop_source_has_no_subprocess_or_vmrun():
    src = pathlib.Path("bugbounty_ai/research/loop.py").read_text().lower()
    for banned in ("subprocess", "vmrun", "runprograminguest", "shell=true", "._executor"):
        assert banned not in src, banned


def test_smoke_harness_is_not_collected_by_pytest():
    # It must exist but define no test_* functions (so the suite never runs real).
    import bugbounty_ai.tools.real_kali_smoke_test as smoke
    assert hasattr(smoke, "main") and hasattr(smoke, "run_smoke")
    assert not any(n.startswith("test_") for n in dir(smoke))
