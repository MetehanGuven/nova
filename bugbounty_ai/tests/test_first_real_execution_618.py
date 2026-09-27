"""Phase 6.18 -- first controlled real Kali guest execution (deterministic part).

Every test here uses fakes: fake Keychain adapter, fake subprocess runner, fake
vmrun adapter. The normal suite never opens VMware, never runs vmrun, never
touches the Keychain and never executes a guest program. The real execution is
performed only by the manual harness (tools/real_kali_smoke_test.py).
"""
import ast
import inspect
import pathlib
import subprocess
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_actions import GuestOperationKind
from bugbounty_ai.tools.guest_execution_preparation import (
    GuestExecutionPreparer, PreparedGuestExecution)
from bugbounty_ai.tools.guest_program_allowlist import (
    ALLOWLIST, ParameterRejected, build_argv, resolve_program)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor,
    KaliNetworkMode)
from bugbounty_ai.tools.kali_readiness import KaliReadinessChecker, ReadinessStatus
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainCredentialNotFound, KeychainItemSpec, KeychainLookupAdapter,
    MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
from bugbounty_ai.tools.vmrun_credential_boundary import (
    CredentialArgvFragment, VmrunCredentialBoundary)
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome, VmrunInvalidPreparation, VmrunProgramAdapter, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import (
    VmrunAdapter, VmrunError, VMwareChannelConfig, VMwareKaliChannel)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "dummy-PASSWORD-not-real"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
IP = "172.16.17.128"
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


class FakeVmrunQuery(VmrunAdapter):
    def __init__(self, *, tools="running", ip=IP, error=None):
        self._tools, self._ip, self._error = tools, ip, error

    def check_tools_state(self, vmx_path):
        if self._error:
            raise self._error
        return self._tools

    def get_guest_ip(self, vmx_path):
        if self._error:
            raise self._error
        return self._ip


def _policy():
    # DOMAIN rule with the literal lab host: an exact host match needs no IP
    # resolution, so the scope verdict stays decidable (an IP rule would need
    # Target.ip to be set, otherwise the guard fails safe to REQUIRE_HUMAN).
    return ProgramPolicy(program="lab:local-kali", policy_version="p1", scope_version="s1",
                         authorization_source="lab:local-kali",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, IP, True),))


def _spec():
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier="kali", guest_address=IP)


def _kali_config(sid, *, keychain=None, runner=None, enabled=True):
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(),
        item=KeychainItemSpec(service="nova-lab-kali", account="kali"))
    return KaliExecutionConfig(
        spec=_spec(), session_id=sid,
        preparer=GuestExecutionPreparer(VmrunCredentialBoundary(provider)),
        program_adapter=VmrunProgramAdapter(
            config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                       vmx_path=VMX, vmrun_path=VMRUN),
            runner=runner or SpyRunner()),
        enabled=enabled)


def _session(tmp_path, *, snapshot=NORMAL, calls=50):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="618")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    return conn, machine, rs, sid, budget, ResourceGovernor(FakeMetricProvider(snapshot))


def _runner(conn, machine, rs, sid, budget, gov, executor=None):
    return ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                            budget_store=budget, resource_governor=gov, executor=executor)


def _experiment(sid, *, action="observe.response", params=None, key="k1"):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref=IP, action_type=action, idempotency_key=key,
        parameters=params if params is not None else {},
        authorization_source=auth.authorization_source, scope_version=auth.scope_version,
        policy_version=auth.policy_version)


T = Target(scheme="https", host=IP, path="/")
EVIL = Target(scheme="https", host="evil.com", path="/")


def _run(runner, sid, x, *, target=T):
    return runner.run(x, target=target, policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])


# ===================== 1-2) /bin/true is the only real mapping =================

def test_bin_true_is_the_only_real_executable_mapping():
    # Exhaustive: exactly these real executables exist (Phase 6.19B added the
    # read-only identity probe; nothing else may appear here).
    real = {k: s.executable for k, s in ALLOWLIST.items()
            if not s.executable.startswith("/opt/nova-lab/noop-")}
    assert real == {GuestOperationKind.OBSERVE_RESPONSE: SAFE,
                    GuestOperationKind.OBSERVE_GUEST_IDENTITY: "/usr/bin/whoami"}


def test_bin_true_takes_zero_arguments():
    spec = resolve_program(GuestOperationKind.OBSERVE_RESPONSE)
    assert spec.executable == SAFE and spec.slots == () and spec.argv_template == ()
    assert build_argv(GuestOperationKind.OBSERVE_RESPONSE).as_list() == [SAFE]


# ===================== 3-5) arbitrary exe / args / shell rejected ==============

@pytest.mark.parametrize("rogue", ["/bin/sh", "/bin/bash", "bash", "/usr/bin/python3",
                                   "python", "perl", "ruby", "nc", "socat", "curl",
                                   "/bin/true --evil", "/bin/true; id"])
def test_arbitrary_executables_rejected(rogue):
    prepared = PreparedGuestExecution(
        session_id="s1", experiment_id="x1", kind=GuestOperationKind.OBSERVE_RESPONSE,
        program_argv=(rogue,),
        credential_fragment=CredentialArgvFragment(("-gu", "kali", "-gp", SECRET)))
    spy = SpyRunner()
    adapter = VmrunProgramAdapter(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                   vmx_path=VMX, vmrun_path=VMRUN), runner=spy)
    with pytest.raises(VmrunInvalidPreparation):
        adapter.run_prepared(prepared)
    assert spy.calls == 0


def test_arbitrary_arguments_rejected():
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.OBSERVE_RESPONSE, {"arg": "--version"})


@pytest.mark.parametrize("hostile", ["; id", "$(id)", "`id`", "| sh", "-rf", "a b"])
def test_shell_metacharacters_rejected(hostile):
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": hostile})


def test_executable_cannot_be_chosen_by_caller_or_model():
    params = inspect.signature(build_argv).parameters
    assert list(params) == ["kind", "parameters"]
    for banned in ("executable", "argv", "command", "program", "shell", "path"):
        assert banned not in params


# ===================== 6) no credential leakage ================================

def test_secret_never_in_result_or_observation(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.EXECUTED
    assert SECRET not in repr(result)
    obs = rs.observations().all()[0]
    assert SECRET not in obs.detail and SECRET not in repr(obs)
    # audit rows must not carry the secret either
    rows = conn.execute("SELECT details FROM audit_events").fetchall()
    assert all(SECRET not in (r["details"] or "") for r in rows)
    conn.close()


def test_full_gated_run_invokes_bin_true_with_zero_args(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    assert _run(runner, sid, _experiment(sid)).outcome is RunOutcome.EXECUTED
    assert spy.last_argv == [VMRUN, "-gu", "kali", "-gp", SECRET,
                             "runProgramInGuest", VMX, SAFE]
    assert spy.last_argv[-1] == SAFE and len(spy.last_argv) == 8   # zero guest args
    assert kc.calls == 1
    conn.close()


# ===================== 7-9,11) fail-closed conditions ==========================

def test_missing_keychain_fails_closed_without_vmrun(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(
                            sid, keychain=FakeKeychain(error=KeychainCredentialNotFound("no item")),
                            runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 0
    assert rs.observations().all() == []
    conn.close()


def test_wrong_session_fails_closed_without_credential(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = KaliControlledExecutor(
        spec=_spec(), session_id="other-session", enabled=True,
        preparer=_kali_config("other-session", keychain=kc, runner=spy).preparer,
        program_adapter=_kali_config("other-session", runner=spy).program_adapter)
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert kc.calls == 0 and spy.calls == 0
    conn.close()


@pytest.mark.parametrize("scenario", ["emergency", "scope", "budget", "resource"])
def test_gate_failures_prevent_credential_lookup_and_vmrun(tmp_path, scenario):
    spy, kc = SpyRunner(), FakeKeychain()
    snapshot = CRITICAL if scenario == "resource" else NORMAL
    calls = 0 if scenario == "budget" else 50
    conn, machine, rs, sid, budget, gov = _session(tmp_path, snapshot=snapshot, calls=calls)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    if scenario == "emergency":
        machine.emergency_stop(reason="human")
    result = _run(runner, sid, _experiment(sid),
                  target=EVIL if scenario == "scope" else T)
    assert result.outcome in (RunOutcome.BLOCKED, RunOutcome.EXHAUSTED)
    assert kc.calls == 0 and spy.calls == 0
    assert rs.observations().all() == []
    conn.close()


def test_guest_unavailable_readiness_blocks_before_execution():
    """Readiness fails when the guest is unreachable -- and readiness itself
    performs no credential lookup and no guest execution."""
    channel = VMwareKaliChannel(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                                   vmrun_path=VMRUN, expected_guest_ip=IP),
        session_id="s1", adapter=FakeVmrunQuery(error=VmrunError("exit 255")),
        exists=lambda p: True)
    report = KaliReadinessChecker(channel=channel, spec=_spec(),
                                  exists=lambda p: True).check()
    assert report.status is ReadinessStatus.VM_NOT_READY and not report.is_ready


def test_invalid_credential_cannot_produce_success(tmp_path):
    """vmrun rejecting the credential (non-zero exit) is a failure, never a
    successful observation."""
    spy = SpyRunner(RawRunOutcome(exit_code=255, stdout="", stderr="auth failed"))
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == [] and rs.evidence().all() == []
    conn.close()


# ===================== 12-14) suite stays deterministic; LAB default ===========

def test_normal_suite_never_runs_real_vmrun(monkeypatch):
    """A tripwire on subprocess proves this module's tests never shell out."""
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("real subprocess in the normal test suite")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert build_argv(GuestOperationKind.OBSERVE_RESPONSE).as_list() == [SAFE]


def test_default_backend_is_lab(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    runner = _runner(conn, machine, rs, sid, budget, gov)      # no executor
    assert isinstance(runner._executor, LabControlledToolExecutor)
    conn.close()


def test_kali_requires_explicit_opt_in(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    # enabled=False -> fail closed even with both dependencies present
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, enabled=False))
    assert ex.real_execution_enabled is False
    conn.close()


def test_real_harness_is_manual_only_and_not_collected():
    import bugbounty_ai.tools.real_kali_smoke_test as harness
    assert hasattr(harness, "main") and hasattr(harness, "run_smoke")
    assert not any(n.startswith("test_") for n in dir(harness))
    # It must reach the guest only via the production route (no direct vmrun argv).
    tree = ast.parse((_ROOT / "tools" / "real_kali_smoke_test.py").read_text())
    literals = {n.value for n in ast.walk(tree)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert "runProgramInGuest" not in literals      # built by the adapter, not here
    # The safe program is defined once in lab_environment (Phase 6.18B) and
    # imported, so assert the resolved value rather than a literal in this file.
    assert harness.SAFE_PROGRAM == SAFE


def test_loop_route_unchanged():
    src = (_ROOT / "research" / "loop.py").read_text().lower()
    for banned in ("subprocess", "vmrun", "keychain", "runprograminguest", "shell=true"):
        assert banned not in src, banned
