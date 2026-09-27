"""Phase 6.18C -- closeout coverage for the first real guest execution.

Pins the invariants that the real milestone must not silently loosen. Fully
deterministic: fake Keychain, spy subprocess runner, no VMware, no guest, and no
real password anywhere.
"""
import ast
import pathlib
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
from bugbounty_ai.tools import lab_environment as lab
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_actions import GuestOperationKind
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.guest_program_allowlist import ALLOWLIST, UnknownGuestProgramError, resolve_program
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec, KeychainLookupAdapter, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliNetworkMode)
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome, VmrunProgramAdapter, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

_ROOT = pathlib.Path(__file__).resolve().parent.parent
DUMMY = "dummy-not-the-real-password"
IP = "172.16.17.128"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
SAFE = "/bin/true"


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                      swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))


class FakeKeychain(KeychainLookupAdapter):
    def __init__(self):
        self.calls = 0

    def lookup(self, item):
        self.calls += 1
        return (item.account, DUMMY)


class SpyRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None):
        self.calls, self.last_argv = 0, None
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        return self._outcome


def _policy():
    return ProgramPolicy(program="lab:local-kali", policy_version="p1", scope_version="s1",
                         authorization_source="lab:local-kali",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, IP, True),))


def _spec():
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier="kali", guest_address=IP)


def _kali_config(sid, *, keychain=None, runner=None):
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(), item=lab.keychain_item())
    return KaliExecutionConfig(
        spec=_spec(), session_id=sid,
        preparer=GuestExecutionPreparer(VmrunCredentialBoundary(provider)),
        program_adapter=VmrunProgramAdapter(
            config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                       vmx_path=VMX, vmrun_path=VMRUN),
            runner=runner or SpyRunner()),
        enabled=True)


def _session(tmp_path):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="618c")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))
    return conn, machine, rs, sid, budget, ResourceGovernor(FakeMetricProvider(NORMAL))


def _runner(conn, machine, rs, sid, budget, gov, executor=None):
    return ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                            budget_store=budget, resource_governor=gov, executor=executor)


def _experiment(sid, *, requires_approval=False, key="k1"):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref=IP, action_type="observe.response", idempotency_key=key,
        parameters={}, authorization_source=auth.authorization_source,
        scope_version=auth.scope_version, policy_version=auth.policy_version,
        requires_approval=requires_approval)


def _run(runner, sid, x):
    return runner.run(x, target=Target(scheme="https", host=IP, path="/"),
                      policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])


# ===================== capability surface did NOT widen =======================

def test_bin_true_is_still_the_only_real_executable():
    # Exhaustive set of real executables. /bin/true remains the only F3-reachable
    # one; /usr/bin/whoami (Phase 6.19B) is a non-target environment probe.
    real = {k: s.executable for k, s in ALLOWLIST.items()
            if not s.executable.startswith("/opt/nova-lab/noop-")}
    assert real == {GuestOperationKind.OBSERVE_RESPONSE: SAFE,
                    GuestOperationKind.OBSERVE_GUEST_IDENTITY: "/usr/bin/whoami"}


def test_other_f3_actions_remain_placeholders():
    for kind in (GuestOperationKind.COMPARE_RESOURCE_ACCESS,
                 GuestOperationKind.PROBE_PARAMETER,
                 GuestOperationKind.COMPARE_ROLE_ACCESS):
        exe = resolve_program(kind).executable
        assert exe.startswith("/opt/nova-lab/noop-")      # inert placeholder
        assert not exe.startswith("/bin/") and not exe.startswith("/usr/")


def test_observe_guest_environment_remains_non_executable():
    with pytest.raises(UnknownGuestProgramError):
        resolve_program(GuestOperationKind.OBSERVE_GUEST_ENVIRONMENT)
    assert GuestOperationKind.OBSERVE_GUEST_ENVIRONMENT not in ALLOWLIST


def test_no_shell_or_tooling_entered_the_allowlist():
    banned = ("sh", "bash", "zsh", "python", "perl", "ruby", "nc", "socat", "curl",
              "wget", "nmap", "ffuf", "nikto", "sqlmap", "msf", "burp", "chromium")
    for spec in ALLOWLIST.values():
        base = spec.executable.rsplit("/", 1)[-1].lower()
        assert base not in banned, spec
        assert spec.argv_template == () or all(
            isinstance(t, str) is False or t.startswith("--") for t in spec.argv_template)


# ===================== the successful shape, pinned ===========================

def test_exit_code_zero_is_a_successful_single_observation(tmp_path):
    spy, kc = SpyRunner(RawRunOutcome(exit_code=0, stdout="", stderr="")), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.EXECUTED
    obs = rs.observations().all()
    assert len(obs) == 1 and obs[0].outcome == "no_observation"   # honest: no signal
    assert spy.calls == 1                                   # exactly one vmrun call
    assert kc.calls == 1                                    # exactly one credential use
    conn.close()


def test_vmrun_invoked_at_most_once_per_experiment(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    x = _experiment(sid)
    _run(runner, sid, x)
    _run(runner, sid, x)
    _run(runner, sid, x)
    assert spy.calls == 1                                   # replays never re-run
    assert len(rs.observations().all()) == 1
    conn.close()


def test_argv_shape_of_the_successful_call(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    _run(runner, sid, _experiment(sid))
    argv = spy.last_argv
    assert argv == [VMRUN, "-gu", lab.GUEST_USERNAME, "-gp", DUMMY,
                    "runProgramInGuest", VMX, SAFE]
    assert argv.index("-gu") < argv.index("runProgramInGuest")   # auth flags first
    assert argv[-1] == SAFE and len(argv) == 8                    # zero guest args
    conn.close()


# ===================== all seven gates still block ============================

def test_every_gate_still_has_its_own_veto(tmp_path):
    """Approval and idempotency complete the gate set covered elsewhere
    (emergency / scope / budget / resource)."""
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, keychain=kc, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)

    needs_approval = _experiment(sid, requires_approval=True, key="needs-approval")
    result = _run(runner, sid, needs_approval)
    assert result.outcome is RunOutcome.REQUIRE_HUMAN and result.gate_failed == "approval"
    assert spy.calls == 0 and kc.calls == 0

    ok = _experiment(sid, key="idem")
    assert _run(runner, sid, ok).outcome is RunOutcome.EXECUTED
    assert _run(runner, sid, ok).outcome is RunOutcome.DUPLICATE   # idempotency gate
    assert spy.calls == 1
    conn.close()


# ===================== identity + secrecy =====================================

def test_guest_identity_comes_from_shared_lab_environment():
    assert lab.GUEST_USERNAME == lab.KEYCHAIN_ACCOUNT == "metehan"
    item = lab.keychain_item()
    assert (item.service, item.account) == ("nova-lab-kali", "metehan")


def test_no_real_password_anywhere_in_the_repo_tests_or_lab_config():
    """The real password must never be committed. Test fixtures use dummies."""
    for rel in ("tools/lab_environment.py", "tools/real_kali_smoke_test.py",
                "tools/real_kali_readiness_check.py"):
        src = (_ROOT / rel).read_text()
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                low = node.value.lower()
                assert "password=" not in low and "-gp " not in low


def test_secret_absent_from_audit_and_observation(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    _run(runner, sid, _experiment(sid))
    obs = rs.observations().all()[0]
    assert DUMMY not in obs.detail and DUMMY not in repr(obs)
    rows = conn.execute("SELECT details FROM audit_events").fetchall()
    assert all(DUMMY not in (r["details"] or "") for r in rows)
    conn.close()


# ===================== route + defaults unchanged =============================

def test_real_harness_uses_the_production_route_not_a_shortcut():
    """The milestone ran through ResearchLoop + ExecutionBoundary, not a direct
    runner/executor/subprocess call."""
    src = (_ROOT / "tools" / "real_kali_smoke_test.py").read_text()
    assert "ResearchLoop" in src and "loop.run(" in src
    assert "runner.run(" not in src            # never bypasses the boundary
    assert "build_executor(" in src            # typed backend selection
    # No direct process spawn here: the single subprocess boundary lives in the
    # adapter. (AST, so docstring prose about subprocess does not count.)
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name.split(".")[0] != "subprocess" for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] != "subprocess"
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}


def test_lab_remains_default_and_kali_requires_explicit_config(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    assert isinstance(_runner(conn, machine, rs, sid, budget, gov)._executor,
                      LabControlledToolExecutor)
    from bugbounty_ai.tools.execution_backend import ExecutionBackendError
    with pytest.raises(ExecutionBackendError):
        build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid)   # no config
    with pytest.raises(ExecutionBackendError):
        build_executor("kali", conn=conn, session_id=sid)  # type: ignore[arg-type]
    conn.close()


def test_shell_false_still_enforced_in_the_real_runner():
    src = (_ROOT / "tools" / "vmrun_program_adapter.py").read_text()
    tree = ast.parse(src)
    found = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert isinstance(kw.value, ast.Constant) and kw.value.value is False
                    found = True
    assert found, "the real runner must pass shell=False explicitly"
