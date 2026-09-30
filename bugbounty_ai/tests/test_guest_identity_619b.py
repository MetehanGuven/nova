"""Phase 6.19B -- first real read-only guest tool: OBSERVE_GUEST_IDENTITY.

/usr/bin/whoami, zero arguments, read-only. Deterministic throughout: fake
Keychain, spy subprocess runner. No VMware, no real credential, no guest run.
"""
import ast
import dataclasses
import pathlib
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.execution_semantics import (
    ExecutionSemantics, classify_observation)
from bugbounty_ai.research.experiment import ALLOWED_ACTION_TYPES, Experiment
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools import lab_environment as lab
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_actions import (
    GuestActionMapper, GuestIdentityObservation, GuestIdentityOperation,
    GuestOperationKind, InvalidGuestIdentity, UnsupportedGuestActionError)
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.guest_program_allowlist import (
    ALLOWLIST, ParameterRejected, build_argv, resolve_program)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainLookupAdapter, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor,
    KaliExecutorNotEnabledError, KaliGuestExecutionError, KaliNetworkMode)
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome, VmrunProgramAdapter, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

_ROOT = pathlib.Path(__file__).resolve().parent.parent
DUMMY = "dummy-not-the-real-password"
WHOAMI = "/usr/bin/whoami"
IP = "172.16.17.128"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
KIND = GuestOperationKind.OBSERVE_GUEST_IDENTITY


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
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="metehan\n", stderr="")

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


def _parts(sid, *, runner=None, keychain=None):
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(), item=lab.keychain_item())
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(provider))
    adapter = VmrunProgramAdapter(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                   vmx_path=VMX, vmrun_path=VMRUN),
        runner=runner or SpyRunner())
    return preparer, adapter


def _executor(sid, *, runner=None, keychain=None, enabled=True, machine=None,
              exec_session=None):
    preparer, adapter = _parts(sid, runner=runner, keychain=keychain)
    return KaliControlledExecutor(
        spec=_spec(), session_id=exec_session or sid, enabled=enabled,
        preparer=preparer, program_adapter=adapter, machine=machine)


def _session(tmp_path, sub="a"):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="619b")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))
    return conn, machine, rs, sid, budget, ResourceGovernor(FakeMetricProvider(NORMAL))


def _op(sid, xid="x1"):
    return GuestIdentityOperation(session_id=sid, experiment_id=xid)


# ===================== 1-3) the typed action, program and arguments ===========

def test_observe_guest_identity_is_an_explicit_typed_action():
    assert KIND.value == "OBSERVE_GUEST_IDENTITY"
    assert KIND in GuestOperationKind
    op = _op("s1")
    assert op.kind is KIND and op.session_id == "s1" and op.experiment_id == "x1"
    assert dataclasses.is_dataclass(op)
    with pytest.raises(dataclasses.FrozenInstanceError):
        op.session_id = "other"                       # type: ignore[misc]


def test_it_maps_only_to_fixed_usr_bin_whoami():
    spec = resolve_program(KIND)
    assert spec.executable == WHOAMI
    assert spec.slots == () and spec.argv_template == ()


def test_arguments_are_always_empty():
    assert build_argv(KIND).as_list() == [WHOAMI]     # exactly one element


def test_it_does_not_overload_an_f3_action():
    """It is not an F3 target action and the mapper never produces it."""
    assert "observe.guest_identity" not in ALLOWED_ACTION_TYPES
    mapper = GuestActionMapper()
    for action in ALLOWED_ACTION_TYPES:
        if action == "system.network_summary":
            with pytest.raises(UnsupportedGuestActionError):
                mapper.to_operation(action, session_id="s1", experiment_id="x1")
            continue
        assert mapper.to_operation(action, session_id="s1", experiment_id="x1",
                                   parameters=_params_for(action)).kind is not KIND


def _params_for(action):
    return {"observe.response": None,
            "compare.resource_access": {"resource_id": "r1"},
            "probe.parameter": {"parameter_name": "p1"},
            "compare.role_access": {"role_id": "r1"},
            "system.network_summary": None}[action]


# ===================== 4-8) nothing can alter the command ====================

@pytest.mark.parametrize("bad", [{"arg": "-a"}, {"user": "root"}, {"x": "y"}])
def test_arbitrary_arguments_rejected(bad):
    with pytest.raises(ParameterRejected):
        build_argv(KIND, bad)


def test_arbitrary_executable_rejected_by_adapter():
    from bugbounty_ai.tools.guest_execution_preparation import PreparedGuestExecution
    from bugbounty_ai.tools.vmrun_credential_boundary import CredentialArgvFragment
    from bugbounty_ai.tools.vmrun_program_adapter import VmrunInvalidPreparation
    spy = SpyRunner()
    adapter = VmrunProgramAdapter(
        config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                   vmx_path=VMX, vmrun_path=VMRUN), runner=spy)
    for rogue in ("/bin/sh", "/usr/bin/sudo", "whoami", "/usr/bin/whoami2"):
        prepared = PreparedGuestExecution(
            session_id="s1", experiment_id="x1", kind=KIND, program_argv=(rogue,),
            credential_fragment=CredentialArgvFragment(("-gu", "metehan", "-gp", DUMMY)))
        with pytest.raises(VmrunInvalidPreparation):
            adapter.run_prepared(prepared)
    assert spy.calls == 0


def test_operation_has_no_field_that_could_carry_a_command():
    names = {f.name for f in dataclasses.fields(GuestIdentityOperation)}
    assert names == {"session_id", "experiment_id", "kind"}
    assert names & {"command", "argv", "args", "shell", "env", "target_ref",
                    "parameters", "executable", "flags"} == set()


def test_target_and_model_text_cannot_alter_the_command(tmp_path):
    """Hostile target/session-ish text never reaches argv: the probe has no
    parameters at all, and argv comes only from the static allowlist."""
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="hostile")
    ex = _executor(sid, runner=spy)
    ex.observe_identity(_op(sid, xid="; rm -rf / #"))   # hostile experiment id
    argv = spy.last_argv
    assert argv[-1] == WHOAMI and len(argv) == 8        # no extra tokens
    assert not any(";" in a or "|" in a or "$(" in a for a in argv[5:])
    conn.close()


def test_shell_syntax_is_structurally_impossible():
    """argv is a list built from constants; there is no string to inject into."""
    src = (_ROOT / "tools" / "guest_program_allowlist.py").read_text()
    tree = ast.parse(src)
    consts = {n.value for n in ast.walk(tree)
              if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    for shellish in ("sh", "-c", "&&", "||", "|", ";", ">", "<", "$("):
        assert shellish not in consts
    assert WHOAMI in consts


# ===================== 9-10, 12) fail-closed conditions ======================

def test_session_mismatch_fails_closed(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="iso")
    ex = _executor(sid, runner=spy, keychain=kc, exec_session="other-session")
    with pytest.raises(KaliGuestExecutionError):
        ex.observe_identity(_op(sid))
    assert spy.calls == 0 and kc.calls == 0
    conn.close()


def test_emergency_stop_fails_closed(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="emg")
    ex = _executor(sid, runner=spy, keychain=kc, machine=machine)
    machine.emergency_stop(reason="human")
    with pytest.raises(KaliGuestExecutionError):
        ex.observe_identity(_op(sid))
    assert spy.calls == 0 and kc.calls == 0            # no vmrun, no credential
    conn.close()


def test_disabled_executor_fails_closed(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="off")
    ex = _executor(sid, runner=spy, enabled=False)
    with pytest.raises(KaliExecutorNotEnabledError):
        ex.observe_identity(_op(sid))
    assert spy.calls == 0
    conn.close()


@pytest.mark.parametrize("outcome", [
    RawRunOutcome(exit_code=1, stdout="", stderr=""),
    RawRunOutcome(exit_code=255, stdout="Error: Invalid user name or password", stderr=""),
    RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True),
])
def test_non_zero_execution_fails_closed(tmp_path, outcome):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="fail")
    ex = _executor(sid, runner=SpyRunner(outcome))
    with pytest.raises(KaliGuestExecutionError):
        ex.observe_identity(_op(sid))
    conn.close()


def test_wrong_operation_type_rejected(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="type")
    ex = _executor(sid)
    for bad in ("whoami", {"cmd": "whoami"}, 42, None):
        with pytest.raises(KaliGuestExecutionError):
            ex.observe_identity(bad)
    conn.close()


# ===================== 13, 15-17) output semantics ===========================

def test_bounded_username_becomes_the_typed_environment_observation(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="ok")
    ex = _executor(sid, runner=spy, keychain=kc)
    obs = ex.observe_identity(_op(sid, xid="exp-7"))

    assert isinstance(obs, GuestIdentityObservation)
    assert obs.username == "metehan"                  # newline stripped
    assert obs.session_id == sid and obs.experiment_id == "exp-7"
    assert obs.kind is KIND
    assert spy.last_argv[-1] == WHOAMI
    assert kc.calls == 1
    conn.close()


@pytest.mark.parametrize("junk", [
    "root; rm -rf /", "a b", "", "x" * 200, "$(whoami)", "user\nroot", "-flag",
])
def test_implausible_guest_output_fails_closed(tmp_path, junk):
    """Arbitrary stdout never becomes an observation."""
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="junk")
    ex = _executor(sid, runner=SpyRunner(
        RawRunOutcome(exit_code=0, stdout=junk, stderr="")))
    with pytest.raises(InvalidGuestIdentity):
        ex.observe_identity(_op(sid))
    conn.close()


def test_identity_observation_creates_no_research_records(tmp_path):
    """Environment metadata is NOT a research Observation: no Observation row,
    no Evidence, no Finding, and no hypothesis movement."""
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="norec")
    ex = _executor(sid)
    ex.observe_identity(_op(sid))
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    conn.close()


def test_identity_observation_is_not_evidence_eligible():
    obs = GuestIdentityObservation(session_id="s1", experiment_id="x1", username="metehan")
    # It carries no research `outcome`, so the 6.19A classifier treats it as
    # "no security observation" -- it can never be graded into Evidence.
    assert not hasattr(obs, "outcome")
    assert classify_observation(obs) is ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION


def test_credential_secret_never_in_the_observation(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="sec")
    ex = _executor(sid)
    obs = ex.observe_identity(_op(sid))
    assert DUMMY not in repr(obs) and DUMMY not in str(obs)
    rows = conn.execute("SELECT details FROM audit_events").fetchall()
    assert all(DUMMY not in (r["details"] or "") for r in rows)
    conn.close()


# ===================== 11, 18-20) nothing else changed =======================

def test_lab_default_unchanged(tmp_path):
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="lab")
    runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                              scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                              budget_store=budget, resource_governor=gov)
    assert isinstance(runner._executor, LabControlledToolExecutor)
    conn.close()


def test_bin_true_behaviour_unchanged(tmp_path):
    """The F3 observe.response path still runs /bin/true through all 7 gates."""
    spy = SpyRunner(RawRunOutcome(exit_code=0, stdout="", stderr=""))
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="true")
    provider = MacOSKeychainCredentialProvider(
        adapter=FakeKeychain(), item=lab.keychain_item())
    cfg = KaliExecutionConfig(
        spec=_spec(), session_id=sid,
        preparer=GuestExecutionPreparer(VmrunCredentialBoundary(provider)),
        program_adapter=VmrunProgramAdapter(
            config=VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                                       vmx_path=VMX, vmrun_path=VMRUN), runner=spy),
        enabled=True)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid, kali_config=cfg)
    runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                              scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                              budget_store=budget, resource_governor=gov, executor=ex)
    auth = _policy().authorization()
    x = Experiment(experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
                   target_ref=IP, action_type="observe.response", idempotency_key="k1",
                   parameters={}, authorization_source=auth.authorization_source,
                   scope_version=auth.scope_version, policy_version=auth.policy_version)
    result = runner.run(x, target=Target(scheme="https", host=IP, path="/"),
                        policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome is RunOutcome.EXECUTED
    assert spy.last_argv[-1] == "/bin/true"
    obs = rs.observations().all()
    assert len(obs) == 1 and obs[0].outcome == "no_observation"
    conn.close()


def test_existing_f3_actions_unchanged():
    assert set(ALLOWED_ACTION_TYPES) == {
        "observe.response", "compare.resource_access",
        "probe.parameter", "compare.role_access", "system.network_summary"}
    with pytest.raises(UnsupportedGuestActionError):
        GuestActionMapper().to_operation("system.network_summary", session_id="s1", experiment_id="x1")
    assert resolve_program(GuestOperationKind.OBSERVE_RESPONSE).executable == "/bin/true"
    for kind in (GuestOperationKind.COMPARE_RESOURCE_ACCESS,
                 GuestOperationKind.PROBE_PARAMETER,
                 GuestOperationKind.COMPARE_ROLE_ACCESS):
        assert resolve_program(kind).executable.startswith("/opt/nova-lab/noop-")


def test_no_network_tool_was_added():
    banned = ("nmap", "curl", "wget", "ffuf", "nikto", "sqlmap", "ping", "nc",
              "ncat", "socat", "ssh", "telnet", "chromium", "firefox", "burp",
              "sh", "bash", "zsh", "python", "python3", "sudo")
    for spec in ALLOWLIST.values():
        assert spec.executable.rsplit("/", 1)[-1].lower() not in banned, spec
    # exactly one new real executable exists beyond /bin/true
    real = sorted(s.executable for s in ALLOWLIST.values()
                  if not s.executable.startswith("/opt/nova-lab/noop-"))
    assert real == ["/bin/true", WHOAMI]
