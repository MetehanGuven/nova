"""Phase 6.19A -- execution result vs. security observation semantics.

EXECUTION SUCCESS != SECURITY OBSERVATION. These tests pin that a process exiting
0 never becomes Evidence, a Finding, or hypothesis support, while a genuinely
modelled security outcome still flows through the existing pipeline untouched.

Deterministic throughout: fake Keychain, spy subprocess runner, fixture-driven
LAB executor. No VMware, no real credential, no guest execution.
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
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.execution_semantics import (
    NO_OBSERVATION_OUTCOME,
    SECURITY_OBSERVATION_OUTCOMES,
    ExecutionSemantics,
    classify_execution,
    classify_observation,
    classify_outcome,
    is_security_observation,
)
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.research.hypothesis import HypothesisStatus
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools import lab_environment as lab
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend, KaliExecutionConfig, build_executor)
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainLookupAdapter, MacOSKeychainCredentialProvider)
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
        self.calls = 0
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        return self._outcome


class _Obs:
    """Minimal stand-in carrying only the field the classifier reads."""
    def __init__(self, outcome):
        self.outcome = outcome


def _policy(host=IP):
    return ProgramPolicy(program="lab:local-kali", policy_version="p1", scope_version="s1",
                         authorization_source="lab:local-kali",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec():
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier="kali", guest_address=IP)


def _kali_config(sid, *, runner=None, keychain=None):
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


def _session(tmp_path, *, host=IP, sub="a"):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy(host).authorization(), objective="619a")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=20))
    return conn, machine, rs, sid, budget, ResourceGovernor(FakeMetricProvider(NORMAL))


def _runner(conn, machine, rs, sid, budget, gov, executor=None):
    return ExperimentRunner(conn=conn, session_id=sid, machine=machine,
                            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
                            budget_store=budget, resource_governor=gov, executor=executor)


def _experiment(sid, *, key="k1"):
    auth = _policy().authorization()
    return Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref=IP, action_type="observe.response", idempotency_key=key,
        parameters={}, authorization_source=auth.authorization_source,
        scope_version=auth.scope_version, policy_version=auth.policy_version)


def _run(runner, sid, x, *, target=None):
    return runner.run(x, target=target or Target(scheme="https", host=IP, path="/"),
                      policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])


# ===================== the classifier itself ==================================

def test_three_states_are_distinct():
    assert len(set(ExecutionSemantics)) == 3


@pytest.mark.parametrize("outcome", sorted(SECURITY_OBSERVATION_OUTCOMES))
def test_modelled_security_outcomes_are_observations(outcome):
    assert classify_outcome(outcome) is ExecutionSemantics.OBSERVATION_AVAILABLE


def test_no_observation_outcome_is_not_a_security_observation():
    assert NO_OBSERVATION_OUTCOME not in SECURITY_OBSERVATION_OUTCOMES
    assert classify_outcome(NO_OBSERVATION_OUTCOME) is \
        ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION


@pytest.mark.parametrize("junk", ["", "success", "ok", "exit_0", "True", None, 0, 1, object()])
def test_unrecognised_outcomes_never_become_observations(junk):
    assert classify_outcome(junk) is ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION


def test_missing_observation_is_execution_failure():
    assert classify_observation(None) is ExecutionSemantics.EXECUTION_FAILURE
    assert classify_execution(executed=False) is ExecutionSemantics.EXECUTION_FAILURE
    # a non-executed run is a failure even if a caller supplies an observation
    assert classify_execution(executed=False, observation=_Obs("access_differs")) is \
        ExecutionSemantics.EXECUTION_FAILURE


def test_classify_execution_full_matrix():
    assert classify_execution(executed=True, observation=_Obs("access_differs")) is \
        ExecutionSemantics.OBSERVATION_AVAILABLE
    assert classify_execution(executed=True, observation=_Obs(NO_OBSERVATION_OUTCOME)) is \
        ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION
    assert is_security_observation(_Obs("no_difference")) is True
    assert is_security_observation(_Obs(NO_OBSERVATION_OUTCOME)) is False


# ===================== Case A: exit 0, no security observation ================

def test_bin_true_exit_zero_is_success_without_observation(tmp_path):
    spy = SpyRunner(RawRunOutcome(exit_code=0, stdout="", stderr=""))
    conn, machine, rs, sid, budget, gov = _session(tmp_path)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))

    assert result.outcome is RunOutcome.EXECUTED          # execution succeeded
    obs = rs.observations().all()
    assert len(obs) == 1 and obs[0].outcome == NO_OBSERVATION_OUTCOME
    assert classify_observation(obs[0]) is \
        ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION
    assert rs.evidence().all() == []                      # no Evidence
    assert rs.findings().all() == []                      # no Finding
    conn.close()


def test_loop_stops_before_evidence_when_there_is_no_signal(tmp_path):
    """Case A through the real loop: executed, recorded, but nothing downstream."""
    spy = SpyRunner(RawRunOutcome(exit_code=0, stdout="", stderr=""))
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="loop")
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    loop = ResearchLoop(rs, runner, _policy(),
                        config=LoopConfig(max_iterations=1,
                                          vuln_classes=("PUBLIC_RESOURCE",)))
    report = loop.run(TargetSpec(program="lab:local-kali", host=IP, application="lab",
                                 endpoints=(EndpointSpec(path="/", method="GET",
                                                         behaviors=("availability",)),)))
    assert report.executed == 1
    it = report.iterations[0]
    assert it.run_outcome == RunOutcome.EXECUTED.value
    assert it.observation_id                               # execution recorded
    assert it.note == "execution_success_no_observation"
    assert it.evidence_id is None and it.finding_id is None
    assert it.critic_edge is None and it.hypothesis_status is None
    assert rs.evidence().all() == [] and rs.findings().all() == []
    # the hypothesis was not strengthened by a mere process exit
    hyp = rs.hypotheses().get(it.hypothesis_id)
    assert hyp.status is not HypothesisStatus.SUPPORTED
    conn.close()


# ===================== Case B: execution failures =============================

@pytest.mark.parametrize("outcome,label", [
    (RawRunOutcome(exit_code=1, stdout="", stderr=""), "non_zero"),
    (RawRunOutcome(exit_code=255, stdout="Error: Invalid user name or password "
                                         "for the guest OS", stderr=""), "auth_failure"),
    (RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True), "timeout"),
])
def test_execution_failures_create_no_observation(tmp_path, outcome, label):
    spy = SpyRunner(outcome)
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub=label)
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert rs.observations().all() == []
    assert rs.evidence().all() == [] and rs.findings().all() == []
    assert classify_execution(executed=False) is ExecutionSemantics.EXECUTION_FAILURE
    conn.close()


def test_gate_rejection_yields_no_execution_and_no_observation(tmp_path):
    spy, kc = SpyRunner(), FakeKeychain()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="gate")
    ex = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                        kali_config=_kali_config(sid, runner=spy, keychain=kc))
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid),
                  target=Target(scheme="https", host="evil.com", path="/"))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "scope"
    assert spy.calls == 0 and kc.calls == 0
    assert rs.observations().all() == [] and rs.evidence().all() == []
    conn.close()


# ===================== Case C: a real observation still flows =================

def test_modelled_observation_still_reaches_evidence_and_critic(tmp_path):
    """An explicitly typed security outcome (LAB fixture) keeps the existing
    Evidence/critic/synthesis pipeline exactly as it was."""
    conn, machine, rs, sid, budget, gov = _session(tmp_path, host="app.example.com",
                                                   sub="real")
    policy = _policy("app.example.com")
    x = Experiment(
        experiment_id=str(uuid.uuid4()), session_id=sid, hypothesis_id=None,
        target_ref="app.example.com", action_type="compare.resource_access",
        idempotency_key="idem-real", parameters={},
        authorization_source=policy.authorization().authorization_source,
        scope_version=policy.authorization().scope_version,
        policy_version=policy.authorization().policy_version)
    executor = LabControlledToolExecutor(conn=conn, session_id=sid,
                                         fixtures={"idem-real": "access_differs"})
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=executor)
    result = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/"),
                        policy=policy, scopes=[(BudgetScope.SESSION, sid)])
    assert result.outcome is RunOutcome.EXECUTED
    obs = rs.observations().all()[0]
    assert obs.outcome == "access_differs"
    assert classify_observation(obs) is ExecutionSemantics.OBSERVATION_AVAILABLE
    # the existing pipeline can consume it unchanged
    evidence = rs.evidence().create_from_observation(obs)
    assert evidence.evidence_id
    conn.close()


# ===================== design constraints =====================================

def test_semantics_module_has_no_provider_network_or_parsing():
    src = (_ROOT / "research" / "execution_semantics.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
    # no model/provider, no network, no subprocess, no regex/text parsing
    assert imported <= {"enum", "__future__"}, imported


def test_classifier_never_reads_stdout_stderr_or_exit_code():
    """It reads exactly one field: the typed outcome."""
    src = (_ROOT / "research" / "execution_semantics.py").read_text()
    tree = ast.parse(src)
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for banned in ("stdout", "stderr", "exit_code", "stdout_preview",
                   "stderr_preview", "returncode", "detail"):
        assert banned not in attrs
    consts = {n.value for n in ast.walk(tree)
              if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert "outcome" in consts        # the single field it consults


def test_no_second_observation_model_introduced():
    src = (_ROOT / "research" / "execution_semantics.py").read_text()
    tree = ast.parse(src)
    classes = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}
    assert classes == {"ExecutionSemantics"}      # an enum only


def test_session_isolation_unaffected(tmp_path):
    spy = SpyRunner()
    conn, machine, rs, sid, budget, gov = _session(tmp_path, sub="iso")
    from bugbounty_ai.tools.kali_executor import KaliControlledExecutor
    cfg = _kali_config("other-session", runner=spy)
    ex = KaliControlledExecutor(spec=_spec(), session_id="other-session", enabled=True,
                                preparer=cfg.preparer, program_adapter=cfg.program_adapter)
    runner = _runner(conn, machine, rs, sid, budget, gov, executor=ex)
    result = _run(runner, sid, _experiment(sid))
    assert result.outcome is RunOutcome.BLOCKED and result.gate_failed == "executor"
    assert spy.calls == 0 and rs.observations().all() == []
    conn.close()
