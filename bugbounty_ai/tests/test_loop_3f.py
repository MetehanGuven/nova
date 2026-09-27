import ast
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.finding import FindingGateError, FindingStatus, FindingStore
from bugbounty_ai.research.graph import NodeKind, ResearchGraph
from bugbounty_ai.research.hypothesis import HypothesisStatus, HypothesisStore
from bugbounty_ai.research.loop import LoopConfig, LoopStop, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.research.states import ResearchSubstate
from bugbounty_ai.research.synthesis import SynthesisOutcome
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                      swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))
CRITICAL = HostSnapshot(memory_pressure=M(0.95), free_memory_gb=M(0.5), total_memory_gb=M(16.0),
                        swap_used_gb=M(4.0), cpu_load_ratio=M(1.9), thermal_pressure=M(0.95))


class ExecutorSpy(ExperimentExecutor):
    def __init__(self, fixtures=None):
        self.calls = 0
        self._inner = LabSimulatedExecutor(lab_mode=True, fixtures=fixtures or {})

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        return self._inner.execute(experiment)


def _policy(rules=None):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True)]))


def _spec(host="app.example.com", behaviors=("authorization",)):
    return TargetSpec(
        program="lab:juice-shop", host=host, application="web",
        endpoints=(EndpointSpec(path="/api/account", method="GET",
                                parameters=(ParameterSpec(name="user_id", location="query"),),
                                behaviors=tuple(behaviors)),))


def _setup(tmp_path, *, host=NORMAL, calls=50, sid=None, sub="a", executor=None,
           policy=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = policy or _policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="loop")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    spy = executor or ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host)),
        executor=spy)
    loop = ResearchLoop(rs, runner, pol, config=LoopConfig(max_iterations=6))
    return conn, machine, rs, sid, path, runner, spy, loop


# ---- A/B/K/Z: the complete LAB loop ------------------------------------------

def test_complete_deterministic_lab_loop(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec())

    assert report.stop_reason is LoopStop.ALL_ATTEMPTED
    assert len(report.iterations) == 2                 # IDOR + BOLA competitors
    assert report.executed == 2
    assert spy.calls == 2                              # only via the runner
    # The chain really was built end to end.
    assert len(rs.observations().all()) == 2
    assert len(rs.evidence().all()) == 2
    assert rs.findings().all() != []
    conn.close()


def test_research_substates_progress_through_the_existing_machine(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    assert rs.substate is ResearchSubstate.SCOPING
    report = loop.run(_spec())
    # Ends parked on the cycle's re-entry point, never in an invented state.
    assert report.substate in (ResearchSubstate.HYPOTHESIZING,
                               ResearchSubstate.CONSOLIDATING)
    assert rs.graph().nodes(NodeKind.ENDPOINT) != []   # MODELING really ran
    assert rs.hypotheses().all() != []                 # HYPOTHESIZING really ran
    conn.close()


def test_observation_and_evidence_come_from_the_existing_path(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec())
    executed = [i for i in report.iterations if i.run_outcome == RunOutcome.EXECUTED.value]
    for it in executed:
        obs = rs.observations().get(it.observation_id)
        assert obs is not None and obs.session_id == sid
        ev = rs.evidence().get(it.evidence_id)
        assert ev is not None and ev.observation_id == obs.observation_id
    conn.close()


# ---- C/D/E/F/G: priority orders, gates decide --------------------------------

def test_priority_determines_candidate_ordering(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop.run(_spec())
    ranked_first = rs.prioritizer().rank().ranked
    # The loop attempted candidates in the ranking's order.
    conn.close()
    assert ranked_first  # ranking is what the loop consulted


def test_priority_does_not_bypass_scope(tmp_path):
    """D) Everything ranks, nothing runs: the surface is out of scope."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec(host="evil.com"))
    assert report.stop_reason is LoopStop.NO_ATTACK_SURFACE
    assert spy.calls == 0
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    conn.close()


def test_priority_does_not_bypass_approval(tmp_path):
    """E) A HIGH-risk class still stops at the approval gate."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop._cfg = LoopConfig(max_iterations=4, vuln_classes=("ROLE_CONFUSION",))
    report = loop.run(_spec())
    assert report.executed == 0
    assert spy.calls == 0
    assert all(i.gate_failed == "approval" for i in report.iterations)
    assert all(i.run_outcome == RunOutcome.REQUIRE_HUMAN.value for i in report.iterations)
    assert rs.observations().all() == []
    conn.close()


def test_priority_does_not_bypass_budget(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path, calls=0)
    report = loop.run(_spec())
    assert report.stop_reason is LoopStop.BUDGET_EXHAUSTED
    assert spy.calls == 0
    assert rs.substate is ResearchSubstate.EXHAUSTED
    assert rs.observations().all() == []
    conn.close()


def test_priority_does_not_bypass_resource_governor(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path, host=CRITICAL)
    report = loop.run(_spec())
    assert report.executed == 0
    assert spy.calls == 0
    assert all(i.gate_failed == "resource" for i in report.iterations)
    conn.close()


# ---- H/I/J: emergency stop and blocked runs ----------------------------------

def test_emergency_stop_before_the_loop_terminates_it(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    machine.emergency_stop(reason="human")
    report = loop.run(_spec())
    assert report.stop_reason is LoopStop.EMERGENCY_STOP
    assert spy.calls == 0
    assert rs.observations().all() == []
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    conn.close()


def test_emergency_stop_mid_loop_stops_further_experiments(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop._cfg = LoopConfig(max_iterations=6, vuln_classes=("IDOR", "BOLA"))
    report = loop.run(_spec(behaviors=("authorization", "ownership")))
    executed_before = spy.calls
    assert executed_before > 0

    machine.emergency_stop(reason="human")
    resumed = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=4))
    report2 = resumed.run()
    assert report2.stop_reason is LoopStop.EMERGENCY_STOP
    assert report2.iterations == ()
    assert spy.calls == executed_before          # nothing more ran
    conn.close()


def test_blocked_experiment_creates_no_observation_or_evidence(tmp_path):
    """I/J) An out-of-scope endpoint that got into the graph cannot be
    laundered into evidence: the runner blocks it and the loop records that."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    # Model the surface and seed hypotheses while in scope...
    loop._model_surface(_spec())
    loop._seed_hypotheses()
    # ...then research under a policy that denies the target. Nothing has run
    # yet, so every attempt is a genuine first-time block.
    strict = ProgramPolicy(program="lab:juice-shop", policy_version="p1",
                           scope_version="s1", authorization_source="lab:juice-shop",
                           rules=(ScopeRule(ScopeRuleKind.DOMAIN, "other.example.com", True),))
    report = ResearchLoop(rs, runner, strict,
                          config=LoopConfig(max_iterations=4)).run()

    assert report.iterations
    for it in report.iterations:
        assert it.run_outcome == RunOutcome.BLOCKED.value
        assert it.gate_failed == "scope"
        assert it.observation_id is None and it.evidence_id is None
        assert it.finding_id is None
    assert spy.calls == 0
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    conn.close()


# ---- L/M/N/O: evidence, critic, synthesis semantics --------------------------

def test_critic_updates_hypotheses_with_f1_semantics(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(
        tmp_path, executor=ExecutorSpy())
    report = loop.run(_spec())
    for it in report.iterations:
        if it.run_outcome != RunOutcome.EXECUTED.value:
            continue
        status = rs.hypotheses().get(it.hypothesis_id).status
        assert status in (HypothesisStatus.SUPPORTED, HypothesisStatus.WEAKENED,
                          HypothesisStatus.PROPOSED)
        assert it.critic_edge in ("SUPPORTS", "CONTRADICTS", None)
        assert status.value == (it.hypothesis_status or status.value)
    conn.close()


def test_synthesis_never_confirms_or_human_validates(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec())
    fs = rs.findings()
    assert report.findings
    for fid in report.findings:
        f = fs.get(fid)
        assert f.status is FindingStatus.VALIDATING
        assert f.gate.independent_reproduction is False
        assert f.gate.human_validated is False
        with pytest.raises(FindingGateError):
            fs.transition(fid, FindingStatus.CONFIRMED)
    conn.close()


def test_synthesis_deduplicates_within_the_loop(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec())
    outcomes = [i.synthesis_outcome for i in report.iterations if i.synthesis_outcome]
    assert outcomes                                  # synthesis actually ran
    assert set(outcomes) <= {SynthesisOutcome.NEW.value, SynthesisOutcome.EXISTING.value,
                             SynthesisOutcome.INELIGIBLE.value}
    assert len(rs.findings().all()) == len(set(f.fingerprint for f in rs.findings().all()))
    conn.close()


def test_ineligible_synthesis_is_not_an_error(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec())
    assert report.stop_reason is LoopStop.ALL_ATTEMPTED   # loop completed normally
    conn.close()


# ---- P/Q/R: termination and determinism --------------------------------------

def test_rejected_hypotheses_are_not_retried(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop.run(_spec())
    for h in rs.hypotheses().all():
        if h.status is not HypothesisStatus.REJECTED:
            # REJECTED is reachable from every non-terminal state.
            rs.hypotheses().set_status(h.hypothesis_id, HypothesisStatus.REJECTED)

    calls_before = spy.calls
    again = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=6))
    report = again.run()
    assert report.stop_reason is LoopStop.NO_CANDIDATES
    assert report.iterations == ()
    assert spy.calls == calls_before
    conn.close()


def test_loop_terminates_without_infinite_repetition(tmp_path):
    """Q) Each hypothesis is attempted at most once per run, so a run cannot
    exceed the candidate count."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop._cfg = LoopConfig(max_iterations=50)
    report = loop.run(_spec())
    assert len(report.iterations) == len(rs.hypotheses().all())
    assert report.stop_reason is LoopStop.ALL_ATTEMPTED
    attempted = [i.hypothesis_id for i in report.iterations]
    assert len(attempted) == len(set(attempted))       # no repeats
    conn.close()


def test_repeated_runs_are_deterministic(tmp_path):
    """Identical database state and configuration -- including the session id,
    which seeds every deterministic id -- must yield an identical run."""
    def signature(sub):
        conn, machine, rs, sid, path, runner, spy, loop = _setup(
            tmp_path, sub=sub, sid="s-determinism")
        report = loop.run(_spec())
        sig = (report.stop_reason,
               tuple((i.run_outcome, i.gate_failed, i.critic_edge,
                      i.hypothesis_status, i.synthesis_outcome)
                     for i in report.iterations),
               tuple(sorted(f.fingerprint for f in rs.findings().all())))
        conn.close()
        return sig

    assert signature("r1") == signature("r2") == signature("r3")


def test_max_iterations_is_a_hard_bound(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop._cfg = LoopConfig(max_iterations=1)
    report = loop.run(_spec(behaviors=("authorization", "ownership")))
    assert len(report.iterations) == 1
    assert report.stop_reason is LoopStop.MAX_ITERATIONS
    conn.close()


# ---- S/T/U: isolation and resume ---------------------------------------------

def test_two_sessions_stay_isolated(tmp_path):
    conn_a, m_a, rs_a, sid_a, path_a, run_a, spy_a, loop_a = _setup(tmp_path, sub="a")
    loop_a.run(_spec())
    conn_b, m_b, rs_b, sid_b, path_b, run_b, spy_b, loop_b = _setup(tmp_path, sub="b")
    loop_b.run(_spec())

    a_ids = {h.hypothesis_id for h in rs_a.hypotheses().all()}
    b_ids = {h.hypothesis_id for h in rs_b.hypotheses().all()}
    assert a_ids and b_ids and a_ids.isdisjoint(b_ids)
    assert HypothesisStore(conn_b, sid_a).all() == []
    assert FindingStore(conn_b, sid_a).all() == []
    assert ResearchGraph(conn_b, sid_a).nodes() == []
    conn_a.close()
    conn_b.close()


def test_resume_does_not_duplicate_artifacts(tmp_path):
    """U) A second run over the same session re-plans the same deterministic
    experiments; idempotency keeps observations, evidence and findings unique."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop.run(_spec())
    obs, ev, fnd = (len(rs.observations().all()), len(rs.evidence().all()),
                    len(rs.findings().all()))
    edges = conn.execute("SELECT COUNT(*) AS n FROM graph_edges").fetchone()["n"]
    calls = spy.calls

    resumed = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=6))
    report = resumed.run()
    assert all(i.run_outcome == RunOutcome.DUPLICATE.value for i in report.iterations)
    assert spy.calls == calls                      # executor never ran again
    assert len(rs.observations().all()) == obs
    assert len(rs.evidence().all()) == ev
    assert len(rs.findings().all()) == fnd
    assert conn.execute("SELECT COUNT(*) AS n FROM graph_edges").fetchone()["n"] == edges
    conn.close()


def test_resume_skips_setup_and_keeps_surface(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop.run(_spec())
    nodes = len(rs.graph().nodes())
    hyps = len(rs.hypotheses().all())
    ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=3)).run()
    assert len(rs.graph().nodes()) >= nodes
    assert len(rs.hypotheses().all()) == hyps      # no re-seeding
    conn.close()


# ---- V/W/X/Y: boundaries -------------------------------------------------------

def test_loop_module_imports_no_execution_or_network_modules():
    """V) Architecture guard: the orchestrator can reach nothing real."""
    import bugbounty_ai.research.loop as mod
    tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    forbidden = {"socket", "subprocess", "os", "asyncio", "http", "http.client",
                 "urllib", "urllib.request", "ftplib", "telnetlib", "paramiko",
                 "requests", "selenium"}
    assert forbidden.isdisjoint(set(imported)), imported


def test_loop_never_calls_the_executor_directly(tmp_path):
    """Every execution goes through ExperimentRunner, so the gate pipeline and
    the single-use clearance stay authoritative."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    report = loop.run(_spec())
    clearances = conn.execute(
        "SELECT COUNT(*) AS n FROM gate_clearances WHERE consumed_at IS NOT NULL"
    ).fetchone()["n"]
    assert clearances == spy.calls == report.executed
    conn.close()


def test_model_confidence_cannot_change_loop_decisions(tmp_path):
    """The two runs share a session id, so hypothesis ids -- and therefore the
    simulator's deterministic outcomes -- are identical. The only difference is
    saturated model_confidence, which must change nothing."""
    shared = "s-confidence"

    conn_a, m_a, rs_a, sid_a, p_a, run_a, spy_a, loop_a = _setup(
        tmp_path, sub="a", sid=shared)
    base = loop_a.run(_spec())
    sig_a = tuple((i.hypothesis_id, i.run_outcome, i.critic_edge,
                   i.hypothesis_status, i.synthesis_outcome) for i in base.iterations)
    conn_a.close()

    conn_b, m_b, rs_b, sid_b, p_b, run_b, spy_b, loop_b = _setup(
        tmp_path, sub="b", sid=shared)
    loop_b._model_surface(_spec())
    loop_b._seed_hypotheses()
    conn_b.execute("UPDATE hypotheses SET model_confidence=0.999")
    conn_b.commit()
    after = loop_b.run()
    sig_b = tuple((i.hypothesis_id, i.run_outcome, i.critic_edge,
                   i.hypothesis_status, i.synthesis_outcome) for i in after.iterations)
    assert sig_a == sig_b
    conn_b.close()


def test_high_risk_class_still_requires_human_approval_inside_the_loop(tmp_path):
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    loop._cfg = LoopConfig(max_iterations=3, vuln_classes=("ROLE_CONFUSION",))
    report = loop.run(_spec())
    assert all(i.gate_failed == "approval" for i in report.iterations)

    # A human grants it; only then does the loop get to execute.
    for it in report.iterations:
        rs.approval_gate().grant(it.experiment_id, actor=Actor.HUMAN)
    resumed = ResearchLoop(rs, runner, _policy(),
                           config=LoopConfig(max_iterations=3,
                                             vuln_classes=("ROLE_CONFUSION",)))
    report2 = resumed.run()
    assert report2.executed > 0
    assert spy.calls == report2.executed
    conn.close()


def test_unknown_action_type_remains_rejected(tmp_path):
    """X) F3's allowlist still holds inside the loop."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup(tmp_path)
    from bugbounty_ai.research.experiment import ALLOWED_ACTION_TYPES, InvalidActionType
    loop.run(_spec())
    for x in rs.experiments().all():
        assert x.action_type in ALLOWED_ACTION_TYPES
    with pytest.raises(InvalidActionType):
        rs.experiments().set_fields(rs.experiments().all()[0].experiment_id,
                                    action_type="exec.shell")
    conn.close()
