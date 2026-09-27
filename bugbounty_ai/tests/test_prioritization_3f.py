import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.executor import LabSimulatedExecutor
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, hypothesis_id_for
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.prioritization import (
    DEFAULT_IMPACT,
    IMPACT_BY_CLASS,
    HypothesisPrioritizer,
    ScoreBreakdown,
)
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


def M(v):
    return MetricValue.ok(v)


def _auth():
    return AuthorizationContext(
        program="lab:juice-shop", program_version="1", scope_version="s1",
        policy_version="p1", authorization_source="lab:juice-shop")


def _policy():
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),))


def _setup(tmp_path, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _auth(), objective="rank")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(HostSnapshot(
            memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
            swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1)))),
        executor=LabSimulatedExecutor(lab_mode=True))
    return conn, machine, rs, sid, path, runner


def _hyp(rs, vuln_class="IDOR", *, key="h", competing=(), alternatives=(),
         confidence=None, status=None):
    hid = hypothesis_id_for(rs.session_id, "app.example.com", vuln_class, key)
    h = Hypothesis(hypothesis_id=hid, session_id=rs.session_id, vuln_class=vuln_class,
                   statement=key, target_ref="app.example.com",
                   competing_refs=list(competing), alternative_explanations=list(alternatives),
                   model_confidence=confidence)
    rs.hypotheses().create(h)
    if status is not None:
        for step in status:
            rs.hypotheses().set_status(hid, step)
    return rs.hypotheses().get(hid)


def _spend_experiments(rs, sid, hypothesis_id, count):
    """Persist N experiments against a hypothesis (the cost proxy)."""
    for i in range(count):
        rs.experiments().create(Experiment(
            experiment_id=f"x-{hypothesis_id[:6]}-{i}", session_id=sid,
            hypothesis_id=hypothesis_id, target_ref="app.example.com",
            action_type="observe.response", idempotency_key=f"k-{hypothesis_id[:6]}-{i}"))


# ---- A/B/C: determinism ------------------------------------------------------

def test_ranking_is_deterministic_for_the_same_state(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    for vc in ("IDOR", "ROLE_CONFUSION", "PUBLIC_RESOURCE"):
        _hyp(rs, vc, key=vc)
    orders = {rs.prioritizer().rank().order for _ in range(5)}
    assert len(orders) == 1
    conn.close()


def test_score_breakdown_is_deterministic_and_explainable(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "IDOR")
    a = rs.prioritizer().score(h)
    b = rs.prioritizer().score(h)
    assert a == b and isinstance(a, ScoreBreakdown)
    d = a.as_dict()
    assert set(d) == {"impact", "information_gain", "evidence_signal",
                      "cost", "risk", "total"}
    assert all(isinstance(v, int) for v in d.values())   # integers: no FP drift
    conn.close()


def test_equal_scores_break_ties_stably_by_identity(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    # Same class and shape => identical scores; only the id differs.
    a = _hyp(rs, "IDOR", key="alpha")
    b = _hyp(rs, "IDOR", key="beta")
    c = _hyp(rs, "IDOR", key="gamma")
    p = rs.prioritizer()
    assert p.score(a).total == p.score(b).total == p.score(c).total

    order = p.rank().order
    assert order == tuple(sorted([a.hypothesis_id, b.hypothesis_id, c.hypothesis_id]))
    for _ in range(5):
        assert rs.prioritizer().rank().order == order
    conn.close()


# ---- D/E: model confidence is irrelevant -------------------------------------

def test_model_confidence_does_not_change_ranking(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    _hyp(rs, "IDOR", key="a")
    _hyp(rs, "ROLE_CONFUSION", key="b")
    before = rs.prioritizer().rank()

    conn.execute("UPDATE hypotheses SET model_confidence=0.99 "
                 "WHERE vuln_class='PUBLIC_RESOURCE' OR vuln_class='IDOR'")
    conn.execute("UPDATE hypotheses SET model_confidence=0.01 "
                 "WHERE vuln_class='ROLE_CONFUSION'")
    conn.commit()
    after = rs.prioritizer().rank()
    assert before.order == after.order
    assert [r.score for r in before.ranked] == [r.score for r in after.ranked]
    conn.close()


def test_none_and_set_confidence_rank_identically(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "IDOR", key="a", confidence=None)
    none_score = rs.prioritizer().score(rs.hypotheses().get(h.hypothesis_id))
    conn.execute("UPDATE hypotheses SET model_confidence=0.87 WHERE hypothesis_id=?",
                 (h.hypothesis_id,))
    conn.commit()
    set_score = rs.prioritizer().score(rs.hypotheses().get(h.hypothesis_id))
    assert none_score == set_score
    conn.close()


# ---- F/G/H/I: component behaviour --------------------------------------------

def test_higher_impact_ranks_higher(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    low = _hyp(rs, "PUBLIC_RESOURCE", key="low")      # impact 1
    high = _hyp(rs, "TENANT_ISOLATION", key="high")   # impact 3
    p = rs.prioritizer()
    assert IMPACT_BY_CLASS["TENANT_ISOLATION"] > IMPACT_BY_CLASS["PUBLIC_RESOURCE"]
    assert p.score(high).impact > p.score(low).impact
    assert p.score(high).total > p.score(low).total
    conn.close()


def test_unknown_class_uses_the_documented_default_impact(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "SOME_NEW_CLASS", key="u")
    assert rs.prioritizer().score(h).impact == DEFAULT_IMPACT
    conn.close()


def test_higher_information_gain_ranks_higher(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    plain = _hyp(rs, "IDOR", key="plain")
    rich = _hyp(rs, "IDOR", key="rich",
                alternatives=("caching", "misconfig", "intended behaviour"))
    p = rs.prioritizer()
    assert p.score(rich).information_gain > p.score(plain).information_gain
    assert p.score(rich).total > p.score(plain).total
    assert p.rank().order[0] == rich.hypothesis_id
    conn.close()


def test_higher_cost_ranks_lower(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    cheap = _hyp(rs, "IDOR", key="cheap")
    spent = _hyp(rs, "IDOR", key="spent")
    _spend_experiments(rs, sid, spent.hypothesis_id, 3)
    p = rs.prioritizer()
    assert p.score(spent).cost > p.score(cheap).cost
    assert p.score(spent).total < p.score(cheap).total
    conn.close()


def test_higher_action_risk_lowers_priority_all_else_equal(tmp_path):
    """I) ROLE_CONFUSION plans a HIGH-risk action (needs human approval), so it
    is deprioritized relative to an equally-impactful class -- but only in the
    ordering, never in what is permitted."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    high_risk = _hyp(rs, "ROLE_CONFUSION", key="rc")    # impact 3, action risk HIGH
    low_risk = _hyp(rs, "TENANT_ISOLATION", key="ti")   # impact 3, action risk MEDIUM
    p = rs.prioritizer()
    assert p.score(high_risk).impact == p.score(low_risk).impact
    assert p.score(high_risk).risk > p.score(low_risk).risk
    assert p.score(high_risk).total < p.score(low_risk).total
    conn.close()


# ---- J/K: evidence and competitors -------------------------------------------

def test_evidence_signal_shifts_priority_deterministically(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "IDOR", key="ev")
    baseline = rs.prioritizer().score(rs.hypotheses().get(h.hypothesis_id))

    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    runner._executor = LabSimulatedExecutor(
        lab_mode=True, fixtures={x.idempotency_key: "access_differs"})
    r = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/a"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r.outcome is RunOutcome.EXECUTED
    obs = rs.observations().get(r.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    rs.critic().assess(obs.observation_id, ev.evidence_id)

    after = rs.prioritizer().score(rs.hypotheses().get(h.hypothesis_id))
    assert after.evidence_signal == baseline.evidence_signal + 1
    assert after.cost == baseline.cost + 1          # the experiment was spent
    conn.close()


def test_live_competitors_raise_information_gain_rejected_ones_do_not(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    made = rs.hypothesis_engine().generate_competing(
        session_id=sid, target_ref="app.example.com", behavior="odd access",
        vuln_classes=["IDOR", "BOLA", "PUBLIC_RESOURCE"])
    subject = [m for m in made if m.vuln_class == "IDOR"][0]
    p = rs.prioritizer()
    with_live = p.score(rs.hypotheses().get(subject.hypothesis_id)).information_gain

    other = [m for m in made if m.vuln_class == "BOLA"][0]
    rs.hypotheses().set_status(other.hypothesis_id, HypothesisStatus.REJECTED)
    after = rs.prioritizer().score(rs.hypotheses().get(subject.hypothesis_id)).information_gain
    assert after == with_live - 1          # a settled competitor removes uncertainty
    conn.close()


def test_high_priority_does_not_change_any_other_hypothesis(tmp_path):
    """K) Ranking is a signal, not a verdict -- it never mutates state."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    made = rs.hypothesis_engine().generate_competing(
        session_id=sid, target_ref="app.example.com", behavior="b",
        vuln_classes=["IDOR", "ROLE_CONFUSION"])
    rs.prioritizer().rank()
    for m in made:
        assert rs.hypotheses().get(m.hypothesis_id).status is HypothesisStatus.PROPOSED
    conn.close()


# ---- L/M/N: terminal state, fake objects, isolation --------------------------

def test_rejected_hypotheses_are_excluded_from_candidates(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    keep = _hyp(rs, "IDOR", key="keep")
    gone = _hyp(rs, "IDOR", key="gone",
                status=[HypothesisStatus.INVESTIGATING, HypothesisStatus.REJECTED])
    ranking = rs.prioritizer().rank()
    assert keep.hypothesis_id in ranking.order
    assert gone.hypothesis_id not in ranking.order
    assert (gone.hypothesis_id, "status=REJECTED") in ranking.excluded
    conn.close()


def test_fake_in_memory_hypothesis_is_not_ranked(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    real = _hyp(rs, "IDOR", key="real")
    ghost = Hypothesis(hypothesis_id="ghost", session_id=sid, vuln_class="TENANT_ISOLATION",
                       statement="never persisted", target_ref="app.example.com")
    ranking = rs.prioritizer().rank()          # reads the store, not the caller
    assert ranking.order == (real.hypothesis_id,)
    assert "ghost" not in ranking.order
    conn.close()


def test_cross_session_hypotheses_are_not_ranked(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    mine = _hyp(rs, "IDOR", key="mine")
    other = HypothesisPrioritizer(conn, "other-session")
    assert other.rank().order == ()
    assert rs.prioritizer().rank().order == (mine.hypothesis_id,)
    conn.close()


# ---- O/P/Q/R/S: priority grants no authority ---------------------------------

def test_top_priority_hypothesis_is_still_blocked_by_scope(tmp_path):
    """P) Ranking first does not put anything in scope."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "TENANT_ISOLATION", key="top")
    assert rs.prioritizer().rank().order[0] == h.hypothesis_id

    x = ExperimentPlanner().plan(h, target_ref="evil.com", auth=_auth())
    r = runner.run(x, target=Target(scheme="https", host="evil.com"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "scope"
    assert rs.observations().all() == []
    conn.close()


def test_top_priority_hypothesis_cannot_run_under_emergency_stop(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "TENANT_ISOLATION", key="top")
    rs.prioritizer().rank()
    machine.emergency_stop(reason="human")

    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/a"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "emergency"
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    conn.close()


def test_high_risk_hypothesis_still_requires_approval(tmp_path):
    """O) Ordering never substitutes for the approval gate."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "ROLE_CONFUSION", key="rc")
    rs.prioritizer().rank()
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    assert x.requires_approval is True
    r = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/a"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r.outcome is RunOutcome.REQUIRE_HUMAN and r.gate_failed == "approval"
    conn.close()


def test_ranking_creates_no_research_artifacts(tmp_path):
    """S) Ranking is read-only: no experiments, observations, evidence,
    findings, clearances or audit-visible state changes."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    _hyp(rs, "IDOR", key="a")
    _hyp(rs, "ROLE_CONFUSION", key="b")
    before_events = len(rs.audit.events(sid))
    rs.prioritizer().rank()

    assert rs.experiments().all() == []
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    assert len(rs.audit.events(sid)) == before_events
    conn.close()


def test_critic_semantics_are_unchanged_by_ranking(tmp_path):
    """R) F1 still owns status changes; ranking observes, never decides."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h = _hyp(rs, "IDOR", key="crit")
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    runner._executor = LabSimulatedExecutor(
        lab_mode=True, fixtures={x.idempotency_key: "no_difference"})
    r = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/a"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    obs = rs.observations().get(r.observation_id)
    ev = rs.evidence().create_from_observation(obs)

    rs.prioritizer().rank()                                   # before
    a = rs.critic().assess(obs.observation_id, ev.evidence_id)
    rs.prioritizer().rank()                                   # after
    assert a.status_after is HypothesisStatus.WEAKENED
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.WEAKENED
    conn.close()
