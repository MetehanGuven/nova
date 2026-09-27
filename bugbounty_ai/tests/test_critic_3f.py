import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.critic import CriticLinkageError, ResearchCritic
from bugbounty_ai.research.evidence import EvidenceQuality
from bugbounty_ai.research.executor import LabSimulatedExecutor
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.finding import Finding, FindingGateError, FindingStatus
from bugbounty_ai.research.graph import EdgeKind, NodeKind, ResearchGraph
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, hypothesis_id_for
from bugbounty_ai.research.observation import Observation
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


# ---- helpers ----------------------------------------------------------------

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
    rs = ResearchSession.create(conn, machine, _auth(), objective="critic")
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


def _cycle(rs, runner, sid, *, outcome="access_differs", key="c1", vuln_class="IDOR"):
    """One real gated run: hypothesis -> experiment -> observation -> evidence."""
    h = Hypothesis(hypothesis_id=hypothesis_id_for(rs.session_id, "app.example.com",
                                                   vuln_class, key),
                   session_id=rs.session_id, vuln_class=vuln_class, statement=key,
                   target_ref="app.example.com")
    rs.hypotheses().create(h)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    runner._executor = LabSimulatedExecutor(
        lab_mode=True, fixtures={x.idempotency_key: outcome})
    r = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/api/users/1"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r.outcome is RunOutcome.EXECUTED
    obs = rs.observations().get(r.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    return h, x, obs, ev


def _edges(rs, kind):
    g = rs.graph()
    h_nodes = g.nodes(NodeKind.HYPOTHESIS)
    return [] if not h_nodes else g.neighbors(h_nodes[0].node_id, kind, direction="in")


# ---- A/B/C: outcome mapping --------------------------------------------------

def test_supporting_outcome_supports_hypothesis(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    a = rs.critic().assess(obs.observation_id, ev.evidence_id)

    assert a.edge_kind == EdgeKind.SUPPORTS.value
    assert a.status_before is HypothesisStatus.PROPOSED
    assert a.status_after is HypothesisStatus.SUPPORTED     # routed via INVESTIGATING
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.SUPPORTED
    assert len(_edges(rs, EdgeKind.SUPPORTS)) == 1
    conn.close()


def test_contradicting_outcome_weakens_hypothesis(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="no_difference")
    a = rs.critic().assess(obs.observation_id, ev.evidence_id)

    assert a.edge_kind == EdgeKind.CONTRADICTS.value
    assert a.status_after is HypothesisStatus.WEAKENED       # the model's "contradicted"
    assert len(_edges(rs, EdgeKind.CONTRADICTS)) == 1
    assert _edges(rs, EdgeKind.DISPROVES) == []              # one negative is not a disproof
    conn.close()


def test_second_independent_contradiction_disproves(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="no_difference", key="c1")
    rs.critic().assess(obs.observation_id, ev.evidence_id)

    # A second experiment for the same hypothesis, also negative.
    x2 = Experiment(experiment_id="x2", session_id=sid, hypothesis_id=h.hypothesis_id,
                    target_ref="app.example.com", action_type="observe.response",
                    idempotency_key="k2")
    store = rs.experiments()
    store.create(x2)
    store.transition("x2", ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance("x2")
    store.transition("x2", ExperimentStatus.EXECUTING)
    res2 = LabSimulatedExecutor(lab_mode=True, fixtures={"k2": "no_difference"}).execute(
        store.get("x2"))
    obs2 = rs.observations().create_from_result(store.get("x2"), res2)
    ev2 = rs.evidence().create_from_observation(obs2)

    a2 = rs.critic().assess(obs2.observation_id, ev2.evidence_id)
    assert a2.status_after is HypothesisStatus.REJECTED
    assert len(_edges(rs, EdgeKind.DISPROVES)) == 1
    conn.close()


def test_known_inconclusive_outcome_changes_nothing(tmp_path):
    """C) "unknown" is valid-but-inconclusive evidence: the critic records no
    edge and moves no status. It never becomes support."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="unknown")
    assert ev.quality is EvidenceQuality.LOW                 # valid, just weak
    a = rs.critic().assess(obs.observation_id, ev.evidence_id)

    assert a.edge_kind is None and a.changed is False
    assert a.status_after is HypothesisStatus.PROPOSED
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.PROPOSED
    assert rs.graph().nodes(NodeKind.HYPOTHESIS) == []       # no edge, no node
    conn.close()


@pytest.mark.parametrize("outcome", ["weird_new_outcome", "", "access_granted_xyz"])
def test_unrecognised_outcome_is_stopped_at_the_evidence_layer(tmp_path, outcome):
    """C) Defence in depth: an outcome outside the executor vocabulary already
    makes the Evidence INVALID, so it never even reaches the critic's mapping."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome=outcome)
    assert ev.quality is EvidenceQuality.INVALID

    with pytest.raises(CriticLinkageError):
        rs.critic().assess(obs.observation_id, ev.evidence_id)
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.PROPOSED
    assert rs.graph().nodes(NodeKind.HYPOTHESIS) == []
    conn.close()


# ---- D/P: idempotency + determinism ------------------------------------------

def test_reassessing_the_same_pair_is_idempotent(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    a1 = rs.critic().assess(obs.observation_id, ev.evidence_id)
    a2 = rs.critic().assess(obs.observation_id, ev.evidence_id)

    assert a1.changed is True and a2.changed is False        # second is a no-op
    assert a2.status_after is HypothesisStatus.SUPPORTED
    assert len(_edges(rs, EdgeKind.SUPPORTS)) == 1           # no duplicate edge
    assert len([e for e in rs.audit.events(sid)
                if e.action == "research.critic.assessed"]) == 1
    conn.close()


def test_replayed_contradiction_cannot_inflate_into_a_disproof(tmp_path):
    """The disproof rule counts distinct edges, not calls."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="no_difference")
    for _ in range(5):
        rs.critic().assess(obs.observation_id, ev.evidence_id)
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.WEAKENED
    assert _edges(rs, EdgeKind.DISPROVES) == []
    conn.close()


# ---- E/F/I/J/Q: provenance and isolation -------------------------------------

def test_fake_in_memory_observation_is_rejected(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid)
    fake = Observation(observation_id="ghost", session_id=sid, experiment_id=x.experiment_id,
                       hypothesis_id=h.hypothesis_id, target_ref="app.example.com",
                       action_type="observe.response", outcome="access_differs",
                       detail="d", result_ref="r", idempotency_key="k",
                       created_at="2026-01-01T00:00:00.000000Z")
    with pytest.raises(CriticLinkageError):
        rs.critic().assess(fake.observation_id, ev.evidence_id)
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.PROPOSED
    conn.close()


def test_fake_in_memory_hypothesis_cannot_be_targeted(tmp_path):
    """J) The hypothesis is taken from the persisted observation, never from a
    caller-supplied object, and it must exist in this session."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid)
    conn.execute("DELETE FROM hypotheses WHERE hypothesis_id=?", (h.hypothesis_id,))
    conn.commit()
    with pytest.raises(CriticLinkageError):
        rs.critic().assess(obs.observation_id, ev.evidence_id)
    conn.close()


def test_cross_session_observation_is_rejected(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid)
    with pytest.raises(CriticLinkageError):
        ResearchCritic(conn, "other-session").assess(obs.observation_id, ev.evidence_id)
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.PROPOSED
    conn.close()


def test_cross_session_evidence_is_rejected(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid)
    conn.execute("UPDATE evidence SET session_id='other-session' WHERE evidence_id=?",
                 (ev.evidence_id,))
    conn.commit()
    with pytest.raises(CriticLinkageError):
        rs.critic().assess(obs.observation_id, ev.evidence_id)
    conn.close()


def test_evidence_from_another_observation_is_rejected(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h1, x1, obs1, ev1 = _cycle(rs, runner, sid, key="c1")
    h2, x2, obs2, ev2 = _cycle(rs, runner, sid, key="c2")
    with pytest.raises(CriticLinkageError):
        rs.critic().assess(obs1.observation_id, ev2.evidence_id)
    conn.close()


# ---- G/H: tampered / invalid evidence ----------------------------------------

def test_tampered_evidence_cannot_move_research_state(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    conn.execute("UPDATE evidence SET quality='HIGH', observation_id=observation_id, "
                 "experiment_id='forged' WHERE evidence_id=?", (ev.evidence_id,))
    conn.commit()
    with pytest.raises(CriticLinkageError):
        rs.critic().assess(obs.observation_id, ev.evidence_id)
    assert rs.hypotheses().get(h.hypothesis_id).status is HypothesisStatus.PROPOSED
    assert rs.graph().nodes(NodeKind.HYPOTHESIS) == []
    conn.close()


def test_invalid_quality_evidence_cannot_move_research_state(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid)
    # A real, untampered evidence whose computed quality is INVALID.
    x2 = Experiment(experiment_id="x-nt", session_id=sid, hypothesis_id=h.hypothesis_id,
                    target_ref=None, action_type="observe.response", idempotency_key="k-nt")
    store = rs.experiments()
    store.create(x2)
    store.transition("x-nt", ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance("x-nt")
    store.transition("x-nt", ExperimentStatus.EXECUTING)
    obs2 = rs.observations().create_from_result(
        store.get("x-nt"), LabSimulatedExecutor(lab_mode=True).execute(store.get("x-nt")))
    ev2 = rs.evidence().create_from_observation(obs2)
    assert ev2.quality is EvidenceQuality.INVALID

    with pytest.raises(CriticLinkageError):
        rs.critic().assess(obs2.observation_id, ev2.evidence_id)
    conn.close()


# ---- K: competing hypotheses are independent ---------------------------------

def test_result_does_not_touch_competing_hypotheses(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    made = rs.hypothesis_engine().generate_competing(
        session_id=sid, target_ref="app.example.com", behavior="odd access",
        vuln_classes=["IDOR", "ROLE_CONFUSION", "PUBLIC_RESOURCE"])
    assert len(made) == 3
    target = [m for m in made if m.vuln_class == "IDOR"][0]

    x = Experiment(experiment_id="x-comp", session_id=sid, hypothesis_id=target.hypothesis_id,
                   target_ref="app.example.com", action_type="observe.response",
                   idempotency_key="k-comp")
    store = rs.experiments()
    store.create(x)
    store.transition("x-comp", ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance("x-comp")
    store.transition("x-comp", ExperimentStatus.EXECUTING)
    res = LabSimulatedExecutor(lab_mode=True, fixtures={"k-comp": "access_differs"}).execute(
        store.get("x-comp"))
    obs = rs.observations().create_from_result(store.get("x-comp"), res)
    ev = rs.evidence().create_from_observation(obs)
    rs.critic().assess(obs.observation_id, ev.evidence_id)

    assert rs.hypotheses().get(target.hypothesis_id).status is HypothesisStatus.SUPPORTED
    for other in made:
        if other.hypothesis_id != target.hypothesis_id:
            assert rs.hypotheses().get(other.hypothesis_id).status is HypothesisStatus.PROPOSED
    conn.close()


# ---- L: model confidence is irrelevant ---------------------------------------

def test_model_confidence_cannot_change_the_verdict(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="no_difference")
    conn.execute("UPDATE hypotheses SET model_confidence=0.999 WHERE hypothesis_id=?",
                 (h.hypothesis_id,))
    conn.commit()
    a = rs.critic().assess(obs.observation_id, ev.evidence_id)
    # Maximum confidence, still weakened by the actual observation.
    assert a.status_after is HypothesisStatus.WEAKENED
    assert a.edge_kind == EdgeKind.CONTRADICTS.value
    conn.close()


# ---- M/N/O: finding gates untouched ------------------------------------------

def test_critic_cannot_confirm_a_finding(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    rs.critic().assess(obs.observation_id, ev.evidence_id)

    fs = rs.findings()
    fs.create(Finding(finding_id="f1", session_id=sid, title="t", vuln_class="IDOR",
                      target_ref="app.example.com", hypothesis_ref=h.hypothesis_id))
    for s in (FindingStatus.HYPOTHESIS, FindingStatus.POSSIBLE,
              FindingStatus.INVESTIGATING, FindingStatus.VALIDATING):
        fs.transition("f1", s)
    fs.add_evidence("f1", ev.evidence_id)
    # SUPPORTED hypothesis + real evidence is still not a confirmed finding.
    with pytest.raises(FindingGateError):
        fs.transition("f1", FindingStatus.CONFIRMED)
    assert fs.get("f1").gate.independent_reproduction is False
    assert fs.get("f1").gate.human_validated is False
    conn.close()


def test_critic_sets_no_reproduction_or_human_validation_flags(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    fs = rs.findings()
    fs.create(Finding(finding_id="f1", session_id=sid, title="t", vuln_class="IDOR",
                      target_ref="app.example.com", hypothesis_ref=h.hypothesis_id))
    rs.critic().assess(obs.observation_id, ev.evidence_id)
    gate = fs.get("f1").gate
    assert gate.independent_reproduction is False and gate.human_validated is False
    conn.close()


# ---- R: Phase 3e invariants + audit ------------------------------------------

def test_critic_creates_no_experiments_observations_or_clearances(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid)
    before_obs = len(rs.observations().all())
    before_ev = len(rs.evidence().all())
    spent = conn.execute("SELECT COUNT(*) AS n FROM gate_clearances "
                         "WHERE consumed_at IS NULL").fetchone()["n"]
    rs.critic().assess(obs.observation_id, ev.evidence_id)

    assert len(rs.observations().all()) == before_obs
    assert len(rs.evidence().all()) == before_ev
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances "
                        "WHERE consumed_at IS NULL").fetchone()["n"] == spent
    conn.close()


def test_critic_assessment_is_audited_and_chain_stays_intact(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    rs.critic().assess(obs.observation_id, ev.evidence_id)

    events = [e for e in rs.audit.events(sid) if e.action == "research.critic.assessed"]
    assert len(events) == 1
    d = events[0].details
    assert d["hypothesis_id"] == h.hypothesis_id and d["outcome"] == "access_differs"
    assert d["status_from"] == "PROPOSED" and d["status_to"] == "SUPPORTED"
    ok, bad = rs.audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_graph_edges_are_session_isolated(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    rs.critic().assess(obs.observation_id, ev.evidence_id)
    other = ResearchGraph(conn, "other-session")
    assert other.nodes(NodeKind.HYPOTHESIS) == []
    assert other.nodes(NodeKind.EVIDENCE) == []
    conn.close()


def test_rejected_hypothesis_is_not_resurrected(tmp_path):
    """REJECTED is terminal: later supporting evidence records the edge but
    cannot walk the status back."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _cycle(rs, runner, sid, outcome="access_differs")
    rs.hypotheses().set_status(h.hypothesis_id, HypothesisStatus.INVESTIGATING)
    rs.hypotheses().set_status(h.hypothesis_id, HypothesisStatus.REJECTED)

    a = rs.critic().assess(obs.observation_id, ev.evidence_id)
    assert a.status_after is HypothesisStatus.REJECTED and a.changed is False
    assert len(_edges(rs, EdgeKind.SUPPORTS)) == 1      # the fact is still recorded
    conn.close()
