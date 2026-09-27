import json
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.evidence import EvidenceQuality
from bugbounty_ai.research.executor import LabSimulatedExecutor
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.finding import (
    FindingGate,
    FindingGateError,
    FindingStatus,
    FindingStore,
    InvalidFindingTransition,
)
from bugbounty_ai.research.graph import EdgeKind, NodeKind, ResearchGraph
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, hypothesis_id_for
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.research.synthesis import FindingSynthesizer, SynthesisOutcome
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


def _setup(tmp_path, sid=None, sub="a"):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _auth(), objective="synth")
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


def _chain(rs, runner, sid, *, outcome="access_differs", key="c1", params=None):
    """A real gated chain: hypothesis -> experiment -> observation -> evidence."""
    h = Hypothesis(hypothesis_id=hypothesis_id_for(rs.session_id, "app.example.com",
                                                   "IDOR", key),
                   session_id=rs.session_id, vuln_class="IDOR", statement=key,
                   target_ref="app.example.com")
    rs.hypotheses().create(h)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth(),
                                 parameters=params or {})
    runner._executor = LabSimulatedExecutor(
        lab_mode=True, fixtures={x.idempotency_key: outcome})
    r = runner.run(x, target=Target(scheme="https", host="app.example.com", path="/a"),
                   policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r.outcome is RunOutcome.EXECUTED
    obs = rs.observations().get(r.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    return h, x, obs, ev


def _synth(rs, h, obs, ev):
    return rs.synthesizer().synthesize(
        hypothesis_id=h.hypothesis_id, observation_id=obs.observation_id,
        evidence_id=ev.evidence_id)


# ---- A/B/C/D/E: synthesis + fingerprint determinism ---------------------------

def test_valid_chain_synthesizes_a_finding(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)

    assert res.outcome is SynthesisOutcome.NEW and res.finding_id
    f = rs.findings().get(res.finding_id)
    assert f.status is FindingStatus.VALIDATING       # one step below CONFIRMED
    assert f.vuln_class == "IDOR" and f.hypothesis_ref == h.hypothesis_id
    assert f.evidence_refs == [ev.evidence_id]
    assert f.fingerprint == res.fingerprint
    assert f.gate.novelty_checked is True
    assert f.gate.independent_reproduction is False and f.gate.human_validated is False
    conn.close()


def test_second_synthesis_returns_the_existing_finding(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    first = _synth(rs, h, obs, ev)
    second = _synth(rs, h, obs, ev)

    assert first.outcome is SynthesisOutcome.NEW
    assert second.outcome is SynthesisOutcome.EXISTING
    assert second.finding_id == first.finding_id
    assert len(rs.findings().all()) == 1
    conn.close()


def test_fingerprint_is_stable_across_repeated_synthesis(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    s = rs.synthesizer()
    fps = {s.fingerprint_for(h.hypothesis_id, obs.observation_id) for _ in range(5)}
    assert len(fps) == 1
    assert _synth(rs, h, obs, ev).fingerprint == fps.pop()
    conn.close()


def test_timestamps_do_not_affect_the_fingerprint(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    before = rs.synthesizer().fingerprint_for(h.hypothesis_id, obs.observation_id)
    conn.execute("UPDATE observations SET created_at='2099-12-31T23:59:59.000000Z'")
    conn.execute("UPDATE evidence SET created_at='2099-12-31T23:59:59.000000Z'")
    conn.execute("UPDATE hypotheses SET created_at='2099-12-31T23:59:59.000000Z', "
                 "updated_at='2099-12-31T23:59:59.000000Z'")
    conn.commit()
    assert rs.synthesizer().fingerprint_for(h.hypothesis_id, obs.observation_id) == before
    conn.close()


def test_transient_ids_do_not_affect_the_fingerprint(tmp_path):
    """E) Two structurally identical chains in different sessions -- different
    observation/evidence/experiment UUIDs -- share one fingerprint."""
    conn_a, m_a, rs_a, sid_a, path_a, run_a = _setup(tmp_path, sub="a")
    h_a, x_a, obs_a, ev_a = _chain(rs_a, run_a, sid_a, key="same")
    fp_a = rs_a.synthesizer().fingerprint_for(h_a.hypothesis_id, obs_a.observation_id)
    conn_a.close()

    conn_b, m_b, rs_b, sid_b, path_b, run_b = _setup(tmp_path, sub="b")
    h_b, x_b, obs_b, ev_b = _chain(rs_b, run_b, sid_b, key="same")
    fp_b = rs_b.synthesizer().fingerprint_for(h_b.hypothesis_id, obs_b.observation_id)
    assert obs_a.observation_id != obs_b.observation_id
    assert fp_a == fp_b
    conn_b.close()


def test_model_confidence_affects_neither_fingerprint_nor_eligibility(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    fp_before = rs.synthesizer().fingerprint_for(h.hypothesis_id, obs.observation_id)
    conn.execute("UPDATE hypotheses SET model_confidence=0.999 WHERE hypothesis_id=?",
                 (h.hypothesis_id,))
    conn.commit()
    res = _synth(rs, h, obs, ev)
    assert res.fingerprint == fp_before
    assert res.outcome is SynthesisOutcome.NEW
    assert rs.findings().get(res.finding_id).status is FindingStatus.VALIDATING
    conn.close()


def test_different_target_yields_a_different_fingerprint(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    fp = rs.synthesizer().fingerprint_for(h.hypothesis_id, obs.observation_id)
    conn.execute("UPDATE observations SET target_ref='other.example.com'")
    conn.commit()
    assert rs.synthesizer().fingerprint_for(h.hypothesis_id, obs.observation_id) != fp
    conn.close()


# ---- G/H/I/J: ineligible chains ----------------------------------------------

def test_invalid_quality_evidence_is_ineligible(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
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

    res = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                      observation_id=obs2.observation_id,
                                      evidence_id=ev2.evidence_id)
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "evidence_quality_invalid" in res.reasons
    assert rs.findings().all() == []
    conn.close()


def test_tampered_evidence_is_ineligible(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    conn.execute("UPDATE evidence SET experiment_id='forged' WHERE evidence_id=?",
                 (ev.evidence_id,))
    conn.commit()
    res = _synth(rs, h, obs, ev)
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "evidence_integrity_failed" in res.reasons
    assert rs.findings().all() == []
    conn.close()


def test_fake_observation_cannot_synthesize(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                      observation_id="ghost-observation",
                                      evidence_id=ev.evidence_id)
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "observation_not_in_session" in res.reasons
    assert rs.findings().all() == []
    conn.close()


def test_fake_evidence_cannot_synthesize(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                      observation_id=obs.observation_id,
                                      evidence_id="ghost-evidence")
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "evidence_not_in_session" in res.reasons
    conn.close()


def test_evidence_from_another_observation_is_ineligible(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h1, x1, obs1, ev1 = _chain(rs, runner, sid, key="c1")
    h2, x2, obs2, ev2 = _chain(rs, runner, sid, key="c2")
    res = rs.synthesizer().synthesize(hypothesis_id=h1.hypothesis_id,
                                      observation_id=obs1.observation_id,
                                      evidence_id=ev2.evidence_id)
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "evidence_not_derived_from_observation" in res.reasons
    conn.close()


def test_rejected_hypothesis_is_ineligible(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    rs.hypotheses().set_status(h.hypothesis_id, HypothesisStatus.INVESTIGATING)
    rs.hypotheses().set_status(h.hypothesis_id, HypothesisStatus.REJECTED)
    res = _synth(rs, h, obs, ev)
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "hypothesis_status=REJECTED" in res.reasons
    conn.close()


# ---- K/L/M/R: cross-session isolation -----------------------------------------

def test_cross_session_ids_are_rejected(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    other = FindingSynthesizer(conn, "other-session")
    res = other.synthesize(hypothesis_id=h.hypothesis_id,
                           observation_id=obs.observation_id,
                           evidence_id=ev.evidence_id)
    assert res.outcome is SynthesisOutcome.INELIGIBLE
    assert "hypothesis_not_in_session" in res.reasons
    assert FindingStore(conn, "other-session").all() == []
    conn.close()


def test_identical_fingerprints_stay_isolated_across_sessions(tmp_path):
    """R) The same logical finding in two sessions is two findings, and neither
    session can see the other's."""
    conn_a, m_a, rs_a, sid_a, path_a, run_a = _setup(tmp_path, sub="a")
    h_a, x_a, obs_a, ev_a = _chain(rs_a, run_a, sid_a, key="same")
    res_a = _synth(rs_a, h_a, obs_a, ev_a)
    conn_a.close()

    conn_b, m_b, rs_b, sid_b, path_b, run_b = _setup(tmp_path, sub="b")
    h_b, x_b, obs_b, ev_b = _chain(rs_b, run_b, sid_b, key="same")
    res_b = _synth(rs_b, h_b, obs_b, ev_b)

    assert res_a.fingerprint == res_b.fingerprint      # same logical condition
    assert res_b.outcome is SynthesisOutcome.NEW       # but a separate finding
    assert rs_b.synthesizer().find_existing_by_fingerprint(res_a.fingerprint) is not None
    assert len(rs_b.findings().all()) == 1
    conn_b.close()


# ---- N/O/P: finding gates untouched -------------------------------------------

def test_synthesis_does_not_satisfy_independent_reproduction(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)
    fs = rs.findings()
    assert fs.get(res.finding_id).gate.independent_reproduction is False
    with pytest.raises(FindingGateError):
        fs.transition(res.finding_id, FindingStatus.CONFIRMED)
    # Only a HUMAN can supply the missing half.
    fs.set_gate(res.finding_id, FindingGate(novelty_checked=True,
                                            independent_reproduction=True),
                actor=Actor.HUMAN)
    fs.transition(res.finding_id, FindingStatus.CONFIRMED)
    assert fs.get(res.finding_id).status is FindingStatus.CONFIRMED
    conn.close()


def test_synthesis_cannot_produce_human_validated(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)
    fs = rs.findings()
    f = fs.get(res.finding_id)
    assert f.status is not FindingStatus.HUMAN_VALIDATED
    assert f.gate.human_validated is False
    # The state machine will not even take the shortcut from VALIDATING.
    with pytest.raises(InvalidFindingTransition):
        fs.transition(res.finding_id, FindingStatus.HUMAN_VALIDATED, actor=Actor.SYSTEM)

    # Walk the full legitimate route; SYSTEM is still refused at the last step.
    fs.set_gate(res.finding_id, FindingGate(
        novelty_checked=True, independent_reproduction=True, scope_verified=True,
        impact_demonstrated=True, evidence_sufficient=True, fp_challenged=True,
        severity_justified=True, human_validated=True), actor=Actor.HUMAN)
    fs.transition(res.finding_id, FindingStatus.CONFIRMED)
    fs.transition(res.finding_id, FindingStatus.REPORT_READY)
    with pytest.raises(FindingGateError):
        fs.transition(res.finding_id, FindingStatus.HUMAN_VALIDATED, actor=Actor.SYSTEM)
    assert fs.get(res.finding_id).status is FindingStatus.REPORT_READY
    conn.close()


def test_duplicate_synthesis_cannot_resurrect_a_rejected_finding(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)
    fs = rs.findings()
    fs.transition(res.finding_id, FindingStatus.FALSE_POSITIVE)   # terminal

    again = _synth(rs, h, obs, ev)
    assert again.outcome is SynthesisOutcome.EXISTING
    assert again.finding_id == res.finding_id
    assert fs.get(res.finding_id).status is FindingStatus.FALSE_POSITIVE  # untouched
    assert len(fs.all()) == 1
    conn.close()


def test_duplicate_synthesis_does_not_duplicate_graph_edges(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)
    for _ in range(3):
        _synth(rs, h, obs, ev)

    g = rs.graph()
    f_node = g.nodes(NodeKind.FINDING)[0]
    assert len(g.nodes(NodeKind.FINDING)) == 1
    assert len(g.neighbors(f_node.node_id, EdgeKind.DERIVED_FROM)) == 1
    assert len(g.neighbors(f_node.node_id, EdgeKind.SUPPORTS, direction="in")) == 1
    conn.close()


def test_graph_links_finding_to_its_research_chain(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    rs.critic().assess(obs.observation_id, ev.evidence_id)
    res = _synth(rs, h, obs, ev)

    g = rs.graph()
    f_node = g.nodes(NodeKind.FINDING)[0]
    h_node = [n for n in g.nodes(NodeKind.HYPOTHESIS)][0]
    e_node = [n for n in g.nodes(NodeKind.EVIDENCE)][0]
    assert g.neighbors(f_node.node_id, EdgeKind.DERIVED_FROM) == [h_node.node_id]
    assert e_node.node_id in [n for n in g.neighbors(f_node.node_id,
                                                     EdgeKind.SUPPORTS, direction="in")]
    conn.close()


# ---- S/T/U/V: no invented content, no gate bypass, clean audit ----------------

def test_no_unsupported_fields_are_invented(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    # Nothing outside the existing model: no CVSS/severity/CWE/CVE columns.
    assert not ({"cvss", "severity", "cwe", "cve", "exploitability",
                 "remediation", "confidence"} & cols)
    row = conn.execute("SELECT * FROM findings WHERE finding_id=?",
                       (res.finding_id,)).fetchone()
    assert row["fingerprint"] and row["hypothesis_ref"] == h.hypothesis_id
    conn.close()


def test_priority_ranking_cannot_bypass_the_finding_gate(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    rs.prioritizer().rank()                       # F2 signal, no authority
    res = _synth(rs, h, obs, ev)
    with pytest.raises(FindingGateError):
        rs.findings().transition(res.finding_id, FindingStatus.CONFIRMED)
    conn.close()


def test_synthesis_runs_nothing_and_bypasses_no_operational_gate(tmp_path):
    """U) Synthesis is a conclusion mechanism: it executes nothing, and an
    emergency stop still blocks every execution path."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    obs_before, ev_before = len(rs.observations().all()), len(rs.evidence().all())
    unspent = conn.execute("SELECT COUNT(*) AS n FROM gate_clearances "
                           "WHERE consumed_at IS NULL").fetchone()["n"]

    machine.emergency_stop(reason="human")
    res = _synth(rs, h, obs, ev)                  # concluding is still allowed
    assert res.outcome is SynthesisOutcome.NEW
    # ...but nothing was executed and no clearance was minted or spent.
    assert len(rs.observations().all()) == obs_before
    assert len(rs.evidence().all()) == ev_before
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances "
                        "WHERE consumed_at IS NULL").fetchone()["n"] == unspent

    h2 = Hypothesis(hypothesis_id=hypothesis_id_for(sid, "app.example.com", "IDOR", "post"),
                    session_id=sid, vuln_class="IDOR", statement="post",
                    target_ref="app.example.com")
    rs.hypotheses().create(h2)
    x2 = ExperimentPlanner().plan(h2, target_ref="app.example.com", auth=_auth())
    r2 = runner.run(x2, target=Target(scheme="https", host="app.example.com", path="/a"),
                    policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])
    assert r2.outcome is RunOutcome.BLOCKED and r2.gate_failed == "emergency"
    conn.close()


def test_audit_event_is_minimal_and_leaks_nothing(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid, params={"api_key": "LEAKME", "field": "id"})
    res = _synth(rs, h, obs, ev)

    events = [e for e in rs.audit.events(sid) if e.action == "finding.synthesized"]
    assert len(events) == 1
    payload = json.dumps(events[0].details)
    assert "LEAKME" not in payload
    assert set(events[0].details) == {"finding_id", "fingerprint", "hypothesis_id",
                                      "evidence_id", "status"}
    ok, bad = rs.audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_duplicate_synthesis_emits_no_second_audit_event(tmp_path):
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    _synth(rs, h, obs, ev)
    _synth(rs, h, obs, ev)
    assert len([e for e in rs.audit.events(sid)
                if e.action == "finding.synthesized"]) == 1
    conn.close()


def test_fingerprint_uniqueness_is_enforced_by_the_schema(tmp_path):
    """Deduplication is durable, not just an application check."""
    conn, machine, rs, sid, path, runner = _setup(tmp_path)
    h, x, obs, ev = _chain(rs, runner, sid)
    res = _synth(rs, h, obs, ev)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO findings (finding_id, session_id, title, vuln_class, status, "
            "evidence_refs, fingerprint, gate, created_at, updated_at) "
            "VALUES ('dup', ?, 't', 'IDOR', 'OBSERVED', '[]', ?, '{}', 'n', 'n')",
            (sid, res.fingerprint))
    conn.rollback()
    conn.close()
