import json
import sqlite3
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.research.evidence import (
    Evidence,
    EvidenceLinkageError,
    EvidencePersistenceError,
    EvidenceQuality,
    EvidenceStore,
    effective_quality,
    evaluate_quality,
    evidence_id_for,
    verify_integrity,
)
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.finding import (
    Finding,
    FindingGate,
    FindingGateError,
    FindingStatus,
    FindingStore,
    InvalidEvidenceReference,
)
from bugbounty_ai.research.graph import EdgeKind, NodeKind
from bugbounty_ai.research.hypothesis import Hypothesis, hypothesis_id_for
from bugbounty_ai.research.observation import Observation, ObservationStore
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


# ---- helpers (mirrors test_observation_3e.py) --------------------------------

class ExecutorSpy(ExperimentExecutor):
    def __init__(self, inner=None):
        self.calls = 0
        self._inner = inner or LabSimulatedExecutor(lab_mode=True)

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        return self._inner.execute(experiment)


def _auth(scope_version="s1", policy_version="p1", source="lab:juice-shop"):
    return AuthorizationContext(
        program="lab:juice-shop", program_version="1", scope_version=scope_version,
        policy_version=policy_version, authorization_source=source)


def _policy(rules=None, scope_version="s1", policy_version="p1", source="lab:juice-shop"):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version=policy_version, scope_version=scope_version,
        authorization_source=source,
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True)]))


def M(v):
    return MetricValue.ok(v)


def host_normal():
    return HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                        swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))


def _setup(tmp_path, *, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _auth(), objective="find IDOR")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))
    gov = ResourceGovernor(FakeMetricProvider(host_normal()))
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget, resource_governor=gov,
        executor=spy)
    return conn, machine, rs, sid, path, budget, runner, spy


def _hypothesis(rs, vuln_class="IDOR"):
    hid = hypothesis_id_for(rs.session_id, "app.example.com", vuln_class, "stmt")
    h = Hypothesis(hypothesis_id=hid, session_id=rs.session_id, vuln_class=vuln_class,
                   statement="stmt", target_ref="app.example.com")
    rs.hypotheses().create(h)
    return h


def _target():
    return Target(scheme="https", host="app.example.com", path="/api/users/1")


def _scopes(sid):
    return [(BudgetScope.SESSION, sid)]


def _plan(rs, vuln_class="IDOR"):
    h = _hypothesis(rs, vuln_class)
    return ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())


def _run_to_observation(tmp_path, *, outcome="access_differs"):
    """Full pipeline through the real gates to a persisted Observation.

    The executor's outcome is otherwise a hash of randomized ids (session,
    hypothesis), so it's pinned via a fixture to keep quality assertions in
    dependent tests deterministic rather than flaky.
    """
    sid = f"s-{uuid.uuid4().hex[:8]}"
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path, sid=sid)
    x = _plan(rs)
    runner._executor = ExecutorSpy(
        LabSimulatedExecutor(lab_mode=True, fixtures={x.idempotency_key: outcome}))
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    obs = rs.observations().get(r.observation_id)
    return conn, rs, sid, x, obs


def _obs(session_id, experiment_id, *, hypothesis_id=None, target_ref="app.example.com",
          action_type="compare.resource_access", outcome="access_differs",
          detail="simulated", result_ref="obs-x", idempotency_key="idem-1"):
    return Observation(
        observation_id=str(uuid.uuid4()), session_id=session_id, experiment_id=experiment_id,
        hypothesis_id=hypothesis_id, target_ref=target_ref, action_type=action_type,
        outcome=outcome, detail=detail, result_ref=result_ref,
        idempotency_key=idempotency_key, created_at="2026-01-01T00:00:00.000000Z",
    )


def _executing(rs, x):
    """Persist an experiment and drive it to EXECUTING -- the state the runner
    is in when it produces a result, and the only state from which an
    Observation may be created.

    Entering EXECUTING consumes a single-use gate clearance, so this helper
    mints one explicitly: it is standing in for the runner's gate pipeline.
    """
    store = rs.experiments()
    store.create(x)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance(x.experiment_id)
    store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    return store.get(x.experiment_id)


# ---- 1. Observation -> Evidence success --------------------------------------

def test_observation_to_evidence_success(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.observation_id == obs.observation_id
    assert ev.experiment_id == x.experiment_id
    assert ev.session_id == sid
    conn.close()


# ---- 2. persistence -----------------------------------------------------------

def test_evidence_persists_across_connections(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    path = str(tmp_path / "bb.db")
    conn.close()

    conn2 = db.connect(path)
    store2 = EvidenceStore(conn2, sid)
    fetched = store2.get(ev.evidence_id)
    assert fetched is not None
    assert fetched.evidence_id == ev.evidence_id
    assert fetched.integrity_hash == ev.integrity_hash
    conn2.close()


# ---- 3/4/5. schema migration ----------------------------------------------------

def test_fresh_db_schema_v8(tmp_path):
    path = str(tmp_path / "fresh.db")
    conn = db.connect(path)
    row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    tbl = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='evidence'"
    ).fetchone()
    assert tbl is not None
    conn.close()


def test_schema_v7_to_v8_migration(tmp_path):
    # Build a DB shaped like a pre-evidence (schema v7) database: everything
    # except the evidence table, with schema_meta recording version 7.
    path = str(tmp_path / "v7.db")
    raw = sqlite3.connect(path)
    old_schema = db._SCHEMA.split("-- Phase 3e: evidence.")[0]
    raw.executescript(old_schema)
    raw.execute("INSERT INTO schema_meta(key, value) VALUES ('schema_version', '7')")
    raw.commit()
    tbl = raw.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='evidence'"
    ).fetchone()
    assert tbl is None  # precondition: v7 db has no evidence table
    obs_tbl = raw.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='observations'"
    ).fetchone()
    assert obs_tbl is not None  # precondition: v7 db DOES have observations
    raw.close()

    conn = db.connect(path)
    tbl = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='evidence'"
    ).fetchone()
    assert tbl is not None
    row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    conn.close()


def test_migration_rerun_is_idempotent(tmp_path):
    path = str(tmp_path / "rerun.db")
    conn1 = db.connect(path)
    conn1.close()
    conn2 = db.connect(path)  # re-run migration path against the same file
    count = conn2.execute(
        "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='evidence'"
    ).fetchone()
    assert count["n"] == 1
    row = conn2.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    conn2.close()


# ---- 6/23. session isolation / cross-session rejection --------------------------

def test_evidence_session_isolation(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    other = EvidenceStore(conn, "other-session")
    assert other.get(ev.evidence_id) is None
    assert other.by_observation(obs.observation_id) == []
    conn.close()


def test_cross_session_observation_rejected(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    other_store = EvidenceStore(conn, "other-session")
    with pytest.raises(EvidenceLinkageError):
        other_store.create_from_observation(obs)
    conn.close()


# ---- 7. observation/session linkage ----------------------------------------------

def test_evidence_carries_correct_session_and_observation_linkage(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.session_id == obs.session_id == sid
    assert ev.observation_id == obs.observation_id
    conn.close()


# ---- 8. experiment/observation linkage -------------------------------------------

def test_mismatched_experiment_is_rejected(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    other_experiment = Experiment(
        experiment_id="not-" + x.experiment_id, session_id=sid, hypothesis_id=None,
        target_ref="app.example.com", action_type="probe.parameter",
        idempotency_key="other-idem",
    )
    with pytest.raises(EvidenceLinkageError):
        rs.evidence().create_from_observation(obs, experiment=other_experiment)
    conn.close()


# ---- 9/10. deterministic integrity hash + verification ---------------------------

def test_deterministic_integrity_hash(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert verify_integrity(ev) is True
    # Recomputing from the very same fields must reproduce the same hash.
    ev2 = rs.evidence().get(ev.evidence_id)
    assert ev2.integrity_hash == ev.integrity_hash


# ---- 11. tampered evidence -> INVALID --------------------------------------------

def test_tampered_evidence_is_invalid(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert effective_quality(ev) == ev.quality  # untampered: trusted as-is

    # Directly mutate the persisted row (simulated tampering), bypassing the
    # store. Pick a value guaranteed to differ from the real computed quality.
    tampered_value = "LOW" if ev.quality is not EvidenceQuality.LOW else "HIGH"
    conn.execute("UPDATE evidence SET quality=? WHERE evidence_id=?",
                (tampered_value, ev.evidence_id))
    conn.commit()
    tampered = rs.evidence().get(ev.evidence_id)
    assert verify_integrity(tampered) is False
    assert effective_quality(tampered) == EvidenceQuality.INVALID
    conn.close()


# ---- 12/13. no model_confidence; confidence cannot affect quality ---------------

def test_no_model_confidence_field(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert not hasattr(ev, "model_confidence")
    assert "model_confidence" not in ev.__dataclass_fields__  # type: ignore[attr-defined]
    conn.close()


def test_model_confidence_does_not_affect_quality(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    # Attach a very high model_confidence to the hypothesis linked to the observation.
    conn.execute(
        "UPDATE hypotheses SET model_confidence=0.99 WHERE hypothesis_id=?",
        (h.hypothesis_id,),
    )
    conn.commit()

    obs_high_conf = _obs(sid, "exp-1", hypothesis_id=h.hypothesis_id, outcome="access_differs")
    obs_no_conf = _obs(sid, "exp-1", hypothesis_id=None, outcome="access_differs",
                       idempotency_key="idem-2")

    q_with_conf, _ = evaluate_quality(obs_high_conf)
    q_without_conf, _ = evaluate_quality(obs_no_conf)
    # Quality differs only because of hypothesis LINKAGE (HIGH vs MEDIUM),
    # never because of the confidence VALUE -- evaluate_quality never reads it.
    assert q_with_conf == EvidenceQuality.HIGH
    assert q_without_conf == EvidenceQuality.MEDIUM
    conn.close()


# ---- 14/15/16. LOW / MEDIUM / HIGH quality --------------------------------------

@pytest.mark.parametrize("outcome", ["no_difference", "access_denied", "response_received"])
def test_low_quality_no_differential_outcome(outcome):
    obs = _obs("s1", "e1", hypothesis_id="h1", outcome=outcome)
    quality, reasons = evaluate_quality(obs)
    assert quality is EvidenceQuality.LOW
    assert reasons == ["no_differential_outcome"]


def test_medium_quality_differential_without_hypothesis(tmp_path):
    obs = _obs("s1", "e1", hypothesis_id=None, outcome="access_differs")
    quality, reasons = evaluate_quality(obs)
    assert quality is EvidenceQuality.MEDIUM
    assert "no_hypothesis_link" in reasons


def test_high_quality_differential_with_hypothesis(tmp_path):
    obs = _obs("s1", "e1", hypothesis_id="h1", outcome="access_differs")
    quality, reasons = evaluate_quality(obs)
    assert quality is EvidenceQuality.HIGH
    assert "linked_to_hypothesis" in reasons


def test_invalid_quality_missing_core_linkage(tmp_path):
    obs = _obs("s1", "e1", target_ref=None)
    quality, reasons = evaluate_quality(obs)
    assert quality is EvidenceQuality.INVALID
    assert "missing_core_linkage" in reasons


# ---- 17. reproducibility metadata ------------------------------------------------

def test_reproducibility_metadata_contents(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs, experiment=rs.experiments().get(x.experiment_id))
    repro = ev.reproducibility
    assert repro["action_type"] == obs.action_type
    assert repro["target_ref"] == obs.target_ref
    assert repro["result_ref"] == obs.result_ref
    assert repro["executor"] == "LabSimulatedExecutor"
    assert repro["idempotency_key"] == obs.idempotency_key
    assert "parameters" in repro
    conn.close()


# ---- 18. secret redaction ---------------------------------------------------------

def test_secret_redaction_in_reproducibility(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth(),
                                 parameters={"api_key": "LEAKME", "field": "id"})
    x = _executing(rs, x)
    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    obs = rs.observations().create_from_result(x, result)
    ev = rs.evidence().create_from_observation(obs, experiment=x)
    assert ev.reproducibility["parameters"]["api_key"] == "***REDACTED***"
    assert ev.reproducibility["parameters"]["field"] == "id"
    conn.close()


# ---- 19. graph Observation -> Evidence linkage -----------------------------------

def test_graph_observation_to_evidence_linkage(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    graph = rs.graph()
    ev_nodes = graph.nodes(NodeKind.EVIDENCE)
    obs_nodes = graph.nodes(NodeKind.OBSERVATION)
    assert len(ev_nodes) == 1
    assert len(obs_nodes) == 1
    assert ev_nodes[0].natural_key == ev.evidence_id
    neighbors = graph.neighbors(ev_nodes[0].node_id, EdgeKind.DERIVED_FROM)
    assert neighbors == [obs_nodes[0].node_id]
    conn.close()


# ---- 20/21. idempotency + collision ----------------------------------------------

def test_idempotent_create_from_same_observation(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store = rs.evidence()
    e1 = store.create_from_observation(obs)
    e2 = store.create_from_observation(obs)
    assert e1.evidence_id == e2.evidence_id
    assert len(store.by_observation(obs.observation_id)) == 1
    conn.close()


def test_idempotency_key_bound_to_other_observation_raises_domain_error(tmp_path):
    """The evidence table's UNIQUE (session_id, idempotency_key) means two
    persisted observations in one session can never share a key, so this guard
    defends against a pre-existing/corrupt evidence row instead: seed one bound
    to a different observation_id, then attempt a legitimate create."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    conn.execute(
        """INSERT INTO evidence
           (evidence_id, session_id, experiment_id, observation_id, evidence_type,
            quality, quality_reasons, reproducibility, integrity_hash,
            idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("seeded-evidence", sid, x.experiment_id, "some-other-observation-id",
         "experiment_observation", "LOW", "[]", "{}", "deadbeef",
         obs.idempotency_key, "2026-01-01T00:00:00.000000Z"),
    )
    conn.commit()

    with pytest.raises(EvidenceLinkageError):
        rs.evidence().create_from_observation(obs)
    assert rs.evidence().by_observation(obs.observation_id) == []
    conn.close()


# ---- 22/24. invalid / malformed observation --------------------------------------

def test_persisted_observation_missing_target_yields_invalid_quality_not_crash(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    # A REAL (persisted) observation whose experiment carried no target_ref.
    x2 = Experiment(
        experiment_id="exp-no-target", session_id=sid, hypothesis_id=None,
        target_ref=None, action_type="observe.response", idempotency_key="idem-no-target",
    )
    x2 = _executing(rs, x2)
    result = LabSimulatedExecutor(lab_mode=True).execute(x2)
    obs2 = rs.observations().create_from_result(x2, result)

    ev = rs.evidence().create_from_observation(obs2)
    assert ev.quality is EvidenceQuality.INVALID
    conn.close()


# ---- FIX 1: fabricated (non-persisted) observation must be refused ---------------

def test_fabricated_observation_cannot_produce_evidence(tmp_path):
    """A structurally valid, HIGH-shaped Observation that was never persisted
    (e.g. invented for an experiment whose gates BLOCKED it) must not yield
    Evidence -- the store re-reads the authoritative row instead of trusting
    the caller's object."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    fabricated = _obs(sid, x.experiment_id, hypothesis_id="h-fake",
                      outcome="access_differs", idempotency_key="fabricated-key")
    assert evaluate_quality(fabricated)[0] is EvidenceQuality.HIGH  # shape says HIGH...

    with pytest.raises(EvidenceLinkageError):  # ...but it is not persisted
        rs.evidence().create_from_observation(fabricated)
    assert rs.evidence().by_observation(fabricated.observation_id) == []
    assert rs.evidence().by_idempotency_key("fabricated-key") is None
    conn.close()


def test_fabricated_observation_for_blocked_experiment_cannot_produce_evidence(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=Target(scheme="https", host="evil.com"),
                   policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and spy.calls == 0

    fabricated = _obs(sid, x.experiment_id, hypothesis_id=x.hypothesis_id,
                      outcome="access_differs", idempotency_key=x.idempotency_key)
    with pytest.raises(EvidenceLinkageError):
        rs.evidence().create_from_observation(fabricated)
    assert rs.evidence().all() == []
    conn.close()


# ---- FIX 2: unrecognised outcome fails closed --------------------------------------

@pytest.mark.parametrize("bad_outcome", ["access_granted_xyz", "something_happened",
                                          "ACCESS_DIFFERS", "", "vulnerable"])
def test_unrecognized_outcome_fails_closed(bad_outcome):
    obs = _obs("s1", "e1", hypothesis_id="h1", outcome=bad_outcome)
    quality, reasons = evaluate_quality(obs)
    assert quality is EvidenceQuality.INVALID
    assert reasons == ["unrecognized_outcome"]


def test_known_outcomes_keep_their_existing_quality():
    # Regression guard: the allowlist change must not alter known vocabulary.
    assert evaluate_quality(_obs("s", "e", hypothesis_id="h",
                                 outcome="access_differs"))[0] is EvidenceQuality.HIGH
    assert evaluate_quality(_obs("s", "e", hypothesis_id=None,
                                 outcome="access_differs"))[0] is EvidenceQuality.MEDIUM
    assert evaluate_quality(_obs("s", "e", hypothesis_id="h",
                                 outcome="no_difference"))[0] is EvidenceQuality.LOW
    assert evaluate_quality(_obs("s", "e", hypothesis_id="h",
                                 outcome="unknown"))[0] is EvidenceQuality.LOW


# ---- FIX 3: conflicting evidence_type must not return the wrong row -----------------

def test_conflicting_evidence_type_raises_instead_of_returning_wrong_type(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store = rs.evidence()
    first = store.create_from_observation(obs, evidence_type="experiment_observation")

    with pytest.raises(EvidenceLinkageError):
        store.create_from_observation(obs, evidence_type="different_type")

    # The stored row is untouched and still carries its original type.
    assert store.get(first.evidence_id).evidence_type == "experiment_observation"
    assert len(store.by_observation(obs.observation_id)) == 1
    conn.close()


def test_same_evidence_type_still_idempotent(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store = rs.evidence()
    a = store.create_from_observation(obs, evidence_type="experiment_observation")
    b = store.create_from_observation(obs, evidence_type="experiment_observation")
    assert a == b
    assert len(store.by_observation(obs.observation_id)) == 1
    conn.close()


# ---- FIX 4: schema version guard -----------------------------------------------------

def test_newer_schema_version_is_refused(tmp_path):
    path = str(tmp_path / "newer.db")
    db.connect(path).close()
    raw = sqlite3.connect(path)
    raw.execute("UPDATE schema_meta SET value=? WHERE key='schema_version'",
                (str(db.SCHEMA_VERSION + 1),))
    raw.commit()
    raw.close()

    with pytest.raises(db.SchemaVersionError):
        db.connect(path)

    # Fail-closed: the newer version stamp must NOT have been downgraded.
    raw2 = sqlite3.connect(path)
    value = raw2.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
    assert value == str(db.SCHEMA_VERSION + 1)
    raw2.close()


def test_current_schema_version_opens_normally(tmp_path):
    path = str(tmp_path / "current.db")
    db.connect(path).close()
    conn = db.connect(path)  # equal version: no error, no change
    row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    conn.close()


def test_older_schema_version_migrates_forward(tmp_path):
    path = str(tmp_path / "older.db")
    db.connect(path).close()
    raw = sqlite3.connect(path)
    raw.execute("UPDATE schema_meta SET value='1' WHERE key='schema_version'")
    raw.commit()
    raw.close()

    conn = db.connect(path)  # older version: migrates forward
    row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    conn.close()


def test_evidence_id_for_is_pure_and_deterministic():
    a = evidence_id_for("s1", "o1", "k1")
    b = evidence_id_for("s1", "o1", "k1")
    c = evidence_id_for("s1", "o1", "k2")
    assert a == b
    assert a != c


# ---- 25. Evidence alone does not confirm a Finding --------------------------------

def test_evidence_alone_does_not_confirm_finding(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.quality is EvidenceQuality.HIGH  # strong evidence, still not enough alone

    finding_store = rs.findings()
    finding = Finding(finding_id=str(uuid.uuid4()), session_id=sid, title="t",
                      vuln_class="IDOR", target_ref="app.example.com",
                      hypothesis_ref=None)
    finding_store.create(finding)
    finding_store.transition(finding.finding_id, FindingStatus.HYPOTHESIS)
    finding_store.transition(finding.finding_id, FindingStatus.POSSIBLE)
    finding_store.transition(finding.finding_id, FindingStatus.INVESTIGATING)
    finding_store.transition(finding.finding_id, FindingStatus.VALIDATING)
    finding_store.add_evidence(finding.finding_id, ev.evidence_id)

    # No independent_reproduction flag set -> CONFIRMED must still be refused,
    # no matter how high the Evidence quality is. FindingGate is untouched.
    with pytest.raises(FindingGateError):
        finding_store.transition(finding.finding_id, FindingStatus.CONFIRMED)
    conn.close()


# ---- Evidence -> Finding reference hardening ---------------------------------------

def _finding_at_validating(rs, sid, *, title="t"):
    """A finding walked to VALIDATING, i.e. one step below CONFIRMED."""
    store = rs.findings()
    f = Finding(finding_id=f"find-{uuid.uuid4().hex[:8]}", session_id=sid, title=title,
                vuln_class="IDOR", target_ref="app.example.com", hypothesis_ref=None)
    store.create(f)
    for s in (FindingStatus.HYPOTHESIS, FindingStatus.POSSIBLE,
              FindingStatus.INVESTIGATING, FindingStatus.VALIDATING):
        store.transition(f.finding_id, s)
    return store, f.finding_id


def _evidence_with_quality(rs, quality, key):
    """Build a real, persisted Evidence whose deterministic quality is `quality`."""
    outcome = "access_differs" if quality is not EvidenceQuality.LOW else "no_difference"
    hypothesis_id = "h-linked" if quality is EvidenceQuality.HIGH else None
    x = Experiment(
        experiment_id=f"exp-{key}", session_id=rs.session_id, hypothesis_id=hypothesis_id,
        target_ref="app.example.com", action_type="observe.response", idempotency_key=key,
    )
    x = _executing(rs, x)
    result = LabSimulatedExecutor(lab_mode=True, fixtures={key: outcome}).execute(x)
    obs = rs.observations().create_from_result(x, result)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.quality is quality
    return ev


def test_real_evidence_is_accepted_by_finding(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    assert store.get(fid).evidence_refs == [ev.evidence_id]
    conn.close()


def test_nonexistent_evidence_id_is_rejected(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    with pytest.raises(InvalidEvidenceReference):
        store.add_evidence(fid, "totally-made-up-evidence-id")
    assert store.get(fid).evidence_refs == []
    conn.close()


def test_cross_session_evidence_is_rejected_by_finding(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    # A finding store bound to a DIFFERENT session must not accept this evidence.
    other_findings = FindingStore(conn, "other-session")
    other = Finding(finding_id="find-other", session_id="other-session", title="t",
                    vuln_class="IDOR", target_ref="app.example.com", hypothesis_ref=None)
    other_findings.create(other)
    with pytest.raises(InvalidEvidenceReference):
        other_findings.add_evidence(other.finding_id, ev.evidence_id)
    assert other_findings.get(other.finding_id).evidence_refs == []
    conn.close()


def test_tampered_evidence_is_rejected_by_finding(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    # Tamper with the persisted row so integrity verification fails.
    conn.execute("UPDATE evidence SET quality='HIGH', experiment_id='forged' "
                 "WHERE evidence_id=?", (ev.evidence_id,))
    conn.commit()
    with pytest.raises(InvalidEvidenceReference):
        store.add_evidence(fid, ev.evidence_id)
    assert store.get(fid).evidence_refs == []
    conn.close()


def test_invalid_quality_evidence_is_rejected_by_finding(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    # A real, untampered Evidence whose computed quality is INVALID.
    x2 = Experiment(experiment_id="exp-no-target", session_id=sid, hypothesis_id=None,
                    target_ref=None, action_type="observe.response",
                    idempotency_key="idem-invalid")
    x2 = _executing(rs, x2)
    obs2 = rs.observations().create_from_result(
        x2, LabSimulatedExecutor(lab_mode=True).execute(x2))
    ev = rs.evidence().create_from_observation(obs2)
    assert ev.quality is EvidenceQuality.INVALID
    assert verify_integrity(ev) is True  # untampered -- rejected purely on quality

    store, fid = _finding_at_validating(rs, sid)
    with pytest.raises(InvalidEvidenceReference):
        store.add_evidence(fid, ev.evidence_id)
    assert store.get(fid).evidence_refs == []
    conn.close()


@pytest.mark.parametrize("quality", [EvidenceQuality.LOW, EvidenceQuality.MEDIUM,
                                      EvidenceQuality.HIGH])
def test_low_medium_high_evidence_all_accepted(tmp_path, quality):
    """Quality thresholds are NOT part of the gate contract: LOW/MEDIUM/HIGH
    are all valid references. Only INVALID is refused."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = _evidence_with_quality(rs, quality, key=f"key-{quality.value}")
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    assert store.get(fid).evidence_refs == [ev.evidence_id]
    conn.close()


def test_fake_evidence_plus_independent_reproduction_cannot_confirm(tmp_path):
    """The core hole this hardening closes: a fabricated evidence id must not
    be able to satisfy the CONFIRMED gate's evidence requirement."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)

    with pytest.raises(InvalidEvidenceReference):
        store.add_evidence(fid, "fabricated-evidence-id")
    # evidence_refs stayed empty -> CONFIRMED still blocked by the existing gate.
    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.VALIDATING
    conn.close()


def test_real_evidence_plus_independent_reproduction_still_confirms(tmp_path):
    """Regression guard: hardening must not break the legitimate path."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.CONFIRMED
    conn.close()


def test_valid_evidence_alone_does_not_confirm(tmp_path):
    """Evidence is necessary but not sufficient: without independent
    reproduction, even HIGH-quality real evidence cannot confirm."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    assert ev.quality is EvidenceQuality.HIGH
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    conn.close()


def test_model_confidence_cannot_change_confirmation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    conn.execute("UPDATE hypotheses SET model_confidence=0.999 WHERE hypothesis_id=?",
                 (h.hypothesis_id,))
    conn.commit()

    store, fid = _finding_at_validating(rs, sid)
    # Maximum model confidence, no evidence, no reproduction -> still blocked.
    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    with pytest.raises(InvalidEvidenceReference):
        store.add_evidence(fid, "confident-but-fake")
    assert store.get(fid).status is FindingStatus.VALIDATING
    conn.close()


def test_duplicate_evidence_reference_is_idempotent(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    store.add_evidence(fid, ev.evidence_id)
    store.add_evidence(fid, ev.evidence_id)
    assert store.get(fid).evidence_refs == [ev.evidence_id]
    conn.close()


def test_finding_session_isolation_preserved(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    other = FindingStore(conn, "other-session")
    assert other.get(fid) is None
    conn.close()


# ---- M1: evidence is re-validated at CONFIRMED time (TOCTOU) -----------------------

def _force_evidence_refs(conn, sid, finding_id, refs):
    """Write evidence_refs directly, simulating a corrupted findings row or a
    path that bypassed add_evidence(). The CONFIRMED gate must not trust them."""
    conn.execute("UPDATE findings SET evidence_refs=? WHERE finding_id=? AND session_id=?",
                 (json.dumps(refs), finding_id, sid))
    conn.commit()


def _ready_to_confirm(rs, sid, ev_id=None):
    """A finding at VALIDATING with independent_reproduction asserted."""
    store, fid = _finding_at_validating(rs, sid)
    if ev_id is not None:
        store.add_evidence(fid, ev_id)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    return store, fid


def test_confirm_succeeds_with_valid_evidence(tmp_path):
    """A) The legitimate path is unchanged."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _ready_to_confirm(rs, sid, ev.evidence_id)
    store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.CONFIRMED
    conn.close()


def test_confirm_rejected_when_evidence_tampered_after_add(tmp_path):
    """B/C) The exact TOCTOU window: valid at add time, tampered before confirm."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _ready_to_confirm(rs, sid, ev.evidence_id)

    conn.execute("UPDATE evidence SET quality='HIGH', observation_id='forged' "
                 "WHERE evidence_id=?", (ev.evidence_id,))
    conn.commit()
    tampered = rs.evidence().get(ev.evidence_id)
    assert verify_integrity(tampered) is False
    assert effective_quality(tampered) is EvidenceQuality.INVALID

    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.VALIDATING   # state preserved
    conn.close()


def test_confirm_rejected_for_fake_evidence_ref(tmp_path):
    """D) A ref that resolves to nothing cannot satisfy the gate by count alone."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _ready_to_confirm(rs, sid)
    _force_evidence_refs(conn, sid, fid, ["TOTALLY-FAKE-EVIDENCE-ID"])
    assert len(store.get(fid).evidence_refs) == 1               # count is satisfied...
    with pytest.raises(FindingGateError):                        # ...but resolution is not
        store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.VALIDATING
    conn.close()


def test_confirm_rejected_for_cross_session_evidence_ref(tmp_path):
    """E) Another session's evidence cannot confirm this session's finding."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)     # belongs to `sid`

    other_findings = FindingStore(conn, "other-session")
    other = Finding(finding_id="find-other", session_id="other-session", title="t",
                    vuln_class="IDOR", target_ref="app.example.com", hypothesis_ref=None)
    other_findings.create(other)
    for s in (FindingStatus.HYPOTHESIS, FindingStatus.POSSIBLE,
              FindingStatus.INVESTIGATING, FindingStatus.VALIDATING):
        other_findings.transition(other.finding_id, s)
    other_findings.set_gate(other.finding_id, FindingGate(independent_reproduction=True),
                            actor=Actor.HUMAN)
    _force_evidence_refs(conn, "other-session", other.finding_id, [ev.evidence_id])

    with pytest.raises(FindingGateError):
        other_findings.transition(other.finding_id, FindingStatus.CONFIRMED)
    assert other_findings.get(other.finding_id).status is FindingStatus.VALIDATING
    conn.close()


def test_confirm_succeeds_when_one_of_several_evidence_is_still_valid(tmp_path):
    """F) The invariant is 'at least one valid', not 'all valid'."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev_bad = rs.evidence().create_from_observation(obs)
    ev_good = _evidence_with_quality(rs, EvidenceQuality.LOW, key="k-low")

    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev_bad.evidence_id)
    store.add_evidence(fid, ev_good.evidence_id)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)

    conn.execute("UPDATE evidence SET observation_id='forged' WHERE evidence_id=?",
                 (ev_bad.evidence_id,))
    conn.commit()
    assert verify_integrity(rs.evidence().get(ev_bad.evidence_id)) is False

    store.transition(fid, FindingStatus.CONFIRMED)   # the LOW one still holds up
    assert store.get(fid).status is FindingStatus.CONFIRMED
    conn.close()


def test_confirm_still_requires_independent_reproduction(tmp_path):
    """G) Re-validation is additive; the reproduction gate is untouched."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)          # valid evidence, no reproduction
    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.VALIDATING
    conn.close()


def test_m1_toctou_probe_no_longer_reaches_confirmed(tmp_path):
    """H) The original M1 probe: add valid evidence, tamper the row, confirm."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)

    conn.execute("UPDATE evidence SET quality='HIGH', observation_id='forged' "
                 "WHERE evidence_id=?", (ev.evidence_id,))
    conn.commit()

    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.VALIDATING
    conn.close()


# ---- independent_reproduction provenance -------------------------------------------

def test_human_can_assert_independent_reproduction(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    assert store.get(fid).gate.independent_reproduction is True
    conn.close()


@pytest.mark.parametrize("actor", [Actor.SYSTEM, Actor.MODEL, Actor.TOOL])
def test_non_human_cannot_assert_independent_reproduction(tmp_path, actor):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    with pytest.raises(FindingGateError):
        store.set_gate(fid, FindingGate(independent_reproduction=True), actor=actor)
    # Value unchanged after the refused attempt.
    assert store.get(fid).gate.independent_reproduction is False
    conn.close()


def test_default_actor_cannot_assert_independent_reproduction(tmp_path):
    """The default actor is SYSTEM, so an unqualified call must fail closed."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    with pytest.raises(FindingGateError):
        store.set_gate(fid, FindingGate(independent_reproduction=True))
    assert store.get(fid).gate.independent_reproduction is False
    conn.close()


def test_non_privileged_flags_still_settable_by_system(tmp_path):
    """False independent_reproduction keeps its old, unprivileged behaviour."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    store.set_gate(fid, FindingGate(scope_verified=True, impact_demonstrated=True))
    gate = store.get(fid).gate
    assert gate.scope_verified is True and gate.impact_demonstrated is True
    assert gate.independent_reproduction is False
    conn.close()


def test_system_can_lower_but_not_re_raise_independent_reproduction(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    # Lowering is a de-escalation: unprivileged.
    store.set_gate(fid, FindingGate(independent_reproduction=False), actor=Actor.SYSTEM)
    assert store.get(fid).gate.independent_reproduction is False
    # Re-raising it again requires a HUMAN.
    with pytest.raises(FindingGateError):
        store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.SYSTEM)
    conn.close()


def test_independent_reproduction_change_is_audited(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)

    events = [e for e in rs.audit.events(sid)
              if e.action == "finding.independent_reproduction"]
    assert len(events) == 1
    assert events[0].actor == Actor.HUMAN.value
    assert events[0].details["finding_id"] == fid
    assert events[0].details["independent_reproduction"] is True
    # The existing hash chain stays intact.
    ok, bad = rs.audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_refused_assertion_writes_no_audit_event(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    with pytest.raises(FindingGateError):
        store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.SYSTEM)
    assert [e for e in rs.audit.events(sid)
            if e.action == "finding.independent_reproduction"] == []
    conn.close()


def test_cross_session_set_gate_fails_closed(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    other = FindingStore(conn, "other-session")
    # Even as HUMAN, another session's finding is not reachable.
    with pytest.raises(KeyError):
        other.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    assert store.get(fid).gate.independent_reproduction is False
    conn.close()


def test_human_validated_flow_unchanged(tmp_path):
    """HUMAN_VALIDATED still needs the full gate plus a HUMAN actor."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    store, fid = _finding_at_validating(rs, sid)
    store.add_evidence(fid, ev.evidence_id)
    store.set_gate(fid, FindingGate(
        independent_reproduction=True, scope_verified=True, impact_demonstrated=True,
        evidence_sufficient=True, fp_challenged=True, novelty_checked=True,
        severity_justified=True, human_validated=True), actor=Actor.HUMAN)
    store.transition(fid, FindingStatus.CONFIRMED)
    store.transition(fid, FindingStatus.REPORT_READY)
    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.HUMAN_VALIDATED, actor=Actor.SYSTEM)
    store.transition(fid, FindingStatus.HUMAN_VALIDATED, actor=Actor.HUMAN)
    assert store.get(fid).status is FindingStatus.HUMAN_VALIDATED
    conn.close()


def test_fake_evidence_with_human_reproduction_still_cannot_confirm(tmp_path):
    """Both halves are required: a HUMAN-asserted reproduction flag does not
    compensate for a missing/fabricated evidence reference."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store, fid = _finding_at_validating(rs, sid)
    store.set_gate(fid, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    with pytest.raises(InvalidEvidenceReference):
        store.add_evidence(fid, "fabricated-evidence-id")
    with pytest.raises(FindingGateError):
        store.transition(fid, FindingStatus.CONFIRMED)
    assert store.get(fid).status is FindingStatus.VALIDATING
    conn.close()


# ---- audit linkage (bonus, req. 18) ------------------------------------------------

def test_evidence_creation_is_audited(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = rs.evidence().create_from_observation(obs)
    events = rs.audit.events(sid)
    assert any(e.action == "evidence.created" and e.details.get("evidence_id") == ev.evidence_id
               for e in events)
    conn.close()


def test_store_built_without_audit_still_audits(tmp_path):
    """Audit is an invariant, not an opt-in: a directly-constructed store with
    no audit argument must still write to the existing hash-chained log."""
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store = EvidenceStore(conn, sid)  # no audit passed
    ev = store.create_from_observation(obs)

    events = [e for e in AuditLog(conn).events(sid) if e.action == "evidence.created"]
    assert any(e.details["evidence_id"] == ev.evidence_id for e in events)
    ok, bad = AuditLog(conn).verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_explicit_audit_instance_still_supported(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    audit = AuditLog(conn)
    store = EvidenceStore(conn, sid, audit=audit)
    ev = store.create_from_observation(obs)
    assert any(e.details.get("evidence_id") == ev.evidence_id
               for e in audit.events(sid) if e.action == "evidence.created")
    conn.close()


def test_evidence_audit_is_session_scoped(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    ev = EvidenceStore(conn, sid).create_from_observation(obs)
    # The event belongs to this session only.
    assert any(e.details.get("evidence_id") == ev.evidence_id
               for e in AuditLog(conn).events(sid) if e.action == "evidence.created")
    assert [e for e in AuditLog(conn).events("other-session")
            if e.action == "evidence.created"] == []
    conn.close()


def test_evidence_audit_does_not_leak_secrets(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth(),
                                 parameters={"api_key": "LEAKME", "field": "id"})
    x = _executing(rs, x)
    obs = rs.observations().create_from_result(
        x, LabSimulatedExecutor(lab_mode=True).execute(x))
    ev = EvidenceStore(conn, sid).create_from_observation(obs, experiment=x)

    events = [e for e in AuditLog(conn).events(sid) if e.action == "evidence.created"]
    assert events and "LEAKME" not in json.dumps([e.details for e in events])
    assert ev.reproducibility["parameters"]["api_key"] == "***REDACTED***"
    conn.close()


def test_idempotent_recreate_does_not_duplicate_audit_events(tmp_path):
    conn, rs, sid, x, obs = _run_to_observation(tmp_path)
    store = EvidenceStore(conn, sid)
    store.create_from_observation(obs)
    store.create_from_observation(obs)  # idempotent: no second audit record
    events = [e for e in AuditLog(conn).events(sid) if e.action == "evidence.created"]
    assert len(events) == 1
    conn.close()
