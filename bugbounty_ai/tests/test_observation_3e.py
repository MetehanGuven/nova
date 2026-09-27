import sqlite3
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.graph import EdgeKind, NodeKind, ResearchGraph
from bugbounty_ai.research.hypothesis import Hypothesis, hypothesis_id_for
from bugbounty_ai.research.observation import (
    ObservationLinkageError,
    ObservationStore,
    observation_id_for,
)
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


# ---- helpers (mirrors test_experiment_3d.py) --------------------------------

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


# ---- successful experiment -> Observation created ---------------------------

def test_successful_run_creates_observation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    assert r.observation_id is not None
    obs = rs.observations().get(r.observation_id)
    assert obs is not None
    assert obs.experiment_id == x.experiment_id
    assert obs.result_ref == r.result_ref
    assert obs.outcome in ("access_differs", "no_difference")
    conn.close()


# ---- failed gate -> no Observation -------------------------------------------

def test_failed_gate_creates_no_observation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    # Out-of-scope target -> BLOCKED before the executor is ever reached.
    r = runner.run(x, target=Target(scheme="https", host="evil.com"),
                   policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED
    assert r.observation_id is None
    assert spy.calls == 0
    assert rs.observations().by_experiment(x.experiment_id) == []
    conn.close()


def test_emergency_stop_creates_no_observation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    machine.emergency_stop(reason="human")
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "emergency"
    assert r.observation_id is None
    assert rs.observations().all() == []
    conn.close()


# ---- persistence + recovery ---------------------------------------------------

def test_observation_persists_across_connections(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    conn.close()

    # Simulate restart/recovery: fresh connection, fresh store.
    conn2 = db.connect(path)
    store2 = ObservationStore(conn2, sid)
    obs = store2.get(r.observation_id)
    assert obs is not None
    assert obs.experiment_id == x.experiment_id
    conn2.close()


# ---- database migration -------------------------------------------------------

def test_schema_version_is_7_and_observations_table_exists(tmp_path):
    # NOTE: SCHEMA_VERSION has since advanced past 7 (Phase 3e/evidence, v8+);
    # this asserts against the CURRENT version rather than a stale literal so
    # it keeps verifying "fresh DB reports the version it was built with"
    # without being re-broken by every future schema bump.
    path = str(tmp_path / "fresh.db")
    conn = db.connect(path)
    row = conn.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'"
    ).fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    tbl = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='observations'"
    ).fetchone()
    assert tbl is not None
    conn.close()


def test_migration_adds_observations_table_to_existing_v6_db(tmp_path):
    # Build a DB shaped like a pre-3e (schema v6) database: everything except
    # the observations table, with schema_meta already recording version 6.
    path = str(tmp_path / "old.db")
    raw = sqlite3.connect(path)
    old_schema = db._SCHEMA.split("-- Phase 3e:")[0]
    raw.executescript(old_schema)
    raw.execute("INSERT INTO schema_meta(key, value) VALUES ('schema_version', '6')")
    raw.commit()
    tbl = raw.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='observations'"
    ).fetchone()
    assert tbl is None  # precondition: old db has no observations table
    raw.close()

    # Reconnecting through the real code path must add the missing table AND
    # advance the recorded schema_version to the current SCHEMA_VERSION.
    conn = db.connect(path)
    tbl = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='observations'"
    ).fetchone()
    assert tbl is not None
    row = conn.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'"
    ).fetchone()
    assert row["value"] == str(db.SCHEMA_VERSION)
    conn.close()

    # Re-running the migration (reconnecting again) must be safe/idempotent:
    # no error, table still present exactly once, version unchanged.
    conn2 = db.connect(path)
    tables = conn2.execute(
        "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='observations'"
    ).fetchone()
    assert tables["n"] == 1
    row2 = conn2.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'"
    ).fetchone()
    assert row2["value"] == str(db.SCHEMA_VERSION)
    conn2.close()


# ---- session isolation ---------------------------------------------------------

def test_observation_session_isolation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    other = ObservationStore(conn, "other-session")
    assert other.get(r.observation_id) is None
    assert other.by_experiment(x.experiment_id) == []
    conn.close()


# ---- deterministic behavior + idempotency --------------------------------------

def test_create_from_result_is_deterministic_and_idempotent(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    store = rs.observations()
    o1 = store.create_from_result(x, result)
    o2 = store.create_from_result(x, result)
    assert o1.observation_id == o2.observation_id
    assert len(store.by_experiment(x.experiment_id)) == 1
    conn.close()


def test_runner_duplicate_run_does_not_duplicate_observation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r1 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    r2 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r1.outcome is RunOutcome.EXECUTED
    assert r2.outcome is RunOutcome.DUPLICATE
    assert r2.observation_id == r1.observation_id
    assert len(rs.observations().by_experiment(x.experiment_id)) == 1
    assert spy.calls == 1
    conn.close()


# ---- ExperimentResult linkage + malformed input --------------------------------

def test_mismatched_result_experiment_id_is_rejected(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    bogus_result = SimulatedResult(
        experiment_id="not-" + x.experiment_id, observation_key="obs-x",
        outcome="no_difference", detail="d")
    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(x, bogus_result)
    conn.close()


def test_foreign_session_experiment_is_rejected(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    other_store = ObservationStore(conn, "other-session")
    with pytest.raises(ObservationLinkageError):
        other_store.create_from_result(x, result)
    conn.close()


def test_same_experiment_same_idempotency_key_returns_existing_observation(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    store = rs.observations()
    o1 = store.create_from_result(x, result)
    o2 = store.create_from_result(x, result)  # repeat: no error, same row
    assert o1 == o2
    assert len(store.by_experiment(x.experiment_id)) == 1
    conn.close()


def test_idempotency_key_collision_across_experiments_raises_domain_error(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x1 = _executing(rs, _plan(rs))
    result1 = LabSimulatedExecutor(lab_mode=True).execute(x1)
    rs.observations().create_from_result(x1, result1)

    # A different experiment_id that (by construction error or malicious
    # caller) carries the SAME session_id + idempotency_key as x1.
    x2 = Experiment(
        experiment_id="different-" + x1.experiment_id, session_id=sid,
        hypothesis_id=x1.hypothesis_id, target_ref=x1.target_ref,
        action_type=x1.action_type, idempotency_key=x1.idempotency_key,
    )
    result2 = SimulatedResult(
        experiment_id=x2.experiment_id, observation_key="obs-collision",
        outcome="no_difference", detail="d2")

    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(x2, result2)

    # No silent corruption: only the original observation exists.
    assert len(rs.observations().by_experiment(x1.experiment_id)) == 1
    assert rs.observations().by_experiment(x2.experiment_id) == []
    conn.close()


# ---- secret redaction ------------------------------------------------------------

def test_observation_detail_is_redacted(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    leaky = SimulatedResult(
        experiment_id=x.experiment_id, observation_key="obs-y",
        outcome="no_difference", detail="api_key=LEAKME during probe")
    obs = rs.observations().create_from_result(x, leaky)
    assert "LEAKME" not in obs.detail
    assert "***REDACTED***" in obs.detail
    conn.close()


# ---- graph linkage ---------------------------------------------------------------

def test_observation_linked_into_research_graph(tmp_path):
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    graph = rs.graph()
    obs_nodes = graph.nodes(NodeKind.OBSERVATION)
    exp_nodes = graph.nodes(NodeKind.EXPERIMENT)
    assert len(obs_nodes) == 1
    assert len(exp_nodes) == 1
    assert exp_nodes[0].natural_key == x.experiment_id
    neighbors = graph.neighbors(obs_nodes[0].node_id, EdgeKind.DERIVED_FROM)
    assert neighbors == [exp_nodes[0].node_id]
    conn.close()


# ---- runner state consistency on observation persistence failure -------------------

class ExplodingObservationStore(ObservationStore):
    """Simulates an unexpected persistence failure after a successful execute()."""

    def create_from_result(self, experiment, result):
        raise RuntimeError("simulated observation persistence failure")


def _unknown_calls(path, sid):
    """budget_usage.cost_unknown_calls for the session scope. Only commit()
    touches it, so it proves whether the success path ran to completion."""
    raw = sqlite3.connect(path)
    try:
        row = raw.execute(
            "SELECT cost_unknown_calls FROM budget_usage WHERE scope='SESSION' AND scope_key=?",
            (sid,),
        ).fetchone()
        return row[0] if row else 0
    finally:
        raw.close()


def _runner_with_store(conn, machine, rs, sid, budget, observation_store, executor):
    return ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host_normal())),
        executor=executor, observation_store=observation_store)


def test_observation_failure_does_not_leave_experiment_completed(tmp_path):
    conn, machine, rs, sid, path, budget, _runner, _spy = _setup(tmp_path)
    spy = ExecutorSpy()
    runner = _runner_with_store(conn, machine, rs, sid, budget,
                               ExplodingObservationStore(conn, sid), spy)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))

    assert spy.calls == 1                      # the executor DID run
    assert r.outcome is RunOutcome.BLOCKED
    assert r.experiment_status is ExperimentStatus.FAILED
    assert r.gate_failed == "observation"
    assert r.observation_id is None
    # The experiment must NOT look like a success.
    assert rs.experiments().get(x.experiment_id).status is ExperimentStatus.FAILED
    assert rs.observations().by_experiment(x.experiment_id) == []
    conn.close()


def test_observation_failure_keeps_budget_and_audit_consistent(tmp_path):
    conn, machine, rs, sid, path, budget, _runner, _spy = _setup(tmp_path)
    runner = _runner_with_store(conn, machine, rs, sid, budget,
                               ExplodingObservationStore(conn, sid), ExecutorSpy())
    x = _plan(rs)
    runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))

    # reserve() charged the call; commit() must NOT have run (same contract as
    # the pre-existing executor-failure path). The unknown-call counters are
    # only touched by commit(), so they distinguish the two.
    assert budget.get_usage(BudgetScope.SESSION, sid).calls_used == 1
    assert _unknown_calls(path, sid) == 0

    actions = [(e.details.get("gate"), e.details.get("result"))
               for e in rs.audit.events(sid) if e.action == "experiment.gate"]
    assert ("observation", "FAILED") in actions
    assert ("executor", "COMPLETED") not in actions   # never claimed success
    ok, bad = rs.audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_observation_failure_retry_follows_existing_idempotency_contract(tmp_path):
    """The operation ledger entry is recorded before execution, so a retry is
    refused as DUPLICATE -- identical to the existing executor-failure path,
    because the side effect may already have happened."""
    conn, machine, rs, sid, path, budget, _runner, _spy = _setup(tmp_path)
    spy = ExecutorSpy()
    runner = _runner_with_store(conn, machine, rs, sid, budget,
                               ExplodingObservationStore(conn, sid), spy)
    x = _plan(rs)
    runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))

    r2 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r2.outcome is RunOutcome.DUPLICATE
    assert spy.calls == 1                      # never re-executed
    assert rs.experiments().get(x.experiment_id).status is ExperimentStatus.FAILED
    conn.close()


def test_successful_run_still_completes_and_commits(tmp_path):
    """Regression guard: the normal success path is unchanged."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))

    assert r.outcome is RunOutcome.EXECUTED
    assert r.experiment_status is ExperimentStatus.COMPLETED
    assert r.observation_id is not None
    assert budget.get_usage(BudgetScope.SESSION, sid).calls_used == 1  # reserved
    assert _unknown_calls(path, sid) == 1                              # and committed
    actions = [(e.details.get("gate"), e.details.get("result"))
               for e in rs.audit.events(sid) if e.action == "experiment.gate"]
    assert ("executor", "COMPLETED") in actions
    conn.close()


# ---- H2: experiment provenance must come from persistence -------------------------

def test_unpersisted_experiment_is_rejected(tmp_path):
    """A) A fabricated, never-persisted Experiment cannot produce an Observation."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    fake = Experiment(experiment_id="never-persisted", session_id=sid, hypothesis_id="h-fake",
                      target_ref="app.example.com", action_type="observe.response",
                      idempotency_key="k-fake")
    result = LabSimulatedExecutor(lab_mode=True).execute(fake)
    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(fake, result)
    # B) nothing persisted, no graph node written
    assert rs.observations().all() == []
    assert rs.graph().nodes(NodeKind.OBSERVATION) == []
    conn.close()


def test_cross_session_experiment_is_rejected(tmp_path):
    """C) An experiment belonging to another session cannot back an Observation."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    result = LabSimulatedExecutor(lab_mode=True).execute(x)

    # Claimed session matches the store, but the row lives in another session.
    foreign = Experiment(experiment_id=x.experiment_id, session_id="other-session",
                         hypothesis_id=None, target_ref="app.example.com",
                         action_type="observe.response", idempotency_key=x.idempotency_key)
    other_store = ObservationStore(conn, "other-session")
    with pytest.raises(ObservationLinkageError):
        other_store.create_from_result(foreign, result)
    assert other_store.all() == []
    conn.close()


def test_executing_experiment_with_valid_result_succeeds(tmp_path):
    """D) The legitimate lifecycle state still works."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    obs = rs.observations().create_from_result(x, result)
    assert obs.experiment_id == x.experiment_id
    conn.close()


def test_wrong_result_experiment_id_is_rejected(tmp_path):
    """E) The result must belong to the stored experiment."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    bogus = SimulatedResult(experiment_id="some-other-experiment", observation_key="obs-z",
                            outcome="access_differs", detail="d")
    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(x, bogus)
    assert rs.observations().all() == []
    conn.close()


@pytest.mark.parametrize("status", [
    ExperimentStatus.PLANNED, ExperimentStatus.GATE_CHECKING,
    ExperimentStatus.BLOCKED, ExperimentStatus.REQUIRE_HUMAN,
])
def test_pre_execution_states_cannot_produce_observation(tmp_path, status):
    """F) An experiment that has not entered execution produces nothing."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    store = rs.experiments()
    store.create(x)
    if status is not ExperimentStatus.PLANNED:
        store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    if status in (ExperimentStatus.BLOCKED, ExperimentStatus.REQUIRE_HUMAN):
        store.transition(x.experiment_id, status)

    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(x, result)
    assert rs.observations().all() == []
    conn.close()


def test_terminal_states_cannot_produce_observation(tmp_path):
    """F') A finished or failed experiment cannot retroactively gain one."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _executing(rs, _plan(rs))
    result = LabSimulatedExecutor(lab_mode=True).execute(x)
    rs.experiments().transition(x.experiment_id, ExperimentStatus.FAILED)
    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(x, result)
    assert rs.observations().all() == []
    conn.close()


def test_h2_bypass_probe_no_longer_reaches_evidence(tmp_path):
    """G) The exact H2 chain from the final review: a fabricated experiment
    previously produced a real Observation and then HIGH-quality Evidence."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    fake = Experiment(experiment_id="never-gated", session_id=sid, hypothesis_id="h-fake",
                      target_ref="app.example.com", action_type="observe.response",
                      idempotency_key="k-fake")
    result = LabSimulatedExecutor(
        lab_mode=True, fixtures={"k-fake": "access_differs"}).execute(fake)

    with pytest.raises(ObservationLinkageError):
        rs.observations().create_from_result(fake, result)
    # The whole downstream chain is starved: no observation, so no evidence.
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.experiments().get("never-gated") is None
    conn.close()


def test_real_runner_path_still_produces_observation(tmp_path):
    """H) The genuine gated runner flow is unaffected."""
    conn, machine, rs, sid, path, budget, runner, spy = _setup(tmp_path)
    x = _plan(rs)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    assert r.observation_id is not None
    assert rs.observations().get(r.observation_id) is not None
    assert rs.experiments().get(x.experiment_id).status is ExperimentStatus.COMPLETED
    conn.close()


# ---- deterministic id helper ------------------------------------------------------

def test_observation_id_for_is_pure_and_deterministic():
    a = observation_id_for("s1", "e1", "k1")
    b = observation_id_for("s1", "e1", "k1")
    c = observation_id_for("s1", "e1", "k2")
    assert a == b
    assert a != c
