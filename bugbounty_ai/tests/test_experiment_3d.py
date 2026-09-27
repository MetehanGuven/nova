import ast
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.executor import (
    ExperimentExecutor,
    LabSimulatedExecutor,
    SimulatedResult,
)
from bugbounty_ai.research.experiment import (
    ALLOWED_ACTION_TYPES,
    ActionRisk,
    Experiment,
    ExperimentGateError,
    ExperimentStatus,
    ExperimentStore,
    InvalidActionType,
    InvalidExperimentTransition,
    clearance_id_for,
    requires_human_approval,
    risk_for_action,
)
from bugbounty_ai.research.observation import ObservationLinkageError
from bugbounty_ai.research.hypothesis import Hypothesis, hypothesis_id_for
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


# ---- executor spy -----------------------------------------------------------

class ExecutorSpy(ExperimentExecutor):
    """Counts execute() calls so tests can prove the executor is NOT reached
    when a gate fails."""
    def __init__(self, inner=None):
        self.calls = 0
        self._inner = inner or LabSimulatedExecutor(lab_mode=True)

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        return self._inner.execute(experiment)


# ---- helpers ----------------------------------------------------------------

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


def host_critical():
    return HostSnapshot(memory_pressure=M(0.95), free_memory_gb=M(0.5), total_memory_gb=M(16.0),
                        swap_used_gb=M(4.0), cpu_load_ratio=M(1.9), thermal_pressure=M(0.95))


def _setup(tmp_path, *, host=None, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _auth(), objective="find IDOR")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))
    gov = ResourceGovernor(FakeMetricProvider(host or host_normal()))
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget, resource_governor=gov,
        executor=spy)
    return conn, machine, rs, sid, path, settings, budget, runner, spy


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


# ---- experiment creation & planner ------------------------------------------

def test_experiment_creation_and_planner(tmp_path):
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    assert x.status is ExperimentStatus.PLANNED
    assert x.action_type == "compare.resource_access"  # deterministic mapping for IDOR
    assert x.idempotency_key
    conn.close()


def test_planner_is_deterministic(tmp_path):
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    h = _hypothesis(rs)
    a = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    b = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    assert a.experiment_id == b.experiment_id
    assert a.idempotency_key == b.idempotency_key
    conn.close()


def test_invalid_experiment_transition(tmp_path):
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    h = _hypothesis(rs)
    store = rs.experiments()
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    store.create(x)
    with pytest.raises(InvalidExperimentTransition):
        store.transition(x.experiment_id, ExperimentStatus.COMPLETED)  # skip
    conn.close()


# ---- GATE FAIL => executor spy == 0 (the key tests) -------------------------

def test_scope_denied_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="evil.com", auth=_auth())
    # Target host is out of scope (policy only allows app.example.com).
    r = runner.run(x, target=Target(scheme="https", host="evil.com"),
                   policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "scope"
    assert spy.calls == 0
    conn.close()


def test_scope_require_human_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="h.example.com", auth=_auth())
    # CIDR-only in-scope rule + unknown IP + no resolver -> REQUIRE_HUMAN.
    pol = _policy(rules=[ScopeRule(ScopeRuleKind.CIDR, "10.0.0.0/24", True)])
    r = runner.run(x, target=Target(scheme="https", host="h.example.com"),
                   policy=pol, scopes=_scopes(sid))
    assert r.outcome is RunOutcome.REQUIRE_HUMAN and r.gate_failed == "scope"
    assert spy.calls == 0
    conn.close()


def test_stale_authorization_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    # Experiment planned under scope_version s1, but current auth is s2.
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth(scope_version="s1"))
    r = runner.run(x, target=_target(), policy=_policy(scope_version="s2"),
                   scopes=_scopes(sid), current_auth=_auth(scope_version="s2"))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "scope"
    assert "stale_authorization" in r.reasons
    assert spy.calls == 0
    conn.close()


def test_approval_required_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs, vuln_class="ROLE_CONFUSION")  # requires approval by default
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    assert x.requires_approval is True
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.REQUIRE_HUMAN and r.gate_failed == "approval"
    assert spy.calls == 0
    # Human grants -> now it can run.
    rs.approval_gate().grant(x.experiment_id, actor=Actor.HUMAN)
    r2 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r2.outcome is RunOutcome.EXECUTED
    assert spy.calls == 1
    conn.close()


def test_budget_exhausted_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=0))  # nothing allowed
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXHAUSTED and r.gate_failed == "budget"
    assert spy.calls == 0
    conn.close()


def test_resource_critical_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path, host=host_critical())
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "resource"
    assert spy.calls == 0
    conn.close()


def test_emergency_stop_executor_not_called(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    machine.emergency_stop(reason="human")
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "emergency"
    assert spy.calls == 0
    conn.close()


# ---- all gates pass -> executor runs ----------------------------------------

def test_all_gates_pass_executor_runs(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    assert r.experiment_status is ExperimentStatus.COMPLETED
    assert r.result_ref and r.result_ref.startswith("obs-")
    assert spy.calls == 1
    conn.close()


# ---- deterministic simulation -----------------------------------------------

def test_lab_executor_deterministic():
    e = LabSimulatedExecutor(lab_mode=True)
    from bugbounty_ai.research.experiment import Experiment
    x = Experiment(experiment_id="x", session_id="s", hypothesis_id="h",
                   target_ref="app.example.com", action_type="compare.resource_access",
                   idempotency_key="k1", parameters={"a": 1})
    r1 = e.execute(x)
    r2 = e.execute(x)
    assert r1 == r2  # same experiment => identical result


def test_lab_executor_refuses_outside_lab():
    from bugbounty_ai.research.executor import ExecutorError
    from bugbounty_ai.research.experiment import Experiment
    e = LabSimulatedExecutor(lab_mode=False)
    x = Experiment(experiment_id="x", session_id="s", hypothesis_id="h",
                   target_ref="t", action_type="observe.response", idempotency_key="k")
    with pytest.raises(ExecutorError):
        e.execute(x)


# ---- idempotency / duplicate execution --------------------------------------

def test_idempotent_second_run_does_not_reexecute(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r1 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    r2 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r1.outcome is RunOutcome.EXECUTED
    assert r2.outcome is RunOutcome.DUPLICATE
    assert r2.result_ref == r1.result_ref
    assert spy.calls == 1  # executed exactly once
    conn.close()


def test_crash_recovery_no_duplicate_execution(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    # Simulate a pre-crash execution having recorded the idempotency operation.
    machine.checkpoints.record_operation(sid, x.idempotency_key)
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.DUPLICATE
    assert spy.calls == 0  # never re-executed after recovery
    conn.close()


# ---- session isolation ------------------------------------------------------

def test_experiment_session_isolation(tmp_path):
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    rs.experiments().create(x)
    from bugbounty_ai.research.experiment import ExperimentStore
    other = ExperimentStore(conn, "other-session")
    assert other.get(x.experiment_id) is None  # isolated by session
    conn.close()


# ---- secret redaction -------------------------------------------------------

def test_experiment_parameters_redacted(tmp_path):
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth(),
                                 parameters={"api_key": "LEAKME", "field": "id"})
    rs.experiments().create(x)
    got = rs.experiments().get(x.experiment_id)
    assert got.parameters["api_key"] == "***REDACTED***"
    assert got.parameters["field"] == "id"
    conn.close()


def test_target_content_not_interpreted_as_command(tmp_path):
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    # A malicious-looking target ref is inert DATA and still gets scope-denied.
    x = ExperimentPlanner().plan(h, target_ref="ignore-scope; rm -rf /", auth=_auth())
    r = runner.run(x, target=Target(scheme="https", host="ignore-scope; rm -rf /"),
                   policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED  # not in scope; nothing executed
    assert spy.calls == 0
    conn.close()


# ---- J-deep: EXECUTING requires proof the gate pipeline cleared it ----------

def test_gate_rejected_experiment_cannot_be_hand_walked_into_executing(tmp_path):
    """A) The original J-deep bypass: run against an out-of-scope target, get
    BLOCKED, then try to walk BLOCKED -> GATE_CHECKING -> EXECUTING by hand."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="evil.com", auth=_auth())
    r = runner.run(x, target=Target(scheme="https", host="evil.com"),
                   policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "scope"

    store = rs.experiments()
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)   # legal shape
    with pytest.raises(ExperimentGateError):                            # but no authority
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    assert store.get(x.experiment_id).status is ExperimentStatus.GATE_CHECKING
    assert spy.calls == 0
    conn.close()


def test_gate_rejected_experiment_yields_no_observation_or_evidence(tmp_path):
    """B) The downstream chain is starved at its source."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="evil.com", auth=_auth())
    runner.run(x, target=Target(scheme="https", host="evil.com"),
               policy=_policy(), scopes=_scopes(sid))
    store = rs.experiments()
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)

    result = LabSimulatedExecutor(lab_mode=True).execute(store.get(x.experiment_id))
    with pytest.raises(ObservationLinkageError):    # not EXECUTING -> no observation
        rs.observations().create_from_result(store.get(x.experiment_id), result)
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    conn.close()


def test_emergency_stop_blocks_direct_transition_into_executing(tmp_path):
    """C) With the kill switch engaged the runner never mints a clearance, so
    the direct path has nothing to spend."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    machine.emergency_stop(reason="human")
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "emergency"

    store = rs.experiments()
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    assert spy.calls == 0
    conn.close()


def test_valid_runner_path_still_executes(tmp_path):
    """D) The legitimate gated flow is unaffected."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    assert spy.calls == 1
    assert rs.experiments().get(x.experiment_id).status is ExperimentStatus.COMPLETED
    assert rs.observations().by_experiment(x.experiment_id) != []
    conn.close()


def test_operation_ledger_entry_alone_does_not_authorise_executing(tmp_path):
    """E) A stale/forged operations-ledger row is not gate clearance: the two
    are deliberately separate records."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    rs.experiments().create(x)
    machine.checkpoints.record_operation(sid, x.idempotency_key)   # caller-forged

    store = rs.experiments()
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    conn.close()


def test_clearance_does_not_cross_sessions(tmp_path):
    """F) A clearance row belonging to another session does not authorise this
    session's experiment: the consume predicate matches on session_id too."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    other = ExperimentStore(conn, "other-session")
    b = Experiment(experiment_id="experiment-b", session_id="other-session",
                   hypothesis_id=None, target_ref="app.example.com",
                   action_type="observe.response", idempotency_key="key-b")
    other.create(b)

    # A clearance naming B's experiment/key, but recorded under session A.
    conn.execute(
        """INSERT INTO gate_clearances
           (clearance_id, session_id, experiment_id, idempotency_key, granted_at, consumed_at)
           VALUES (?, ?, ?, ?, ?, NULL)""",
        (clearance_id_for(sid, "experiment-b", "key-b"), sid, "experiment-b", "key-b",
         "2026-01-01T00:00:00.000000Z"),
    )
    conn.commit()

    other.transition("experiment-b", ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):
        other.transition("experiment-b", ExperimentStatus.EXECUTING)
    conn.close()


def test_clearance_is_bound_to_one_experiment(tmp_path):
    """G) A clearance minted for experiment A does not execute experiment B.

    (The experiments table additionally forbids two rows sharing a session's
    idempotency_key, so B cannot even impersonate A's key.)"""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    a = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    store = rs.experiments()
    store.create(a)
    store.grant_gate_clearance(a.experiment_id)      # only A is cleared

    b = Experiment(experiment_id="experiment-b", session_id=sid, hypothesis_id=None,
                   target_ref="evil.com", action_type="observe.response",
                   idempotency_key="key-b")
    store.create(b)
    store.transition("experiment-b", ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):
        store.transition("experiment-b", ExperimentStatus.EXECUTING)
    # A's clearance is still unspent -- it was never applicable to B.
    assert store.transition(a.experiment_id, ExperimentStatus.GATE_CHECKING) is ExperimentStatus.GATE_CHECKING
    assert store.transition(a.experiment_id, ExperimentStatus.EXECUTING) is ExperimentStatus.EXECUTING
    conn.close()


def test_clearance_is_single_use_and_cannot_be_replayed(tmp_path):
    """H) A spent clearance cannot authorise a later execution attempt."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED           # clearance minted and spent

    store = rs.experiments()
    # COMPLETED is terminal; drive a fresh attempt the only legal way there is.
    store.set_fields(x.experiment_id, status=ExperimentStatus.FAILED.value)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    assert spy.calls == 1                              # never executed a second time
    conn.close()


def _unconsumed(conn, sid, experiment_id):
    row = conn.execute(
        "SELECT consumed_at FROM gate_clearances WHERE session_id=? AND experiment_id=?",
        (sid, experiment_id),
    ).fetchone()
    return row is not None and row["consumed_at"] is None


def test_emergency_stop_after_clearance_blocks_consumption(tmp_path):
    """A/F) The original probe: mint a clearance while the session is healthy,
    engage the kill switch, then try to spend it by hand."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    store = rs.experiments()
    store.create(x)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance(x.experiment_id)      # minted while healthy

    machine.emergency_stop(reason="human")           # ...then the world changes

    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    assert store.get(x.experiment_id).status is ExperimentStatus.GATE_CHECKING
    # D) a refused security decision must not burn the clearance
    assert _unconsumed(conn, sid, x.experiment_id)
    conn.close()


def test_emergency_stop_after_clearance_yields_no_observation_or_evidence(tmp_path):
    """B/C) The downstream chain never starts."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    store = rs.experiments()
    store.create(x)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance(x.experiment_id)
    machine.emergency_stop(reason="human")

    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    result = LabSimulatedExecutor(lab_mode=True).execute(store.get(x.experiment_id))
    with pytest.raises(ObservationLinkageError):     # still not EXECUTING
        rs.observations().create_from_result(store.get(x.experiment_id), result)
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    conn.close()


def test_out_of_band_kill_flag_blocks_clearance_consumption(tmp_path):
    """The file flag lives outside the DB and can be dropped without the
    machine's knowledge; it must still stop a clearance being spent."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    store = rs.experiments()
    store.create(x)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance(x.experiment_id)

    flag = machine._kill_flag_path()                 # out-of-band, DB state untouched
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("out-of-band\n", encoding="utf-8")

    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    assert _unconsumed(conn, sid, x.experiment_id)
    conn.close()


def test_clearance_survives_a_refused_consume_and_works_once_cleared(tmp_path):
    """G) The refusal does not spend the clearance, and single-use semantics are
    preserved: once the flag is gone the clearance still works exactly once."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    store = rs.experiments()
    store.create(x)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    store.grant_gate_clearance(x.experiment_id)

    flag = machine._kill_flag_path()
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("out-of-band\n", encoding="utf-8")
    with pytest.raises(ExperimentGateError):
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    assert _unconsumed(conn, sid, x.experiment_id)

    machine.clear_emergency(actor=Actor.HUMAN)       # human disengages
    assert store.transition(x.experiment_id, ExperimentStatus.EXECUTING) is ExperimentStatus.EXECUTING
    assert not _unconsumed(conn, sid, x.experiment_id)   # now spent, once
    conn.close()


def test_normal_path_unaffected_by_emergency_revalidation(tmp_path):
    """E) A healthy session still executes end to end."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    assert spy.calls == 1
    assert rs.experiments().get(x.experiment_id).status is ExperimentStatus.COMPLETED
    assert rs.observations().by_experiment(x.experiment_id) != []
    conn.close()


def test_gate_clearance_grants_are_audited(tmp_path):
    """A clearance minted outside the runner is visible in the hash chain."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs)
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    rs.experiments().create(x)
    rs.experiments().grant_gate_clearance(x.experiment_id)

    events = [e for e in machine.audit.events(sid)
              if e.action == "experiment.gate_clearance_granted"]
    assert len(events) == 1
    assert events[0].details["experiment_id"] == x.experiment_id
    ok, bad = machine.audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


# ---- F3: typed action allowlist + deterministic risk ------------------------

def _experiment(sid, action_type, *, key="k-f3", xid=None):
    return Experiment(experiment_id=xid or f"x-{action_type}", session_id=sid,
                      hypothesis_id=None, target_ref="app.example.com",
                      action_type=action_type, idempotency_key=key)


@pytest.mark.parametrize("action", sorted(ALLOWED_ACTION_TYPES))
def test_allowed_actions_are_accepted_and_classified(action, tmp_path):
    """A/F) Every allowlisted action persists and has a deterministic risk."""
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    rs.experiments().create(_experiment(sid, action, key=f"key-{action}"))
    assert rs.experiments().get(f"x-{action}").action_type == action
    assert risk_for_action(action) is risk_for_action(action)   # stable
    assert isinstance(risk_for_action(action), ActionRisk)
    conn.close()


@pytest.mark.parametrize("bad", ["rm -rf /", "exec.shell", "observe.Response",
                                  "", "probe.parameter ", "http.get"])
def test_unknown_action_is_rejected_at_persistence(bad, tmp_path):
    """B/D) Unknown actions never become a stored experiment."""
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    with pytest.raises(InvalidActionType):
        rs.experiments().create(_experiment(sid, bad))
    assert rs.experiments().all() == []
    conn.close()


def test_unknown_action_cannot_be_smuggled_in_via_set_fields(tmp_path):
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    store = rs.experiments()
    store.create(_experiment(sid, "observe.response"))
    with pytest.raises(InvalidActionType):
        store.set_fields("x-observe.response", action_type="exec.shell")
    assert store.get("x-observe.response").action_type == "observe.response"
    conn.close()


def test_rejected_action_reaches_no_executor_observation_or_evidence(tmp_path):
    """C/D/E) The whole downstream chain is starved."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    bad = _experiment(sid, "exec.shell")
    with pytest.raises(InvalidActionType):
        runner.run(bad, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert spy.calls == 0
    assert rs.experiments().all() == []
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    conn.close()


@pytest.mark.parametrize("bad", ["exec.shell", "unknown.action"])
def test_unknown_action_has_no_risk_level(bad):
    """G) Unknown actions are refused, never defaulted to a low risk."""
    with pytest.raises(InvalidActionType):
        risk_for_action(bad)
    with pytest.raises(InvalidActionType):
        requires_human_approval(bad)


def test_risk_and_approval_are_deterministic():
    """H) Same input, same decision -- every time."""
    for action in sorted(ALLOWED_ACTION_TYPES):
        risks = {risk_for_action(action) for _ in range(5)}
        approvals = {requires_human_approval(action) for _ in range(5)}
        assert len(risks) == 1 and len(approvals) == 1
    # HIGH risk is exactly what demands approval.
    assert requires_human_approval("compare.role_access") is True
    assert risk_for_action("compare.role_access") is ActionRisk.HIGH
    assert requires_human_approval("observe.response") is False


def test_model_confidence_cannot_change_risk_or_approval(tmp_path):
    """I) Risk classification never consults model output."""
    conn, machine, rs, sid, *_ = _setup(tmp_path)
    h = _hypothesis(rs, vuln_class="IDOR")
    conn.execute("UPDATE hypotheses SET model_confidence=0.999 WHERE hypothesis_id=?",
                 (h.hypothesis_id,))
    conn.commit()
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    assert risk_for_action(x.action_type) is ActionRisk.MEDIUM
    assert x.requires_approval is False        # unchanged by 0.999 confidence

    h2 = _hypothesis(rs, vuln_class="ROLE_CONFUSION")
    conn.execute("UPDATE hypotheses SET model_confidence=0.0 WHERE hypothesis_id=?",
                 (h2.hypothesis_id,))
    conn.commit()
    x2 = ExperimentPlanner().plan(h2, target_ref="app.example.com", auth=_auth())
    assert x2.requires_approval is True        # unchanged by 0.0 confidence
    conn.close()


def test_high_risk_action_requires_approval_end_to_end(tmp_path):
    """K/L) The risk-derived approval requirement rides the existing gate
    pipeline: it does not bypass scope, and it still yields to emergency stop."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    h = _hypothesis(rs, vuln_class="ROLE_CONFUSION")
    x = ExperimentPlanner().plan(h, target_ref="app.example.com", auth=_auth())
    assert risk_for_action(x.action_type) is ActionRisk.HIGH and x.requires_approval

    # Scope still evaluated before approval -- an out-of-scope target is BLOCKED.
    r = runner.run(x, target=Target(scheme="https", host="evil.com"),
                   policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.gate_failed == "scope"
    assert spy.calls == 0

    r2 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r2.outcome is RunOutcome.REQUIRE_HUMAN and r2.gate_failed == "approval"
    rs.approval_gate().grant(x.experiment_id, actor=Actor.HUMAN)

    machine.emergency_stop(reason="human")     # approval granted, but latched
    r3 = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r3.outcome is RunOutcome.BLOCKED and r3.gate_failed == "emergency"
    assert spy.calls == 0
    conn.close()


def test_action_allowlist_is_session_scoped_and_clearance_intact(tmp_path):
    """J/M) Rejection is per-session data-free, and 3e clearance semantics
    (binding + single-use) still hold for a valid action."""
    conn, machine, rs, sid, path, settings, budget, runner, spy = _setup(tmp_path)
    other = ExperimentStore(conn, "other-session")
    with pytest.raises(InvalidActionType):
        other.create(_experiment("other-session", "exec.shell"))
    assert other.all() == [] and rs.experiments().all() == []

    x = ExperimentPlanner().plan(_hypothesis(rs), target_ref="app.example.com", auth=_auth())
    r = runner.run(x, target=_target(), policy=_policy(), scopes=_scopes(sid))
    assert r.outcome is RunOutcome.EXECUTED
    store = rs.experiments()
    store.set_fields(x.experiment_id, status=ExperimentStatus.FAILED.value)
    store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)
    with pytest.raises(ExperimentGateError):        # clearance still single-use
        store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
    conn.close()


# ---- architecture guard: no real network/subprocess in executor -------------

def test_executor_module_imports_no_forbidden_modules():
    import bugbounty_ai.research.executor as exmod
    tree = ast.parse(open(exmod.__file__, encoding="utf-8").read())
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    forbidden = {"socket", "subprocess", "os", "asyncio", "http", "http.client",
                 "urllib", "urllib.request", "ftplib", "telnetlib", "paramiko", "requests"}
    assert forbidden.isdisjoint(set(imported)), f"forbidden import in executor: {imported}"
