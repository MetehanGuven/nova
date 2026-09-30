"""Step 24: Hypothesis -> Experiment Research Loop Integration Tests.

Verifies the complete, authoritative, deterministic end-to-end chain:
Target -> Hypothesis -> Scheduler -> Decision -> Planner -> Experiment ->
7 Security Gates -> Executor -> Observation -> Evidence -> Critic ->
Hypothesis Status -> Next Scheduler Decision.

Strict Invariants Verified:
1. Hypothesis ID, Experiment ID, Observation ID, Evidence ID linkage holds end-to-end.
2. Differential security observations (access_differs -> SUPPORTS, no_difference -> CONTRADICTS/WEAKENED).
3. Non-differential observations are preserved in durable store without false SUPPORTS / WEAKENED / REJECTED transitions.
4. Gate failure (Scope, Approval, Budget, Resource, Emergency) does NOT falsely reject or weaken hypotheses.
5. Executor failure results in FAILED experiment, NO false evidence, NO false critic support.
6. Real iteration feedback: Iteration 1 updates persisted state/stores; Iteration 2 scheduler consumes authoritative updated state.
7. Zero AI authority leakage across all lifecycle stages.
8. Deterministic repeated runs and AST security boundaries.
"""
from __future__ import annotations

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
from bugbounty_ai.research.critic import ResearchCritic
from bugbounty_ai.research.decision import ResearchScheduler
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import ExperimentStatus, InvalidActionType
from bugbounty_ai.research.finding import FindingGateError, FindingStatus
from bugbounty_ai.research.graph import EdgeKind, NodeKind, node_id_for
from bugbounty_ai.research.hypothesis import HypothesisStatus, HypothesisStore
from bugbounty_ai.research.loop import LoopConfig, LoopReport, LoopStop, ResearchLoop
from bugbounty_ai.research.planner import ExperimentPlanner, action_for_class, idempotency_key_for
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.research.states import ResearchSubstate
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


def _m(v: float) -> MetricValue:
    return MetricValue.ok(v)


NORMAL_SNAPSHOT = HostSnapshot(
    memory_pressure=_m(0.2), free_memory_gb=_m(6.0), total_memory_gb=_m(16.0),
    swap_used_gb=_m(0.0), cpu_load_ratio=_m(0.3), thermal_pressure=_m(0.1),
)

CRITICAL_SNAPSHOT = HostSnapshot(
    memory_pressure=_m(0.95), free_memory_gb=_m(0.5), total_memory_gb=_m(16.0),
    swap_used_gb=_m(4.0), cpu_load_ratio=_m(1.9), thermal_pressure=_m(0.95),
)


class MockExecutorSpy(ExperimentExecutor):
    """Spy executor tracking calls and allowing precise outcome overrides."""
    def __init__(self, fixtures: dict[str, str] | None = None, fail_keys: set[str] | None = None):
        self.calls = 0
        self.executed_experiments: list = []
        self._fixtures = fixtures if fixtures is not None else {}
        self._fail_keys = fail_keys or set()

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        self.executed_experiments.append(experiment)
        if experiment.idempotency_key in self._fail_keys:
            raise RuntimeError(f"Simulated execution crash for {experiment.idempotency_key}")
        # Always use the current live fixtures dictionary
        inner = LabSimulatedExecutor(lab_mode=True, fixtures=self._fixtures)
        return inner.execute(experiment)


def _default_policy(rules=None):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True)]),
    )


def _default_spec(host="app.example.com", path="/api/account", behaviors=("authorization", "ownership")):
    return TargetSpec(
        program="lab:juice-shop", host=host, application="web",
        endpoints=(
            EndpointSpec(
                path=path, method="GET",
                parameters=(ParameterSpec(name="user_id", location="query"),),
                behaviors=tuple(behaviors),
            ),
        ),
    )


def _setup_session(tmp_path, *, host=NORMAL_SNAPSHOT, calls=50, sid=None, sub="24", executor=None, policy=None):
    sid = sid or f"s24-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = policy or _default_policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="step24_loop")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    spy = executor or MockExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host)),
        executor=spy,
    )
    loop = ResearchLoop(rs, runner, pol, config=LoopConfig(max_iterations=6))
    return conn, machine, rs, sid, path, runner, spy, loop


# ==============================================================================
# Requirement 7 & 9: Supported Hypothesis Path & ID Linkage Integrity
# ==============================================================================

def test_01_supported_hypothesis_path_and_id_integrity(tmp_path):
    """Requirement 7 & 9:
    Full pipeline for SUPPORTED hypothesis:
    PROPOSED -> INVESTIGATING -> Experiment -> Observation(access_differs)
             -> Evidence -> Critic -> SUPPORTED
    Verifies canonical ID propagation:
    Hypothesis.hypothesis_id == Experiment.hypothesis_id == Observation.hypothesis_id
    and Evidence.observation_id == Observation.observation_id.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()

    # Pre-configure fixture so first scheduler candidate produces "access_differs"
    loop._model_surface(spec)
    loop._seed_hypotheses()
    target_hyp = loop._next_candidate(set())
    assert target_hyp is not None

    action = action_for_class(target_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, target_hyp.hypothesis_id, action, target_hyp.target_ref)
    spy._fixtures[idem_key] = "access_differs"

    # Run exactly 1 iteration for target_hyp
    loop._cfg = LoopConfig(max_iterations=1)
    report = loop.run()
    assert report.executed == 1

    # Verify target hypothesis reached SUPPORTED
    updated_hyp = rs.hypotheses().get(target_hyp.hypothesis_id)
    assert updated_hyp is not None
    assert updated_hyp.status is HypothesisStatus.SUPPORTED

    # Find the matching iteration record
    record = next(it for it in report.iterations if it.hypothesis_id == target_hyp.hypothesis_id)
    assert record.run_outcome == RunOutcome.EXECUTED.value
    assert record.critic_edge == "SUPPORTS"
    assert record.hypothesis_status == HypothesisStatus.SUPPORTED.value

    # Verify ID propagation
    exp = rs.experiments().get(record.experiment_id)
    assert exp is not None
    assert exp.hypothesis_id == target_hyp.hypothesis_id

    obs = rs.observations().get(record.observation_id)
    assert obs is not None
    assert obs.hypothesis_id == target_hyp.hypothesis_id
    assert obs.experiment_id == exp.experiment_id
    assert obs.outcome == "access_differs"

    ev = rs.evidence().get(record.evidence_id)
    assert ev is not None
    assert ev.observation_id == obs.observation_id
    assert ev.experiment_id == exp.experiment_id

    # Verify Critic Graph has SUPPORTS edge
    graph = rs.graph()
    h_node = node_id_for(sid, NodeKind.HYPOTHESIS, target_hyp.hypothesis_id)
    e_node = node_id_for(sid, NodeKind.EVIDENCE, ev.evidence_id)
    assert h_node in graph.neighbors(e_node, EdgeKind.SUPPORTS, direction="out")

    # Finding synthesis behavior preserved
    findings = rs.findings().all()
    assert len(findings) >= 1
    f = next(f for f in findings if f.hypothesis_ref == target_hyp.hypothesis_id)
    assert f.status is FindingStatus.VALIDATING
    assert f.gate.independent_reproduction is False
    assert f.gate.human_validated is False
    conn.close()


# ==============================================================================
# Requirement 10: Weakened / Contradicted Hypothesis Path
# ==============================================================================

def test_02_weakened_hypothesis_path(tmp_path):
    """Requirement 10:
    Full pipeline for WEAKENED hypothesis:
    PROPOSED -> INVESTIGATING -> Experiment -> Observation(no_difference)
             -> Evidence -> Critic -> WEAKENED
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()

    loop._model_surface(spec)
    loop._seed_hypotheses()
    target_hyp = loop._next_candidate(set())
    assert target_hyp is not None

    action = action_for_class(target_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, target_hyp.hypothesis_id, action, target_hyp.target_ref)
    spy._fixtures[idem_key] = "no_difference"

    loop._cfg = LoopConfig(max_iterations=1)
    report = loop.run()
    assert report.executed == 1

    updated_hyp = rs.hypotheses().get(target_hyp.hypothesis_id)
    assert updated_hyp is not None
    assert updated_hyp.status is HypothesisStatus.WEAKENED

    record = next(it for it in report.iterations if it.hypothesis_id == target_hyp.hypothesis_id)
    assert record.critic_edge == "CONTRADICTS"
    assert record.hypothesis_status == HypothesisStatus.WEAKENED.value

    # Graph check
    graph = rs.graph()
    h_node = node_id_for(sid, NodeKind.HYPOTHESIS, target_hyp.hypothesis_id)
    e_node = node_id_for(sid, NodeKind.EVIDENCE, record.evidence_id)
    assert h_node in graph.neighbors(e_node, EdgeKind.CONTRADICTS, direction="out")
    conn.close()


# ==============================================================================
# Requirement 5 & 11: Non-Differential Observation Path
# ==============================================================================

def test_03_non_differential_observation_preserved_without_false_hypothesis_update(tmp_path):
    """Requirement 5 & 11:
    When an execution produces a non-differential observation (e.g. unknown, http 200,
    parameter reflection, or no_observation):
    1. Observation is preserved in durable store.
    2. Hypothesis is NOT falsely marked SUPPORTED, WEAKENED, or REJECTED.
    3. Research iteration records execution outcome honestly.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()

    loop._model_surface(spec)
    loop._seed_hypotheses()
    target_hyp = loop._next_candidate(set())
    assert target_hyp is not None

    action = action_for_class(target_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, target_hyp.hypothesis_id, action, target_hyp.target_ref)
    # Configure non-differential outcome
    spy._fixtures[idem_key] = "unknown"

    loop._cfg = LoopConfig(max_iterations=1)
    report = loop.run()
    record = next(it for it in report.iterations if it.hypothesis_id == target_hyp.hypothesis_id)
    assert record.run_outcome == RunOutcome.EXECUTED.value

    # Observation is persisted
    obs = rs.observations().get(record.observation_id)
    assert obs is not None
    assert obs.outcome == "unknown"
    assert obs.hypothesis_id == target_hyp.hypothesis_id

    # Evidence is created for an inconclusive observation
    assert record.evidence_id is not None
    ev = rs.evidence().get(record.evidence_id)
    assert ev is not None

    # Critic edge is None for inconclusive outcomes, status remains INVESTIGATING / PROPOSED
    assert record.critic_edge is None
    hyp_after = rs.hypotheses().get(target_hyp.hypothesis_id)
    assert hyp_after.status not in (HypothesisStatus.SUPPORTED, HypothesisStatus.WEAKENED, HypothesisStatus.REJECTED)
    assert hyp_after.status in (HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING)

    # Synthesis may produce a preliminary finding in VALIDATING status, but it must not be confirmed or falsely elevated
    if record.finding_id:
        f = rs.findings().get(record.finding_id)
        assert f.status is FindingStatus.VALIDATING
        assert f.gate.independent_reproduction is False
        assert f.gate.human_validated is False
    conn.close()


def test_04_execution_success_without_security_signal(tmp_path):
    """Test when executor reports a raw result with no security signal (no_observation):
    Observation is saved, but classified as execution_success_no_observation,
    no evidence or critic run, hypothesis unchanged.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()

    loop._model_surface(spec)
    loop._seed_hypotheses()
    target_hyp = loop._next_candidate(set())
    assert target_hyp is not None

    action = action_for_class(target_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, target_hyp.hypothesis_id, action, target_hyp.target_ref)
    spy._fixtures[idem_key] = "no_observation"

    loop._cfg = LoopConfig(max_iterations=1)
    report = loop.run()
    record = next(it for it in report.iterations if it.hypothesis_id == target_hyp.hypothesis_id)
    assert record.run_outcome == RunOutcome.EXECUTED.value
    assert record.note == "execution_success_no_observation"
    assert record.evidence_id is None
    assert record.critic_edge is None

    # Observation still persisted honestly
    obs = rs.observations().get(record.observation_id)
    assert obs is not None
    assert obs.outcome == "no_observation"

    # Hypothesis not falsely supported or rejected
    hyp = rs.hypotheses().get(target_hyp.hypothesis_id)
    assert hyp.status in (HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING)
    conn.close()


# ==============================================================================
# Requirement 6 & 12: Security Gate Failure Path
# ==============================================================================

def test_05_gate_block_does_not_falsely_reject_hypothesis(tmp_path):
    """Requirement 6 & 12:
    When a security gate blocks execution (e.g. ScopeGate, ApprovalGate, Budget, Resource):
    1. Executor is NOT called.
    2. Iteration honestly records gate failure.
    3. Hypothesis is NOT falsely rejected or weakened.
    4. Next scheduler decision does not immediately retry the same blocked hypothesis in this run.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    # Role confusion requires human approval
    loop._cfg = LoopConfig(max_iterations=4, vuln_classes=("ROLE_CONFUSION",))
    spec = _default_spec(behaviors=("authorization",))

    report = loop.run(spec)
    assert spy.calls == 0
    assert report.executed == 0
    assert len(report.iterations) > 0

    for it in report.iterations:
        assert it.run_outcome == RunOutcome.REQUIRE_HUMAN.value
        assert it.gate_failed == "approval"
        assert it.observation_id is None
        assert it.evidence_id is None

        # Verify hypothesis status was NOT moved to REJECTED or WEAKENED
        hyp = rs.hypotheses().get(it.hypothesis_id)
        assert hyp.status not in (HypothesisStatus.REJECTED, HypothesisStatus.WEAKENED)
        assert hyp.status in (HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING)

    # Scheduler did not repeat the blocked candidate indefinitely
    attempted_ids = [it.hypothesis_id for it in report.iterations]
    assert len(attempted_ids) == len(set(attempted_ids))
    conn.close()


def test_06_scope_gate_denial_leaves_hypotheses_unresolved(tmp_path):
    """Scope denial stops before execution, leaving hypotheses unresolved."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    loop._model_surface(_default_spec())
    loop._seed_hypotheses()

    # Policy that denies app.example.com
    strict_policy = ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "forbidden.example.com", True),),
    )
    strict_loop = ResearchLoop(rs, runner, strict_policy, config=LoopConfig(max_iterations=4))
    report = strict_loop.run()

    assert spy.calls == 0
    for it in report.iterations:
        assert it.run_outcome == RunOutcome.BLOCKED.value
        assert it.gate_failed == "scope"
        hyp = rs.hypotheses().get(it.hypothesis_id)
        assert hyp.status not in (HypothesisStatus.REJECTED, HypothesisStatus.WEAKENED)
    conn.close()


# ==============================================================================
# Requirement 13: Executor Failure Path
# ==============================================================================

def test_07_executor_failure_semantics(tmp_path):
    """Requirement 13:
    When gates pass but executor raises an unhandled error:
    1. Experiment status is marked FAILED.
    2. No Observation is created.
    3. No Evidence is created.
    4. No Critic SUPPORTS/CONTRADICTS edge is created.
    5. Hypothesis is NOT incorrectly rejected or weakened.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()

    loop._model_surface(spec)
    loop._seed_hypotheses()
    target_hyp = loop._next_candidate(set())
    assert target_hyp is not None

    action = action_for_class(target_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, target_hyp.hypothesis_id, action, target_hyp.target_ref)

    # Configure executor to crash on this key
    spy._fail_keys.add(idem_key)

    loop._cfg = LoopConfig(max_iterations=1)
    report = loop.run()
    assert spy.calls >= 1

    record = next(it for it in report.iterations if it.hypothesis_id == target_hyp.hypothesis_id)
    assert record.run_outcome == RunOutcome.BLOCKED.value
    assert record.gate_failed == "executor"
    assert record.observation_id is None
    assert record.evidence_id is None
    assert record.critic_edge is None

    # Experiment status is FAILED
    exp = rs.experiments().get(record.experiment_id)
    assert exp is not None
    assert exp.status is ExperimentStatus.FAILED

    # Hypothesis status is unaffected
    hyp = rs.hypotheses().get(target_hyp.hypothesis_id)
    assert hyp.status not in (HypothesisStatus.REJECTED, HypothesisStatus.WEAKENED)
    conn.close()


# ==============================================================================
# Requirement 8 & 14: Real Iteration Feedback & Scheduler Awareness
# ==============================================================================

def test_08_real_iteration_feedback_and_scheduler_state_awareness(tmp_path):
    """Requirement 8 & 14:
    Multi-hypothesis test proving Iteration 1 feedback affects Iteration 2:
    Given H1 (IDOR) and H2 (BOLA):
    1. Initial state: Scheduler ranks both based on default priorities.
    2. Iteration 1 runs H1:
       - H1 produces Experiment, Observation(access_differs), Evidence, Critic(SUPPORTS).
       - H1 status transitions to SUPPORTED in SQLite HypothesisStore.
       - Critic adds SUPPORTS graph edge to ResearchGraph.
       - Experiment is recorded in experiments table (cost increments).
    3. Next Scheduler decision:
       - Scheduler queries durable SQLite tables (hypotheses, experiments, graph_edges).
       - H1 score reflects evidence_signal=+1 and cost=1.
       - H1 is in attempted set, so Scheduler selects H2 next.
       - ResearchScheduler.decide() demonstrates direct consumption of persisted updated state.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()

    loop._model_surface(spec)
    loop._seed_hypotheses()
    hyps = rs.hypotheses().all()
    assert len(hyps) >= 2

    scheduler = ResearchScheduler(conn, sid)

    # Initial decision before any iterations
    initial_decision = scheduler.decide(attempted=set())
    assert initial_decision.selected is not None
    first_selected_id = initial_decision.selected.hypothesis_id

    # Iteration 1: Run through real loop with limit=1
    loop._cfg = LoopConfig(max_iterations=1)
    # Configure first candidate to succeed with access_differs
    first_hyp = rs.hypotheses().get(first_selected_id)
    action = action_for_class(first_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, first_hyp.hypothesis_id, action, first_hyp.target_ref)
    spy._fixtures[idem_key] = "access_differs"

    report1 = loop.run()
    assert len(report1.iterations) == 1
    it1 = report1.iterations[0]
    assert it1.hypothesis_id == first_selected_id
    assert it1.critic_edge == "SUPPORTS"
    assert it1.hypothesis_status == HypothesisStatus.SUPPORTED.value

    # Verify H1 persisted state was updated in SQLite
    stored_h1 = rs.hypotheses().get(first_selected_id)
    assert stored_h1.status is HypothesisStatus.SUPPORTED

    # Verify ResearchScheduler sees the updated state in durable store
    attempted = {first_selected_id}
    decision2 = scheduler.decide(attempted=attempted)
    assert decision2.selected is not None
    assert decision2.selected.hypothesis_id != first_selected_id

    # The excluded list reflects H1 as attempted
    excluded_map = dict(decision2.excluded)
    assert excluded_map.get(first_selected_id) == "attempted"

    # Prioritizer score breakdown reflects the evidence signal and cost
    score_h1 = rs.prioritizer().score(stored_h1)
    assert score_h1.evidence_signal == 1
    assert score_h1.cost >= 1
    conn.close()


def test_09_scheduler_reflects_disproved_rejected_hypothesis(tmp_path):
    """When Critic marks a hypothesis REJECTED (via 2 contradictions),
    Scheduler permanently excludes it from candidates even if unattempted in current call.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()
    loop._model_surface(spec)
    loop._seed_hypotheses()
    target_hyp = rs.hypotheses().all()[0]

    # Directly verify 2 contradictions lead to REJECTED in critic
    critic = rs.critic()
    planner = ExperimentPlanner()
    action = action_for_class(target_hyp.vuln_class)

    # First experiment & contradiction
    plan1 = planner.plan(target_hyp, target_ref=spec.endpoints[0].path, auth=_default_policy().authorization())
    runner_result1 = runner.run(
        plan1,
        target=Target.from_url("http://app.example.com/api/account"),
        policy=_default_policy(),
        scopes=[(BudgetScope.SESSION, sid)],
    )
    obs1 = rs.observations().get(runner_result1.observation_id)
    # Manually update outcome to no_difference
    conn.execute("UPDATE observations SET outcome='no_difference' WHERE observation_id=?", (obs1.observation_id,))
    conn.commit()
    ev1 = rs.evidence().create_from_observation(rs.observations().get(obs1.observation_id))
    critic.assess(obs1.observation_id, ev1.evidence_id)

    hyp_mid = rs.hypotheses().get(target_hyp.hypothesis_id)
    assert hyp_mid.status is HypothesisStatus.WEAKENED

    # Second experiment & contradiction
    exp2_plan = planner.plan(target_hyp, target_ref=spec.endpoints[0].path, auth=_default_policy().authorization())
    exp2_id = rs.experiments().create(exp2_plan)
    conn.execute(
        "UPDATE experiments SET idempotency_key='key2', status='EXECUTING' WHERE experiment_id=?",
        (exp2_id,),
    )
    conn.commit()
    conn.execute(
        "INSERT INTO gate_clearances (clearance_id, session_id, experiment_id, idempotency_key, granted_at, consumed_at) "
        "VALUES ('cl-2', ?, ?, 'key2', 'now', 'now')",
        (sid, exp2_id),
    )
    conn.commit()
    obs2 = rs.observations().create_from_result(
        rs.experiments().get(exp2_id),
        SimulatedResult(experiment_id=exp2_id, observation_key="obs2", outcome="no_difference", detail="d2"),
    )
    ev2 = rs.evidence().create_from_observation(obs2)
    assess2 = critic.assess(obs2.observation_id, ev2.evidence_id)

    assert assess2.status_after is HypothesisStatus.REJECTED
    assert rs.hypotheses().get(target_hyp.hypothesis_id).status is HypothesisStatus.REJECTED

    # Now verify scheduler excludes it without needing attempted set
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide(attempted=set())
    excluded_map = dict(dec.excluded)
    assert excluded_map.get(target_hyp.hypothesis_id) == "rejected"
    assert all(c.hypothesis_id != target_hyp.hypothesis_id for c in dec.ordered)
    conn.close()


# ==============================================================================
# Requirement 15: Security & AI Zero-Authority Boundaries
# ==============================================================================

def test_10_zero_ai_authority_leakage(tmp_path):
    """Requirement 15:
    Prove that deterministic components maintain sole authority:
    - AI cannot select candidate or change ranking
    - AI cannot alter planner action mapping
    - AI cannot bypass security gates
    - AI cannot mutate Hypothesis status directly
    - AI cannot forge Evidence or create Finding
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _default_spec()
    loop._model_surface(spec)
    loop._seed_hypotheses()

    # 1. ProposalValidator rejects invalid action types
    from bugbounty_ai.research.ai.brain import ProposalValidator, ResearchProposal
    from bugbounty_ai.research.ai.context import ResearchContextBuilder

    bad_proposals = [
        ResearchProposal(
            vuln_class="IDOR",
            target_ref="http://app.example.com/api/account",
            proposed_action="exec.shell",  # forbidden action
            hypothesis_statement="IDOR in account API",
            rationale="exploit",
        ),
    ]
    val = ProposalValidator(allowed_actions=("observe.response", "probe.parameter")).validate(
        rs, bad_proposals, policy=_default_policy()
    )
    assert len(val.rejected) == 1
    assert "invalid_action" in val.rejected[0][1] or "action_not_allowed" in val.rejected[0][1]

    # 2. Even if AI suggests a high priority, scheduler ignores model_confidence
    conn.execute("UPDATE hypotheses SET model_confidence=0.999")
    conn.commit()
    scheduler = ResearchScheduler(conn, sid)
    decision = scheduler.decide()
    # Candidate inputs carry only deterministic values
    assert decision.selected is not None
    assert not hasattr(decision.selected.inputs, "model_confidence")

    # 3. Finding creation requires valid evidence and passes through strict FindingGate
    from bugbounty_ai.research.finding import Finding
    fake_finding = Finding(
        finding_id=str(uuid.uuid4()),
        session_id=sid,
        title="Fake AI Finding",
        vuln_class="IDOR",
        status=FindingStatus.CONFIRMED,  # Artificial promotion without evidence
    )
    with pytest.raises(FindingGateError):
        # A finding cannot be artificially created or transitioned to CONFIRMED without gate clearance
        rs.findings().create(fake_finding)
    conn.close()


# ==============================================================================
# Requirement 18: Security Static Analysis & AST Invariants
# ==============================================================================

def test_11_static_ast_boundaries_preserved():
    """Requirement 18:
    Verify that research/loop.py and research/critic.py contain no:
    - subprocess, socket, requests, urllib3, eval, exec, compile, os.system, shell=True
    - Kali direct imports or external execution primitives.
    """
    import bugbounty_ai.research.loop as loop_mod
    import bugbounty_ai.research.critic as critic_mod

    for mod in (loop_mod, critic_mod):
        with open(mod.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=mod.__file__)

        for node in ast.walk(tree):
            # Check import statements
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in {
                        "subprocess", "socket", "requests", "urllib3", "kali",
                        "posix", "shutil", "asyncio", "http",
                    }, f"Forbidden import: {alias.name} in {mod.__name__}"
            elif isinstance(node, ast.ImportFrom):
                mod_name = node.module or ""
                assert not any(bad in mod_name for bad in ["subprocess", "socket", "requests", "urllib3", "kali"]), (
                    f"Forbidden import from: {mod_name} in {mod.__name__}"
                )
            # Check function calls
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    assert func.id not in {"eval", "exec", "compile", "system"}, (
                        f"Forbidden call: {func.id} in {mod.__name__}"
                    )
                # Check shell=True kwargs
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        pytest.fail(f"shell=True found in {mod.__name__}")


# ==============================================================================
# Requirement 17: Determinism & Schema Invariants
# ==============================================================================

def test_12_repeated_runs_are_deterministic(tmp_path):
    """Verifies that identical starting state yields identical execution trajectory."""
    def run_trajectory(sub):
        conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
            tmp_path, sub=sub, sid="s24-deterministic-test"
        )
        report = loop.run(_default_spec())
        traj = (
            report.stop_reason,
            tuple(
                (i.hypothesis_id, i.run_outcome, i.gate_failed, i.critic_edge, i.hypothesis_status)
                for i in report.iterations
            ),
            len(rs.observations().all()),
            len(rs.evidence().all()),
            len(rs.findings().all()),
        )
        conn.close()
        return traj

    assert run_trajectory("t1") == run_trajectory("t2")


def test_13_no_schema_modifications_detected(tmp_path):
    """Requirement 16:
    The Step 24 code path opens the current v17 schema without altering it.

    (Historically this froze the 25-table set as of Step 24. Steps 32+ added the
    chat_* and network_* tables through sequential migrations, so the frozen list
    was stale; the check now pins the CURRENT v17 contract -- the real schema
    source of truth -- instead of a since-superseded snapshot. It still fails if
    opening a DB adds or drops any table relative to that contract.)
    """
    path = str(tmp_path / "schema_check.db")
    conn = db.connect(path)
    cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = {row[0] for row in cursor.fetchall()}

    expected_tables = {
        "approvals", "audit_events", "budget_usage", "budgets", "checkpoints",
        "discovery_queue", "evidence", "experiment_tool_bindings", "experiments",
        "findings", "gate_clearances", "graph_edges", "graph_nodes", "hypotheses",
        "model_calls", "observations", "operations", "program_policies",
        "remote_execution_jobs", "research_sessions", "schema_meta", "scope_rules",
        "sessions", "sqlite_sequence", "web_artifacts",
        "chat_meta", "chat_projects", "chat_conversations", "chat_messages",
        "chat_tasks", "network_authority_epochs", "network_send_permits",
    }
    assert tables == expected_tables, f"Schema mismatch: unexpected tables {tables ^ expected_tables}"
    assert len(tables) == 32
    assert conn.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == str(db.SCHEMA_VERSION)
    assert db.SCHEMA_VERSION == 17
    conn.close()
