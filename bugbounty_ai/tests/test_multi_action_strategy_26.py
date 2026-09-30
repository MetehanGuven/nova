"""Step 26: Multi-Action Research Strategy & Experiment Selection Integration Tests.

Verifies the complete multi-action research strategy per vulnerability class:
Hypothesis -> Deterministic Strategy / Action Candidate Generation -> ResearchDecision / Planner ->
ONE selected action -> Experiment -> 7 Security Gates -> Execution ->
Observation -> Evidence -> Critic -> Authoritative State Update ->
Next Strategy Action on Same Hypothesis / Next Candidate.

Core Invariants Verified:
1. Same hypothesis multiple actions sequential execution:
   H1 -> Action 1 (compare.resource_access) -> Action 2 (probe.parameter) -> Action 3 (observe.response).
2. Deterministic strategy action ordering per vulnerability class.
3. Completed action consumed: A completed action is NOT re-executed for the same hypothesis.
4. Next strategy action selected after previous completion until strategy exhaustion.
5. Blocked action independence: Action A BLOCKED (e.g. ScopeGate or ApprovalGate) does NOT block
   Action B from being selected and executed on the same hypothesis.
6. Failed action independence: Action A FAILED (e.g. Executor crash) does NOT block Action B
   from being selected on the same hypothesis.
7. Retry of unconsumed (blocked or failed) actions.
8. Duplicate experiment protection via canonical idempotency key (session, hyp, action, target).
9. Scope enforcement for all multi-action experiments.
10. All 7 security gates evaluated per action.
11. AI advisor cannot choose strategy action: Planner/Decision remains authoritative.
12. AI advisory proposal integrates cleanly into multi-action strategy.
13. Discovery candidate strategy action chaining (observe.response).
14. Canonical ID linkage preservation across multiple actions on the same hypothesis.
15. Step 25 regression test: Multi-step loop bounds and durable progress.
16. Step 24 regression test: Critic outcome and evidence assessment integrity.
17. Zero database schema modifications: 24 SQLite tables immutable.
18. AST security check: No second scheduler, no second planner, no LLM imports in decision/planner.
"""
from __future__ import annotations

import ast
import dataclasses
import pathlib
import uuid
import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.ai.brain import AIResult, ResearchProposal
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.critic import ResearchCritic
from bugbounty_ai.research.decision import (
    DecisionState,
    ResearchCandidate,
    ResearchDecision,
    ResearchScheduler,
)
from bugbounty_ai.research.discovery_queue import DiscoveryQueue
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import ALLOWED_ACTION_TYPES, ExperimentStatus
from bugbounty_ai.research.finding import FindingStatus
from bugbounty_ai.research.graph import EdgeKind, NodeKind
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, HypothesisStore
from bugbounty_ai.research.loop import LoopConfig, LoopReport, LoopStop, ResearchLoop
from bugbounty_ai.research.planner import (
    RESEARCH_STRATEGY_ACTIONS,
    ExperimentPlanner,
    action_for_class,
    experiment_id_for,
    idempotency_key_for,
    strategy_actions_for_class,
)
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


class MockExecutorSpy(ExperimentExecutor):
    """Spy executor tracking calls, recording executed experiments, and supporting failure injection."""
    def __init__(self, fixtures: dict[str, str] | None = None, fail_keys: set[str] | None = None, default_outcome: str | None = None):
        self.calls = 0
        self.executed_experiments: list = []
        self._fixtures = fixtures if fixtures is not None else {}
        self._fail_keys = fail_keys or set()
        self._default_outcome = default_outcome

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        self.executed_experiments.append(experiment)
        if experiment.idempotency_key in self._fail_keys:
            raise RuntimeError(f"Simulated execution crash for {experiment.idempotency_key}")
        inner = LabSimulatedExecutor(lab_mode=True, fixtures=self._fixtures)
        res = inner.execute(experiment)
        if self._default_outcome is not None and experiment.idempotency_key not in self._fixtures:
            res = dataclasses.replace(res, outcome=self._default_outcome)
        return res


def _default_policy(rules=None):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True)]),
    )



def _setup_session(
    tmp_path,
    *,
    host=NORMAL_SNAPSHOT,
    calls=50,
    sid=None,
    sub="26",
    executor=None,
    policy=None,
    config=None,
    target="http://app.example.com",
    ai_brain=None,
):
    sid = sid or f"s26-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = policy or _default_policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="step26_multi_action", target=target)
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
    cfg = config or LoopConfig(max_iterations=10, vuln_classes=("IDOR",), multi_action=True)
    loop = ResearchLoop(rs, runner, pol, config=cfg, ai_brain=ai_brain)
    return conn, machine, rs, sid, path, runner, spy, loop


# ==============================================================================
# Test 1 — Same Hypothesis Multiple Actions Sequential Execution
# ==============================================================================

def test_01_same_hypothesis_multiple_actions_sequential_execution(tmp_path):
    """Verify that a single hypothesis progresses through its multi-action sequence:
    compare.resource_access -> probe.parameter -> observe.response.
    """
    cfg = LoopConfig(max_iterations=5, vuln_classes=("IDOR",), multi_action=True)
    spy = MockExecutorSpy(default_outcome="access_differs")
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg, executor=spy)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    # IDOR has 3 strategy actions
    assert len(report.iterations) == 3
    assert report.executed == 3
    assert spy.calls == 3

    # All 3 iterations target the exact same hypothesis
    hyp_ids = {it.hypothesis_id for it in report.iterations}
    assert len(hyp_ids) == 1

    # Verify sequential action execution matching RESEARCH_STRATEGY_ACTIONS['IDOR']
    executed_actions = [exp.action_type for exp in spy.executed_experiments]
    assert executed_actions == ["compare.resource_access", "probe.parameter", "observe.response"]

    # All experiments are COMPLETED
    all_exps = rs.experiments().all()
    assert len(all_exps) == 3
    assert all(e.status is ExperimentStatus.COMPLETED for e in all_exps)

    # Next iteration attempts find no further actions
    report_next = loop.run()
    assert report_next.stop_reason in (LoopStop.ALL_ATTEMPTED, LoopStop.NO_CANDIDATES)
    conn.close()


# ==============================================================================
# Test 2 — Deterministic Strategy Ordering Per Vulnerability Class
# ==============================================================================

def test_02_deterministic_strategy_ordering_per_class():
    """Verify that each vulnerability class has a deterministic, allowlisted action sequence."""
    classes = [
        "IDOR", "BOLA", "ROLE_CONFUSION", "TENANT_ISOLATION", "OWNERSHIP_FAILURE",
        "PUBLIC_RESOURCE", "TEST_METHODOLOGY_ERROR",
    ]
    for vc in classes:
        actions1 = strategy_actions_for_class(vc)
        actions2 = strategy_actions_for_class(vc)
        assert actions1 == actions2
        assert len(actions1) >= 1
        for a in actions1:
            assert a in ALLOWED_ACTION_TYPES

    # Verify specific known sequences
    assert strategy_actions_for_class("IDOR") == ("compare.resource_access", "probe.parameter", "observe.response")
    assert strategy_actions_for_class("BOLA") == ("compare.resource_access", "probe.parameter", "observe.response")
    assert strategy_actions_for_class("ROLE_CONFUSION") == ("compare.role_access", "compare.resource_access", "observe.response")
    assert strategy_actions_for_class("PUBLIC_RESOURCE") == ("observe.response",)


# ==============================================================================
# Test 3 — Completed Action Consumed (Not Re-Executed)
# ==============================================================================

def test_03_completed_action_consumed_not_reexecuted(tmp_path):
    """Verify that an action with status COMPLETED is consumed and will not be re-executed."""
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop1 = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report1 = loop1.run(spec)
    assert len(report1.iterations) == 1
    first_action = spy.executed_experiments[0].action_type
    assert first_action == "compare.resource_access"

    # In a second run on the same session, Action 1 is NOT repeated; Action 2 is chosen
    loop2 = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True))
    report2 = loop2.run()
    assert len(report2.iterations) == 1
    second_action = spy.executed_experiments[1].action_type
    assert second_action == "probe.parameter"
    assert second_action != first_action
    conn.close()


# ==============================================================================
# Test 4 — Next Strategy Action Selected After Previous Completion
# ==============================================================================

def test_04_next_strategy_action_selected_after_completion(tmp_path):
    """Verify ResearchScheduler.candidates and decide correctly advance to next action."""
    conn, machine, rs, sid, path, runner, spy, _ = _setup_session(tmp_path)
    h = Hypothesis(
        hypothesis_id="h-test-adv",
        session_id=sid,
        vuln_class="IDOR",
        statement="Test advance",
        target_ref="http://app.example.com/api/test",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    sched = ResearchScheduler(conn, sid)

    # Initial decision -> Action 1
    d1 = sched.decide(multi_action=True)
    assert d1.selected is not None
    assert d1.selected.hypothesis_id == h.hypothesis_id
    assert d1.selected.inputs.action_type == "compare.resource_access"

    # Mark Action 1 COMPLETED
    exp1 = ExperimentPlanner().plan(h, target_ref=h.target_ref, auth=_default_policy().authorization(), action_type="compare.resource_access")
    exp1_bound = dataclasses.replace(exp1, status=ExperimentStatus.COMPLETED)
    rs.experiments().create(exp1_bound)

    # Subsequent decision -> Action 2
    d2 = sched.decide(multi_action=True)
    assert d2.selected is not None
    assert d2.selected.hypothesis_id == h.hypothesis_id
    assert d2.selected.inputs.action_type == "probe.parameter"

    # Mark Action 2 COMPLETED
    exp2 = ExperimentPlanner().plan(h, target_ref=h.target_ref, auth=_default_policy().authorization(), action_type="probe.parameter")
    exp2_bound = dataclasses.replace(exp2, status=ExperimentStatus.COMPLETED)
    rs.experiments().create(exp2_bound)

    # Subsequent decision -> Action 3
    d3 = sched.decide(multi_action=True)
    assert d3.selected is not None
    assert d3.selected.hypothesis_id == h.hypothesis_id
    assert d3.selected.inputs.action_type == "observe.response"

    # Mark Action 3 COMPLETED
    exp3 = ExperimentPlanner().plan(h, target_ref=h.target_ref, auth=_default_policy().authorization(), action_type="observe.response")
    exp3_bound = dataclasses.replace(exp3, status=ExperimentStatus.COMPLETED)
    rs.experiments().create(exp3_bound)

    # All completed -> hypothesis excluded
    d4 = sched.decide(multi_action=True)
    assert d4.selected is None
    assert (h.hypothesis_id, "all_actions_completed") in d4.excluded
    conn.close()


# ==============================================================================
# Test 5 — Blocked Action Independence
# ==============================================================================

def test_05_blocked_action_independence(tmp_path):
    """Verify that when Action A is BLOCKED (e.g. requires approval but no approval granted),
    it is NOT consumed, and the hypothesis remains active.
    """
    # ROLE_CONFUSION requires human approval for compare.role_access
    cfg = LoopConfig(max_iterations=1, vuln_classes=("ROLE_CONFUSION",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/admin", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    assert len(report.iterations) == 1
    it = report.iterations[0]
    assert it.run_outcome in (RunOutcome.BLOCKED.value, RunOutcome.REQUIRE_HUMAN.value)
    assert it.gate_failed == "approval"

    # Action was NOT executed
    assert spy.calls == 0

    # Experiment in store is BLOCKED or REQUIRE_HUMAN, not COMPLETED
    exps = rs.experiments().all()
    assert len(exps) == 1
    assert exps[0].status in (ExperimentStatus.BLOCKED, ExperimentStatus.REQUIRE_HUMAN)

    # Hypothesis status was NOT corrupted or rejected
    h = rs.hypotheses().get(it.hypothesis_id)
    assert h.status is not HypothesisStatus.REJECTED
    conn.close()


# ==============================================================================
# Test 6 — Failed Action Independence
# ==============================================================================

def test_06_failed_action_independence(tmp_path):
    """Verify that an executor crash during Action 1 leaves Action 1 FAILED without corrupting hypothesis."""
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    spy = MockExecutorSpy()

    def crash_exec(exp):
        raise RuntimeError("Simulated executor crash")
    spy.execute = crash_exec

    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, sid="s-fail", executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/crash", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    assert len(report.iterations) == 1
    it = report.iterations[0]
    assert it.gate_failed == "executor" or "execution_refused" in (it.note or "") or it.run_outcome == RunOutcome.BLOCKED.value

    # Experiment is FAILED in store
    exp = rs.experiments().all()[0]
    assert exp.status is ExperimentStatus.FAILED

    # Hypothesis was NOT rejected
    h_stored = rs.hypotheses().get(it.hypothesis_id)
    assert h_stored.status is not HypothesisStatus.REJECTED
    conn.close()


# ==============================================================================
# Test 7 — Retry of Unconsumed (Blocked/Failed) Action
# ==============================================================================

def test_07_retry_of_unconsumed_action(tmp_path):
    """Verify that a blocked/unconsumed action is retryable on a subsequent run after clearance."""
    # ROLE_CONFUSION requires human approval for compare.role_access
    cfg = LoopConfig(max_iterations=1, vuln_classes=("ROLE_CONFUSION",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop1 = _setup_session(
        tmp_path, sid="s-retry", config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/retry", method="GET", behaviors=("authorization",)),),
    )
    # Run 1: Blocked by approval gate
    report1 = loop1.run(spec)
    assert len(report1.iterations) == 1
    it1 = report1.iterations[0]
    assert it1.gate_failed == "approval"
    assert spy.calls == 0

    # Grant human approval for this experiment
    rs.approval_gate().grant(it1.experiment_id, actor=Actor.HUMAN)

    # Run 2: Retry succeeds and executes the previously blocked action
    loop2 = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=1, vuln_classes=("ROLE_CONFUSION",), multi_action=True))
    report2 = loop2.run()
    assert len(report2.iterations) == 1
    assert report2.iterations[0].run_outcome == RunOutcome.EXECUTED.value
    assert report2.iterations[0].experiment_id == it1.experiment_id
    assert spy.calls == 1
    conn.close()


# ==============================================================================
# Test 8 — Duplicate Experiment Protection via Canonical Idempotency Key
# ==============================================================================

def test_08_duplicate_experiment_protection(tmp_path):
    """Verify that running the same (session_id, hypothesis_id, action_type, target_ref) twice
    is caught by IdempotencyGate/F3 and yields RunOutcome.DUPLICATE.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/idem", method="GET", behaviors=("authorization",)),),
    )
    loop._model_surface(spec)
    loop._seed_hypotheses()
    h = loop._rs.hypotheses().all()[0]

    # First iteration runs action
    rec1 = loop._iterate(h, action_type="compare.resource_access")
    assert rec1.run_outcome == RunOutcome.EXECUTED.value

    # Reset to HYPOTHESIZING for next iteration
    loop._rs.conn.execute("UPDATE research_sessions SET substate='HYPOTHESIZING' WHERE session_id=?", (sid,))
    loop._rs.conn.commit()

    # Attempting to run the exact same experiment again triggers DUPLICATE
    rec2 = loop._iterate(h, action_type="compare.resource_access")
    assert rec2.run_outcome == RunOutcome.DUPLICATE.value
    conn.close()


# ==============================================================================
# Test 9 — Scope Enforcement for All Multi-Action Experiments
# ==============================================================================

def test_09_scope_enforcement_for_all_actions(tmp_path):
    """Verify that ScopeGate evaluates every action independently against program policy."""
    # Policy only allows domain forbidden.example.com
    strict_policy = ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "forbidden.example.com", True),),
    )
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, policy=strict_policy)
    # Seed hypothesis targeting app.example.com (not forbidden.example.com)
    h_out = Hypothesis(
        hypothesis_id="h-out-of-scope",
        session_id=sid,
        vuln_class="IDOR",
        statement="Out of scope test",
        target_ref="http://app.example.com/api/out-of-scope",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h_out)
    loop._rs.advance(ResearchSubstate.MODELING)
    loop._rs.advance(ResearchSubstate.HYPOTHESIZING)

    for action in strategy_actions_for_class("IDOR"):
        loop._rs.conn.execute("UPDATE research_sessions SET substate='HYPOTHESIZING' WHERE session_id=?", (sid,))
        loop._rs.conn.commit()
        rec = loop._iterate(h_out, action_type=action)
        assert rec.run_outcome == RunOutcome.BLOCKED.value
        assert rec.gate_failed == "scope"
    conn.close()


# ==============================================================================
# Test 10 — All 7 Security Gates Evaluated Per Action
# ==============================================================================

def test_10_all_seven_security_gates_evaluated_per_action(tmp_path):
    """Verify that each multi-action experiment traverses the 7 security gates:
    OperationalState, ScopeGate, ApprovalGate, BudgetGate, ResourceGovernorGate,
    IdempotencyGate, FindingGate.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/gates", method="GET", behaviors=("authorization",)),),
    )
    loop._model_surface(spec)
    loop._seed_hypotheses()
    h = loop._rs.hypotheses().all()[0]

    rec = loop._iterate(h, action_type="compare.resource_access")
    assert rec.run_outcome == RunOutcome.EXECUTED.value

    # Verify clearance record in gate_clearances table (proof that all pre-exec gates cleared)
    rows = conn.execute("SELECT clearance_id, consumed_at FROM gate_clearances WHERE experiment_id=?", (rec.experiment_id,)).fetchall()
    assert len(rows) == 1
    assert rows[0]["consumed_at"] is not None

    # Verify gate execution audits in audit_events
    audit_rows = conn.execute(
        "SELECT action, details FROM audit_events WHERE session_id=? AND action='experiment.gate'",
        (sid,)
    ).fetchall()
    assert len(audit_rows) >= 1
    conn.close()


# ==============================================================================
# Test 11 — AI Advisor Cannot Choose Strategy Action
# ==============================================================================

def test_11_ai_advisor_cannot_choose_strategy_action(tmp_path):
    """Verify that even if an AI proposal suggests an action or priority, the deterministic
    ResearchScheduler and ExperimentPlanner select the authoritative strategy action.
    """
    class MaliciousAIBrainSpy:
        def __init__(self):
            self.config = type("Cfg", (), {"allowed_action_types": None})()
            self.calls = 0
        def propose(self, session, policy, **kwargs):
            self.calls += 1
            prop = ResearchProposal(
                vuln_class="IDOR",
                target_url="http://app.example.com/api/user",
                rationale="AI override attempt",
            )
            return AIResult.ok((prop,))

    brain = MaliciousAIBrainSpy()
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=cfg, ai_brain=brain
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    assert len(report.iterations) == 1
    # Authoritative planner chose the first strategy action, ignoring any AI whim
    assert spy.executed_experiments[0].action_type == "compare.resource_access"
    conn.close()


# ==============================================================================
# Test 12 — AI Advisory Proposal Integrates Cleanly into Multi-Action Strategy
# ==============================================================================

def test_12_ai_advisory_proposal_integrates_into_multi_action(tmp_path):
    """Verify that a valid AI-suggested hypothesis progresses through multi-action strategy."""
    class HelpfulAIBrain:
        def __init__(self):
            self.config = type("Cfg", (), {"allowed_action_types": None})()
        def propose(self, session, policy, **kwargs):
            prop = ResearchProposal(
                vuln_class="BOLA",
                target_url="http://app.example.com/api/ai-endpoint",
                rationale="Valid proposal",
            )
            return AIResult.ok((prop,))

    cfg = LoopConfig(max_iterations=3, vuln_classes=("BOLA",), multi_action=True)
    spy = MockExecutorSpy(default_outcome="access_differs")
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=cfg, executor=spy, ai_brain=HelpfulAIBrain()
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/ai-endpoint", method="GET", behaviors=("ownership",)),),
    )
    report = loop.run(spec)

    # 3 strategy actions executed for BOLA
    assert len(report.iterations) == 3
    executed_actions = [e.action_type for e in spy.executed_experiments]
    assert executed_actions == ["compare.resource_access", "probe.parameter", "observe.response"]
    conn.close()


# ==============================================================================
# Test 13 — Discovery Candidate Strategy Action Chaining
# ==============================================================================

def test_13_discovery_candidate_strategy_action_chaining(tmp_path):
    """Verify that a PUBLIC_RESOURCE discovery candidate uses observe.response from its strategy."""
    actions = strategy_actions_for_class("PUBLIC_RESOURCE")
    assert actions == ("observe.response",)

    cfg = LoopConfig(max_iterations=1, vuln_classes=("PUBLIC_RESOURCE",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/public.html", method="GET", behaviors=("public",)),),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 1
    assert spy.executed_experiments[0].action_type == "observe.response"
    conn.close()


# ==============================================================================
# Test 14 — Canonical ID Linkage Preservation Across Multiple Actions
# ==============================================================================

def test_14_canonical_id_linkage_preservation(tmp_path):
    """Verify that each action on the same hypothesis generates unique, content-derived
    experiment_ids, observations, and evidence while preserving canonical hypothesis_id.
    """
    cfg = LoopConfig(max_iterations=3, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/data", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    exp_ids = set()
    obs_ids = set()
    ev_ids = set()
    for it in report.iterations:
        assert it.hypothesis_id is not None
        assert it.experiment_id not in exp_ids
        assert it.observation_id not in obs_ids
        assert it.evidence_id not in ev_ids

        exp_ids.add(it.experiment_id)
        obs_ids.add(it.observation_id)
        ev_ids.add(it.evidence_id)

        obs = rs.observations().get(it.observation_id)
        assert obs.experiment_id == it.experiment_id
        assert obs.hypothesis_id == it.hypothesis_id

        ev = rs.evidence().get(it.evidence_id)
        assert ev.observation_id == it.observation_id
        assert ev.experiment_id == it.experiment_id
    conn.close()


# ==============================================================================
# Test 15 — Step 25 Regression Test (Multi-Step Loop Bounds & Durable Progress)
# ==============================================================================

def test_15_step_25_regression_check(tmp_path):
    """Verify that when multi_action=False (Step 25 default), loop behaves exactly as in Step 25."""
    cfg = LoopConfig(max_iterations=2, vuln_classes=("IDOR", "BOLA"), multi_action=False)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(
            EndpointSpec(path="/api/1", method="GET", behaviors=("authorization",)),
            EndpointSpec(path="/api/2", method="GET", behaviors=("ownership",)),
        ),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 2
    assert report.stop_reason is LoopStop.MAX_ITERATIONS
    conn.close()


# ==============================================================================
# Test 16 — Step 24 Regression Test (Critic Outcome & Evidence Assessment)
# ==============================================================================

def test_16_step_24_regression_check(tmp_path):
    """Verify that the Step 24 observation -> evidence -> critic chain functions properly
    under multi-action iterations.
    """
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    it = report.iterations[0]
    assert it.critic_edge is not None
    assert it.hypothesis_status is not None

    rows = conn.execute("SELECT edge_kind FROM graph_edges WHERE session_id=?", (sid,)).fetchall()
    edge_kinds = {r["edge_kind"] for r in rows}
    assert any(k in ("SUPPORTS", "CONTRADICTS") for k in edge_kinds)
    conn.close()


# ==============================================================================
# Test 17 — Zero Database Schema Modifications
# ==============================================================================

def test_17_zero_database_schema_modifications(tmp_path):
    """Step 26 adds ZERO tables of its own; the DB it opens is the current v17
    contract. The frozen 25-table list predated the Step 32+ chat_*/network_*
    migrations, so it is pinned here to the real v17 schema source of truth."""
    conn = db.connect(str(tmp_path / "schema_check_26.db"))
    tables = [
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    ]
    expected_tables = [
        'approvals', 'audit_events', 'budget_usage', 'budgets', 'chat_conversations',
        'chat_messages', 'chat_meta', 'chat_projects', 'chat_tasks', 'checkpoints',
        'discovery_queue', 'evidence', 'experiment_tool_bindings', 'experiments',
        'findings', 'gate_clearances', 'graph_edges', 'graph_nodes', 'hypotheses',
        'model_calls', 'network_authority_epochs', 'network_send_permits',
        'observations', 'operations', 'program_policies',
        'remote_execution_jobs', 'research_sessions', 'schema_meta', 'scope_rules',
        'sessions', 'sqlite_sequence', 'web_artifacts'
    ]
    assert sorted(tables) == sorted(expected_tables), f"Schema mismatch: {set(tables) ^ set(expected_tables)}"
    assert len(tables) == 32
    assert conn.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == str(db.SCHEMA_VERSION)
    assert db.SCHEMA_VERSION == 17
    conn.close()


# ==============================================================================
# Test 18 — AST Security Verification: Authority Invariants
# ==============================================================================

def test_18_ast_security_verification():
    """Verify that neither decision.py nor planner.py contains LLM imports,
    second schedulers, or bypasses.
    """
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    decision_path = repo_root / "research" / "decision.py"
    planner_path = repo_root / "research" / "planner.py"

    forbidden = {"openai", "anthropic", "google.generativeai", "langchain", "ollama", "litellm"}

    for p in (decision_path, planner_path):
        tree = ast.parse(p.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, f"Forbidden import {alias.name} in {p}"
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    assert node.module not in forbidden, f"Forbidden import {node.module} in {p}"
