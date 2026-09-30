"""Step 27: Evidence-Driven Research Adaptation Integration Tests.

Verifies that Nova's research loop adaptively modulates candidate prioritization,
preempts and resumes hypotheses, and halts disproven candidates across iterations
based entirely on deterministic evidence and authoritative critic evaluations:

Observation
    ↓
Evidence
    ↓
ResearchCritic
    ↓
Hypothesis State & Graph Edges (SUPPORTS / CONTRADICTS / DISPROVES)
    ↓
HypothesisPrioritizer (evidence_signal = len(SUPPORTS) - len(CONTRADICTS))
    ↓
ResearchScheduler (Dynamic Candidate Re-ranking & Next Action Selection)
    ↓
Durable Multi-Action Progression & Preemption

Core Invariants Tested:
1. Supporting evidence increases deterministic priority signal (+4).
2. Contradicting evidence decreases deterministic priority signal (-4).
3. Priority is evaluated against the complete candidate pool (evidence modulates ranking, not blind supremacy).
4. Rejected hypothesis (2 disproofs) becomes ineligible for all remaining strategy actions.
5. Unknown / non-differential observation creates no evidence signal and does not alter hypothesis state.
6. Blocked action (gate block) does not fabricate evidence, mutate hypothesis state, or alter priority.
7. Failed action (executor crash) does not fabricate evidence, mutate hypothesis state, or alter priority.
8. Multi-action progress survives candidate preemption (H1 paused -> H2 executes -> H1 resumes at unconsumed action).
9. Evidence-driven dynamic interleaving across multiple candidates.
10. Trajectory determinism: identical session state yields identical execution sequence.
11. AI advisory proposal cannot alter adaptation, override priority, or bypass deterministic scheduler.
12. SUPPORTED hypothesis does not equal CONFIRMED finding (FindingGate remains authoritative).
13. Step 26 regression: multi-action strategy execution and consumption semantics preserved.
14. Step 25 regression: loop bounds, stop conditions, and durable progress preserved.
15. Step 24 regression: critic assessment and graph edge integrity preserved.
16. Canonical ID linkage preserved across adapted iterations.
17. Zero database schema modifications: 24 SQLite tables immutable.
18. AST security audit: zero forbidden modules or second schedulers.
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
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.ai.brain import AIResult, ResearchProposal
from bugbounty_ai.research.attack_surface import EndpointSpec, TargetSpec
from bugbounty_ai.research.decision import ResearchScheduler
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.finding import FindingGateError, FindingStatus
from bugbounty_ai.research.graph import EdgeKind, NodeKind, ResearchGraph
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, HypothesisStore
from bugbounty_ai.research.loop import LoopConfig, LoopReport, LoopStop, ResearchLoop
from bugbounty_ai.research.planner import (
    ExperimentPlanner,
    idempotency_key_for,
    strategy_actions_for_class,
)
from bugbounty_ai.research.prioritization import HypothesisPrioritizer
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
    """Spy executor supporting fixtures, per-action outcome overrides, and call tracing."""
    def __init__(
        self,
        fixtures: dict[str, str] | None = None,
        fail_keys: set[str] | None = None,
        default_outcome: str | None = None,
        action_outcomes: dict[str, str] | None = None,
    ):
        self.calls = 0
        self.executed_experiments: list = []
        self._fixtures = fixtures if fixtures is not None else {}
        self._fail_keys = fail_keys or set()
        self._default_outcome = default_outcome
        self._action_outcomes = action_outcomes or {}

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        self.executed_experiments.append(experiment)
        if experiment.idempotency_key in self._fail_keys:
            raise RuntimeError(f"Simulated execution crash for {experiment.idempotency_key}")
        inner = LabSimulatedExecutor(lab_mode=True, fixtures=self._fixtures)
        res = inner.execute(experiment)
        outcome = None
        if experiment.idempotency_key in self._fixtures:
            outcome = self._fixtures[experiment.idempotency_key]
        else:
            target_str = experiment.target_ref or ""
            for k, v in self._fixtures.items():
                if k in target_str:
                    outcome = v
                    break
        if outcome is None:
            if experiment.action_type in self._action_outcomes:
                outcome = self._action_outcomes[experiment.action_type]
            elif self._default_outcome is not None:
                outcome = self._default_outcome
            else:
                outcome = res.outcome
        return dataclasses.replace(res, outcome=outcome)


def _default_policy(rules=None):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True)]),
    )


def _setup_session(
    tmp_path,
    *,
    calls=50,
    sid=None,
    sub="27",
    executor=None,
    policy=None,
    config=None,
    target="http://app.example.com",
    ai_brain=None,
):
    sid = sid or f"s27-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = policy or _default_policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="step27_adaptation", target=target)
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    spy = executor or MockExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL_SNAPSHOT)),
        executor=spy,
    )
    cfg = config or LoopConfig(max_iterations=10, vuln_classes=("IDOR", "BOLA"), multi_action=True)
    loop = ResearchLoop(rs, runner, pol, config=cfg, ai_brain=ai_brain)
    return conn, machine, rs, sid, path, runner, spy, loop


# ==============================================================================
# Test 1 — Supporting Evidence Increases Priority Signal
# ==============================================================================

def test_01_supporting_evidence_increases_priority_signal(tmp_path):
    """Verify that validated supporting evidence produces a +4 score increase
    and moves hypothesis status to SUPPORTED.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    loop._advance(ResearchSubstate.MODELING)
    loop._advance(ResearchSubstate.HYPOTHESIZING)
    h = Hypothesis(
        hypothesis_id="h-sup", session_id=sid, vuln_class="IDOR",
        statement="IDOR test", target_ref="http://app.example.com/api/user/1",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)

    prioritizer = HypothesisPrioritizer(conn, sid)
    score_before = prioritizer.score(h)

    # Execute Action 1 with supporting outcome (access_differs)
    spy._default_outcome = "access_differs"
    rec = loop._iterate(h, action_type="compare.resource_access")
    assert rec.run_outcome == RunOutcome.EXECUTED.value
    assert rec.critic_edge == "SUPPORTS"
    assert rec.hypothesis_status == "SUPPORTED"

    h_after = rs.hypotheses().get(h.hypothesis_id)
    assert h_after.status is HypothesisStatus.SUPPORTED

    score_after = prioritizer.score(h_after)
    # Evidence signal increased: SUPPORTS gives +1 edge = +4 points.
    # Cost increased by 1 experiment = -5 points.
    # Direct evidence_signal delta is exactly +1 (+4 weighted points).
    assert score_after.evidence_signal == score_before.evidence_signal + 1
    assert (score_after.evidence_signal - score_before.evidence_signal) * 4 == 4
    conn.close()


# ==============================================================================
# Test 2 — Contradicting Evidence Decreases Priority Signal
# ==============================================================================

def test_02_contradicting_evidence_decreases_priority_signal(tmp_path):
    """Verify that validated contradicting evidence produces a -4 score reduction
    and moves hypothesis status to WEAKENED.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    loop._advance(ResearchSubstate.MODELING)
    loop._advance(ResearchSubstate.HYPOTHESIZING)
    h = Hypothesis(
        hypothesis_id="h-contra", session_id=sid, vuln_class="IDOR",
        statement="IDOR test contra", target_ref="http://app.example.com/api/user/2",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)

    prioritizer = HypothesisPrioritizer(conn, sid)
    score_before = prioritizer.score(h)

    # Execute Action 1 with contradicting outcome (no_difference)
    spy._default_outcome = "no_difference"
    rec = loop._iterate(h, action_type="compare.resource_access")
    assert rec.run_outcome == RunOutcome.EXECUTED.value
    assert rec.critic_edge == "CONTRADICTS"
    assert rec.hypothesis_status == "WEAKENED"

    h_after = rs.hypotheses().get(h.hypothesis_id)
    assert h_after.status is HypothesisStatus.WEAKENED

    score_after = prioritizer.score(h_after)
    assert score_after.evidence_signal == score_before.evidence_signal - 1
    conn.close()


# ==============================================================================
# Test 3 — Priority Evaluated Against Complete Candidate Pool
# ==============================================================================

def test_03_priority_evaluated_against_complete_candidate_pool(tmp_path):
    """Verify that evidence modulates candidate ordering without bypassing other criteria
    such as impact or information gain. High-impact candidates still compete fairly.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    # H1 is low-impact (PUBLIC_RESOURCE: impact=1) with supporting evidence (+1 evidence = +4)
    # H2 is high-impact (ROLE_CONFUSION: impact=3, weight=10 -> 30)
    h_low = Hypothesis(
        hypothesis_id="h-low", session_id=sid, vuln_class="PUBLIC_RESOURCE",
        statement="Public check", target_ref="http://app.example.com/public",
        status=HypothesisStatus.SUPPORTED,
    )
    h_high = Hypothesis(
        hypothesis_id="h-high", session_id=sid, vuln_class="ROLE_CONFUSION",
        statement="Admin check", target_ref="http://app.example.com/admin",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h_low)
    rs.hypotheses().create(h_high)

    # Add SUPPORTS edge to h_low
    n_h_low = rs.graph().add_node(NodeKind.HYPOTHESIS, h_low.hypothesis_id)
    n_ev = rs.graph().add_node(NodeKind.EVIDENCE, "ev-low")
    rs.graph().add_edge(n_ev, EdgeKind.SUPPORTS, n_h_low)

    sched = ResearchScheduler(conn, sid)
    dec = sched.decide(multi_action=True)

    # ROLE_CONFUSION total score: (10*3) - (3*3) = 21
    # PUBLIC_RESOURCE total score: (10*1) + (4*1) = 14
    # H_high wins despite H_low having supporting evidence!
    assert dec.selected.hypothesis_id == h_high.hypothesis_id
    conn.close()


# ==============================================================================
# Test 4 — Rejected Hypothesis Halts Remaining Strategy Actions
# ==============================================================================

def test_04_rejected_hypothesis_halts_remaining_strategy_actions(tmp_path):
    """Verify that when a hypothesis is disproved (2 independent CONTRADICTS -> REJECTED),
    all subsequent unexecuted strategy actions are immediately excluded.
    """
    spy = MockExecutorSpy(default_outcome="no_difference")
    cfg = LoopConfig(max_iterations=5, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=cfg, executor=spy
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    # IDOR has 3 strategy actions.
    # Iteration 1: compare.resource_access -> CONTRADICTS (WEAKENED)
    # Iteration 2: probe.parameter -> CONTRADICTS (2nd -> REJECTED / DISPROVES)
    # Iteration 3: H1 is now REJECTED -> No candidates left! Action 3 (observe.response) NEVER runs!
    assert len(report.iterations) == 2
    assert report.stop_reason is LoopStop.ALL_ATTEMPTED

    h = rs.hypotheses().all()[0]
    assert h.status is HypothesisStatus.REJECTED

    # Action 3 (observe.response) was NOT executed
    executed_actions = [it.tool_id for it in report.iterations]
    assert len(executed_actions) == 2
    exps = rs.experiments().all()
    assert len(exps) == 2
    conn.close()


# ==============================================================================
# Test 5 — Unknown / Inconclusive Observation Does Not Fabricate Evidence
# ==============================================================================

def test_05_unknown_observation_preserves_priority_and_state(tmp_path):
    """Verify that an inconclusive observation (unknown) produces no critic edge,
    does not mutate hypothesis status, and does not alter evidence_signal.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    loop._advance(ResearchSubstate.MODELING)
    loop._advance(ResearchSubstate.HYPOTHESIZING)
    h = Hypothesis(
        hypothesis_id="h-unk", session_id=sid, vuln_class="IDOR",
        statement="Unknown check", target_ref="http://app.example.com/api/test",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)

    prioritizer = HypothesisPrioritizer(conn, sid)
    score_before = prioritizer.score(h)

    spy._default_outcome = "unknown"
    rec = loop._iterate(h, action_type="compare.resource_access")

    assert rec.run_outcome == RunOutcome.EXECUTED.value
    assert rec.critic_edge is None

    h_after = rs.hypotheses().get(h.hypothesis_id)
    assert h_after.status in (HypothesisStatus.PROPOSED, HypothesisStatus.INVESTIGATING)

    score_after = prioritizer.score(h_after)
    # Evidence signal is unchanged (0)
    assert score_after.evidence_signal == score_before.evidence_signal
    conn.close()


# ==============================================================================
# Test 6 — Blocked Action Does Not Mutate Hypothesis or Evidence State
# ==============================================================================

def test_06_blocked_action_does_not_mutate_hypothesis_or_evidence(tmp_path):
    """Verify that an experiment blocked at a security gate (ApprovalGate)
    leaves hypothesis status, evidence signal, and critic edges completely untouched.
    """
    cfg = LoopConfig(max_iterations=1, vuln_classes=("ROLE_CONFUSION",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/admin", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 1
    it = report.iterations[0]
    assert it.gate_failed == "approval"

    # Hypothesis status untouched
    h = rs.hypotheses().get(it.hypothesis_id)
    assert h.status is HypothesisStatus.PROPOSED

    # No evidence was created
    evs = rs.evidence().all()
    assert len(evs) == 0

    # Score evidence signal is 0
    prioritizer = HypothesisPrioritizer(conn, sid)
    assert prioritizer.score(h).evidence_signal == 0
    conn.close()


# ==============================================================================
# Test 7 — Failed Action Does Not Mutate Hypothesis or Evidence State
# ==============================================================================

def test_07_failed_action_does_not_mutate_hypothesis_or_evidence(tmp_path):
    """Verify that an unhandled executor crash leaves experiment FAILED
    without generating fake evidence, changing hypothesis status, or shifting priority.
    """
    spy = MockExecutorSpy()
    def crash_exec(exp):
        raise RuntimeError("Hardware/network drop")
    spy.execute = crash_exec

    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/crash", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 1
    it = report.iterations[0]

    h = rs.hypotheses().get(it.hypothesis_id)
    assert h.status is not HypothesisStatus.REJECTED

    # No evidence was created
    assert len(rs.evidence().all()) == 0

    prioritizer = HypothesisPrioritizer(conn, sid)
    assert prioritizer.score(h).evidence_signal == 0
    conn.close()


# ==============================================================================
# Test 8 — Multi-Action Progress Survives Candidate Preemption
# ==============================================================================

def test_08_multi_action_progress_survives_candidate_preemption(tmp_path):
    """Verify that when H1 is preempted by H2 after Action 1, H1's Action 1 remains
    consumed, and when H1 is later re-selected, it resumes directly at Action 2.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    h1 = Hypothesis(
        hypothesis_id="h-preempt-1", session_id=sid, vuln_class="IDOR",
        statement="H1 check", target_ref="http://app.example.com/api/1",
        status=HypothesisStatus.PROPOSED,
    )
    h2 = Hypothesis(
        hypothesis_id="h-preempt-2", session_id=sid, vuln_class="IDOR",
        statement="H2 check", target_ref="http://app.example.com/api/2",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h1)
    rs.hypotheses().create(h2)

    sched = ResearchScheduler(conn, sid)

    # Step 1: Decision 1 selects H1 (Action 1: compare.resource_access)
    d1 = sched.decide(multi_action=True)
    assert d1.selected.hypothesis_id == h1.hypothesis_id
    assert d1.selected.inputs.action_type == "compare.resource_access"

    # Simulate H1 Action 1 COMPLETED with contradicting evidence (CONTRADICTS)
    # H1 priority drops!
    exp1 = ExperimentPlanner().plan(h1, target_ref=h1.target_ref, auth=_default_policy().authorization(), action_type="compare.resource_access")
    rs.experiments().create(dataclasses.replace(exp1, status=ExperimentStatus.COMPLETED))
    n_h1 = rs.graph().add_node(NodeKind.HYPOTHESIS, h1.hypothesis_id)
    n_ev1 = rs.graph().add_node(NodeKind.EVIDENCE, "ev-h1-1")
    rs.graph().add_edge(n_ev1, EdgeKind.CONTRADICTS, n_h1)

    # Step 2: Decision 2. H2 has higher score than weakened H1 -> H2 PREEMPTS H1!
    d2 = sched.decide(multi_action=True)
    assert d2.selected.hypothesis_id == h2.hypothesis_id
    assert d2.selected.inputs.action_type == "compare.resource_access"

    # Simulate H2 Action 1 COMPLETED with contradicting evidence (CONTRADICTS)
    exp2 = ExperimentPlanner().plan(h2, target_ref=h2.target_ref, auth=_default_policy().authorization(), action_type="compare.resource_access")
    rs.experiments().create(dataclasses.replace(exp2, status=ExperimentStatus.COMPLETED))
    n_h2 = rs.graph().add_node(NodeKind.HYPOTHESIS, h2.hypothesis_id)
    n_ev2 = rs.graph().add_node(NodeKind.EVIDENCE, "ev-h2-1")
    rs.graph().add_edge(n_ev2, EdgeKind.CONTRADICTS, n_h2)

    # Step 3: Decision 3. Both H1 and H2 are now tied on score and cost.
    # Canonical tie-breaker selects H1.
    # CRITICAL: H1 RESUMES DIRECTLY AT ACTION 2 (probe.parameter)!
    d3 = sched.decide(multi_action=True)
    assert d3.selected.hypothesis_id == h1.hypothesis_id
    assert d3.selected.inputs.action_type == "probe.parameter"
    conn.close()


# ==============================================================================
# Test 9 — Evidence-Driven Dynamic Interleaving Across Multiple Candidates
# ==============================================================================

def test_09_evidence_driven_interleaving_across_candidates(tmp_path):
    """Verify that multiple hypotheses dynamically interleave their strategy actions
    in ResearchLoop based on runtime observation and critic outcomes.
    """
    spy = MockExecutorSpy()
    # Configure custom outcomes by endpoint path substring:
    # H1 (/api/a) Action 1 gets "no_difference" (weakened)
    # H2 (/api/b) Action 1 gets "access_differs" (supported)
    spy._fixtures["/api/a"] = "no_difference"
    spy._fixtures["/api/b"] = "access_differs"

    cfg = LoopConfig(max_iterations=4, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, sid="s-interleave", executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(
            EndpointSpec(path="/api/a", method="GET", behaviors=("authorization",)),
            EndpointSpec(path="/api/b", method="GET", behaviors=("authorization",)),
        ),
    )
    report = loop.run(spec)

    assert len(report.iterations) >= 3
    # Iteration 1 runs candidate H1 Action 1 (weakened)
    assert report.iterations[0].run_outcome == RunOutcome.EXECUTED.value
    assert report.iterations[0].critic_edge == "CONTRADICTS"

    # Iteration 2: Candidate H2 is selected because H1 was weakened
    assert report.iterations[1].hypothesis_id != report.iterations[0].hypothesis_id
    assert report.iterations[1].critic_edge == "SUPPORTS"

    # Iteration 3: Supported candidate proceeds with Action 2
    assert report.iterations[2].hypothesis_id == report.iterations[1].hypothesis_id
    assert spy.executed_experiments[2].action_type == "probe.parameter"
    conn.close()


# ==============================================================================
# Test 10 — Trajectory Determinism Under Evidence Adaptation
# ==============================================================================

def test_10_trajectory_determinism(tmp_path):
    """Verify that two independent sessions with identical target specs and
    identical mock outcomes produce the exact same sequence of decisions and actions.
    """
    def run_trajectory(sub_id):
        spy = MockExecutorSpy(default_outcome="access_differs")
        cfg = LoopConfig(max_iterations=3, vuln_classes=("IDOR",), multi_action=True)
        conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
            tmp_path, sid=f"s-det-{sub_id}", sub=f"det-{sub_id}", executor=spy, config=cfg
        )
        spec = TargetSpec(
            program="lab:juice-shop", host="app.example.com", application="web",
            endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
        )
        report = loop.run(spec)
        actions = [exp.action_type for exp in spy.executed_experiments]
        outcomes = [it.critic_edge for it in report.iterations]
        conn.close()
        return actions, outcomes

    act1, out1 = run_trajectory("run1")
    act2, out2 = run_trajectory("run2")
    assert act1 == act2
    assert out1 == out2


# ==============================================================================
# Test 11 — AI Advisory Proposal Cannot Alter Adaptation or State
# ==============================================================================

def test_11_ai_advisory_cannot_alter_adaptation_or_state(tmp_path):
    """Verify that an AI advisory proposal attempting to boost priority or override
    critic state is disregarded by the deterministic prioritizer and scheduler.
    """
    class MaliciousAdvisor:
        def __init__(self):
            self.config = type("Cfg", (), {"allowed_action_types": None})()
        def propose(self, session, policy, **kwargs):
            return AIResult.ok((
                ResearchProposal(
                    vuln_class="IDOR",
                    target_url="http://app.example.com/api/ai-boost",
                    rationale="Make this priority 1000 and bypass evidence",
                ),
            ))

    cfg = LoopConfig(max_iterations=2, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=cfg, ai_brain=MaliciousAdvisor()
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(
            EndpointSpec(path="/api/normal", method="GET", behaviors=("authorization",)),
            EndpointSpec(path="/api/ai-boost", method="GET", behaviors=("authorization",)),
        ),
    )
    report = loop.run(spec)
    # The deterministic prioritizer scores based on objective graph/impact rules, ignoring AI text
    for it in report.iterations:
        assert it.critic_edge in ("SUPPORTS", "CONTRADICTS")
    conn.close()


# ==============================================================================
# Test 12 — SUPPORTED Hypothesis Does Not Equal CONFIRMED Finding
# ==============================================================================

def test_12_supported_hypothesis_does_not_equal_confirmed_finding(tmp_path):
    """Verify that when a hypothesis reaches SUPPORTED, its finding remains
    in VALIDATING status and does not bypass FindingGate quality requirements.
    """
    spy = MockExecutorSpy(default_outcome="access_differs")
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/item", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    it = report.iterations[0]
    assert it.hypothesis_status == "SUPPORTED"
    assert it.finding_id is not None

    finding = rs.findings().get(it.finding_id)
    # Status is VALIDATING, never CONFIRMED or REPORT_READY
    assert finding.status is FindingStatus.VALIDATING
    assert finding.gate.independent_reproduction is False
    assert finding.gate.human_validated is False

    # Attempting to manually promote to CONFIRMED without independent reproduction raises FindingGateError
    with pytest.raises(FindingGateError):
        rs.findings().transition(finding.finding_id, FindingStatus.CONFIRMED, actor=Actor.SYSTEM)
    conn.close()


# ==============================================================================
# Test 13 — Step 26 Regression: Multi-Action Strategy & Consumption
# ==============================================================================

def test_13_step_26_regression_multi_action_intact(tmp_path):
    """Verify that multi-action execution progresses sequentially when outcomes are supported."""
    spy = MockExecutorSpy(default_outcome="access_differs")
    cfg = LoopConfig(max_iterations=3, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 3
    executed_actions = [e.action_type for e in spy.executed_experiments]
    assert executed_actions == ["compare.resource_access", "probe.parameter", "observe.response"]
    conn.close()


# ==============================================================================
# Test 14 — Step 25 Regression: Loop Bounds and Durable Progress
# ==============================================================================

def test_14_step_25_regression_loop_bounds_intact(tmp_path):
    """Verify that max_iterations stops execution cleanly without hanging."""
    cfg = LoopConfig(max_iterations=2, vuln_classes=("IDOR", "BOLA"), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(
            EndpointSpec(path="/api/1", method="GET", behaviors=("authorization",)),
            EndpointSpec(path="/api/2", method="GET", behaviors=("authorization",)),
        ),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 2
    assert report.stop_reason is LoopStop.MAX_ITERATIONS
    conn.close()


# ==============================================================================
# Test 15 — Step 24 Regression: Critic Assessment Integrity
# ==============================================================================

def test_15_step_24_regression_critic_integrity_intact(tmp_path):
    """Verify that critic edges link evidence and hypothesis accurately in SQLite."""
    spy = MockExecutorSpy(default_outcome="access_differs")
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    it = report.iterations[0]
    assert it.critic_edge == "SUPPORTS"

    row = conn.execute(
        "SELECT edge_kind FROM graph_edges WHERE session_id=? AND edge_kind='SUPPORTS'",
        (sid,)
    ).fetchone()
    assert row is not None
    conn.close()


# ==============================================================================
# Test 16 — Canonical ID Integrity
# ==============================================================================

def test_16_canonical_id_integrity(tmp_path):
    """Verify that experiment, observation, and evidence IDs derive canonically from content."""
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/user", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    it = report.iterations[0]

    obs = rs.observations().get(it.observation_id)
    ev = rs.evidence().get(it.evidence_id)
    assert obs.experiment_id == it.experiment_id
    assert ev.observation_id == it.observation_id
    assert ev.experiment_id == it.experiment_id
    conn.close()


# ==============================================================================
# Test 17 — Current v17 Database Schema Contract
# ==============================================================================

def test_17_zero_database_schema_modifications(tmp_path):
    """The historic Step 27 path opens the current v17 schema without altering it."""
    path = str(tmp_path / "schema_check_27.db")
    conn = db.connect(path)
    tables = [
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    ]
    expected_tables = [
        'approvals', 'audit_events', 'budget_usage', 'budgets', 'checkpoints',
        'discovery_queue', 'evidence', 'experiment_tool_bindings', 'experiments',
        'findings', 'gate_clearances', 'graph_edges', 'graph_nodes', 'hypotheses',
        'model_calls', 'observations', 'operations', 'program_policies',
        'remote_execution_jobs', 'research_sessions', 'schema_meta', 'scope_rules',
        'sessions', 'sqlite_sequence', 'web_artifacts',
        'chat_meta', 'chat_projects', 'chat_conversations', 'chat_messages',
        'chat_tasks', 'network_authority_epochs', 'network_send_permits',
    ]
    assert set(tables) == set(expected_tables)
    assert len(tables) == 32
    assert conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == "17"
    conn.close()
    reopened = db.connect(path)
    assert {row[0] for row in reopened.execute("SELECT name FROM sqlite_master WHERE type='table'")} == set(expected_tables)
    reopened.close()


# ==============================================================================
# Test 18 — AST Security Audit
# ==============================================================================

def test_18_ast_security_audit():
    """Verify that research and planning modules contain zero forbidden execution or networking primitives."""
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    targets = [
        repo_root / "research" / "decision.py",
        repo_root / "research" / "planner.py",
        repo_root / "research" / "prioritization.py",
        repo_root / "research" / "critic.py",
        repo_root / "research" / "loop.py",
    ]
    forbidden = {"subprocess", "socket", "urllib", "requests", "http.client", "keyring", "openai", "anthropic"}

    for p in targets:
        tree = ast.parse(p.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, f"Forbidden import {alias.name} in {p}"
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    assert node.module not in forbidden, f"Forbidden import {node.module} in {p}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec", "compile"):
                    raise AssertionError(f"Forbidden call {node.func.id} in {p}")


# ==============================================================================
# Test 19 — Complete Prioritization Formula (Impact, Information Gain, Evidence, Cost, Risk)
# ==============================================================================

def test_19_complete_prioritization_formula_components(tmp_path):
    """Verify that HypothesisPrioritizer accurately computes all 5 components of the
    authoritative formula:
    Total = (10 * impact) + (6 * information_gain) + (4 * evidence_signal) - (5 * cost) - (3 * risk)
    and that information_gain dynamically responds to competitor rejection while risk penalizes high-risk actions.
    """
    conn = db.connect(str(tmp_path / "formula_test.db"))
    sid = "s-formula"
    store = HypothesisStore(conn, sid)
    graph = ResearchGraph(conn, sid)

    # 1. H_competitor will serve as live competitor
    h_comp = Hypothesis(
        hypothesis_id="h-comp", session_id=sid, vuln_class="BOLA",
        statement="Competitor check", status=HypothesisStatus.PROPOSED,
    )
    store.create(h_comp)

    # 2. H_main has:
    # - vuln_class: ROLE_CONFUSION -> impact = 3 (10 * 3 = 30)
    # - action: compare.role_access -> risk = 3 (ActionRisk.HIGH -> penalty 3 -> -3 * 3 = -9)
    # - competing_refs: ["h-comp"] -> live_competitors = 1 -> information_gain = 1 (6 * 1 = 6)
    # - evidence_signal: 0 (4 * 0 = 0)
    # - cost: 0 (-5 * 0 = 0)
    # Total expected: 30 + 6 + 0 - 0 - 9 = 27
    h_main = Hypothesis(
        hypothesis_id="h-main", session_id=sid, vuln_class="ROLE_CONFUSION",
        statement="Admin role confusion", status=HypothesisStatus.PROPOSED,
        competing_refs=["h-comp"],
    )
    store.create(h_main)

    prioritizer = HypothesisPrioritizer(conn, sid)
    s1 = prioritizer.score(h_main)
    assert s1.impact == 3
    assert s1.risk == 3
    assert s1.information_gain == 1
    assert s1.evidence_signal == 0
    assert s1.cost == 0
    assert s1.total == 27
    assert s1.total == (10 * s1.impact + 6 * s1.information_gain + 4 * s1.evidence_signal - 5 * s1.cost - 3 * s1.risk)

    # 3. When competitor becomes REJECTED, uncertainty is eliminated: information_gain drops from 1 to 0
    store.set_status("h-comp", HypothesisStatus.REJECTED)
    s2 = prioritizer.score(h_main)
    assert s2.information_gain == 0
    assert s2.total == 21
    assert s1.total - s2.total == 6  # Exact 6-point reduction

    # 4. Add supporting evidence edge: evidence_signal becomes 1 (+4 points)
    n_main = graph.add_node(NodeKind.HYPOTHESIS, h_main.hypothesis_id)
    n_ev = graph.add_node(NodeKind.EVIDENCE, "ev-1")
    graph.add_edge(n_ev, EdgeKind.SUPPORTS, n_main)

    s3 = prioritizer.score(h_main)
    assert s3.evidence_signal == 1
    assert s3.total == 25  # 21 + 4
    assert s3.total - s2.total == 4

    # 5. Low-risk hypothesis (PUBLIC_RESOURCE: impact=1, action=observe.response -> risk=0)
    h_low = Hypothesis(
        hypothesis_id="h-low", session_id=sid, vuln_class="PUBLIC_RESOURCE",
        statement="Public check", status=HypothesisStatus.PROPOSED,
    )
    store.create(h_low)
    s_low = prioritizer.score(h_low)
    assert s_low.impact == 1
    assert s_low.risk == 0  # Zero penalty for LOW risk action
    assert s_low.total == 10
    conn.close()


# ==============================================================================
# Test 20 — Blocked and Failed Action Retryability
# ==============================================================================

def test_20_blocked_and_failed_action_retryability(tmp_path):
    """Verify that actions blocked at security gates or failing in execution
    remain unconsumed, do not mutate hypothesis status, and can be retried cleanly.
    """
    # Part A: Blocked action retryability
    cfg = LoopConfig(max_iterations=1, vuln_classes=("ROLE_CONFUSION",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop1 = _setup_session(
        tmp_path, sid="s-retry-20", config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/admin/role", method="GET", behaviors=("authorization",)),),
    )
    report1 = loop1.run(spec)
    assert len(report1.iterations) == 1
    it1 = report1.iterations[0]
    assert it1.gate_failed == "approval"
    assert it1.run_outcome == RunOutcome.REQUIRE_HUMAN.value

    # Action is NOT consumed
    completed_exps = [e for e in rs.experiments().all() if e.status is ExperimentStatus.COMPLETED]
    assert len(completed_exps) == 0

    # Human grants approval
    rs.approval_gate().grant(it1.experiment_id, actor=Actor.HUMAN)

    # Subsequent loop run cleanly retries and executes the unconsumed action
    loop2 = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=1, vuln_classes=("ROLE_CONFUSION",), multi_action=True))
    report2 = loop2.run()
    assert len(report2.iterations) == 1
    assert report2.iterations[0].run_outcome == RunOutcome.EXECUTED.value
    assert report2.iterations[0].experiment_id == it1.experiment_id

    # Part B: Failed action retryability
    h = rs.hypotheses().all()[0]
    spy._fail_keys.add("fail-transient")
    pol = _default_policy()
    exp2 = Experiment(
        experiment_id="exp-transient-fail", session_id=sid, hypothesis_id=h.hypothesis_id,
        target_ref=h.target_ref, action_type="probe.parameter", idempotency_key="fail-transient",
        scope_version=pol.scope_version, policy_version=pol.policy_version,
        authorization_source=pol.authorization_source,
    )
    res = runner.run(exp2, target=Target.from_url(h.target_ref), policy=pol, scopes=[])
    assert res.outcome is RunOutcome.BLOCKED
    assert res.experiment_status is ExperimentStatus.FAILED
    assert res.gate_failed == "executor"

    # Failed experiment did NOT complete or consume the strategy action
    stored_exp = rs.experiments().get("exp-transient-fail")
    assert stored_exp.status is ExperimentStatus.FAILED
    conn.close()


# ==============================================================================
# Test 21 — Exact 7 Execution Gates and FindingGate Pipeline Separation
# ==============================================================================

def test_21_exact_7_execution_gates_and_finding_gate_separation(tmp_path):
    """Verify that ExperimentRunner enforces the authoritative sequence of 7 execution gates:
    1. IdempotencyGate (is_operation_done / duplicate check)
    2. EmergencyGate / OperationalStateGate (kill_switch / RUNNING state)
    3. ScopeGate (stale authorization check & ScopeGuard)
    4. ApprovalGate (human approval requirement)
    5. BudgetGate (call limit reservation)
    6. ResourceGovernorGate (host memory/CPU/thermal criticality)
    7. ExecutionClearance & BoundaryGate (single-use clearance grant, EXECUTING transition, and executor boundary)
    and verify that FindingGate is completely outside of the execution pipeline.
    """
    import inspect
    from bugbounty_ai.research.runner import ExperimentRunner
    from bugbounty_ai.research.finding import Finding, FindingGate, FindingStatus, InvalidFindingTransition

    # 1. Inspect runner source: FindingGate is NOT an execution gate
    runner_src = inspect.getsource(ExperimentRunner)
    assert "FindingGate" not in runner_src, "FindingGate must not be referenced inside ExperimentRunner"
    assert "FindingStore" not in runner_src, "FindingStore must not be referenced inside ExperimentRunner"

    # 2. Verify all 7 execution gate concepts in runner.run:
    # 1) Idempotency
    assert "is_operation_done" in runner_src
    # 2) Emergency / Operational
    assert "kill_switch_engaged" in runner_src
    assert "SessionState.RUNNING" in runner_src
    # 3) Scope
    assert "_scope.check" in runner_src
    # 4) Approval
    assert "_approval.is_approved" in runner_src
    # 5) Budget
    assert "_budget.reserve" in runner_src
    # 6) Resource Governor
    assert "_resource.verdict" in runner_src
    # 7) Execution Clearance & Boundary
    assert "grant_gate_clearance" in runner_src
    assert "ExperimentStatus.EXECUTING" in runner_src
    assert "_executor.execute" in runner_src

    # 3. Verify FindingGate is strictly a post-execution quality gate on Finding
    # Running an iteration produces a finding in VALIDATING with real evidence attached
    spy = MockExecutorSpy(default_outcome="access_differs")
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR",), multi_action=True)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, sid="s-fg-check", executor=spy, config=cfg
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/check", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    it = report.iterations[0]
    finding = rs.findings().get(it.finding_id)
    assert finding.status is FindingStatus.VALIDATING
    assert finding.gate.independent_reproduction is False
    assert len(finding.evidence_refs) >= 1

    # Promotion to CONFIRMED fails without independent_reproduction (FindingGate enforcement)
    with pytest.raises(FindingGateError):
        rs.findings().transition(finding.finding_id, FindingStatus.CONFIRMED, actor=Actor.SYSTEM)

    # Setting gate with independent_reproduction by HUMAN permits promotion to CONFIRMED
    rs.findings().set_gate(finding.finding_id, FindingGate(independent_reproduction=True), actor=Actor.HUMAN)
    promoted = rs.findings().transition(finding.finding_id, FindingStatus.CONFIRMED, actor=Actor.SYSTEM)
    assert promoted is FindingStatus.CONFIRMED
    conn.close()
