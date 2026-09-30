"""Step 25: Multi-Step Autonomous Research Cycle Integration Tests.

Verifies the complete multi-iteration autonomous research cycle:
Target -> Candidate Selection -> Experiment -> Security Gates -> Execution ->
Observation -> Evidence -> Critic -> Authoritative State Update ->
Next Candidate -> Next Experiment -> ... -> Deterministic Stop Condition.

Core Invariants Verified:
1. Multi-iteration sequential execution within a single run() call.
2. LoopConfig.max_iterations acts as a hard upper bound (LoopStop.MAX_ITERATIONS).
3. Durable progress: Completed experiments survive process interruption and are
   not blindly re-executed on subsequent runs.
4. Gate-blocked experiments (Scope, Approval) are NOT falsely marked as completed
   or rejected; subsequent unblocked candidates proceed.
5. Executor failure leaves experiment FAILED without false evidence or hypothesis mutation.
6. Budget exhaustion (Gate 4) halts the cycle cleanly with LoopStop.BUDGET_EXHAUSTED.
7. Emergency stop halts the cycle before subsequent iterations begin.
8. Human pause / operational state halts the cycle at iteration boundaries.
9. Discovery-to-iteration chaining: Discovered URLs feed subsequent iterations.
10. Candidate exhaustion terminates cleanly with LoopStop.ALL_ATTEMPTED without spinning.
11. AI remains strictly advisory: AI consultation budget is not reset per iteration,
    and AI cannot alter scheduler priority or bypass security gates.
12. Determinism and schema immutability.
"""
from __future__ import annotations

import ast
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
from bugbounty_ai.research.artifact import KIND_DISCOVERY, KIND_RESPONSE, WebArtifact, WebArtifactStore
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.critic import ResearchCritic
from bugbounty_ai.research.decision import ResearchScheduler
from bugbounty_ai.research.discovery_queue import DiscoveryQueue, STATUS_QUEUED
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import ALLOWED_ACTION_TYPES, ExperimentStatus
from bugbounty_ai.research.finding import FindingStatus
from bugbounty_ai.research.graph import EdgeKind, NodeKind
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


class MockExecutorSpy(ExperimentExecutor):
    """Spy executor tracking calls, recording executed experiments, and supporting failure injection."""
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
        inner = LabSimulatedExecutor(lab_mode=True, fixtures=self._fixtures)
        return inner.execute(experiment)


def _default_policy(rules=None):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True)]),
    )


def _multi_spec(host="app.example.com"):
    """Spec modeling 3 endpoints with different behaviors to seed distinct hypotheses."""
    return TargetSpec(
        program="lab:juice-shop", host=host, application="web",
        endpoints=(
            EndpointSpec(path="/api/account", method="GET", behaviors=("authorization",)),
            EndpointSpec(path="/api/orders", method="GET", behaviors=("ownership",)),
            EndpointSpec(path="/api/profile", method="GET", behaviors=("tenant_boundary",)),
        ),
    )


def _setup_session(tmp_path, *, host=NORMAL_SNAPSHOT, calls=50, sid=None, sub="25", executor=None, policy=None, config=None, target="http://app.example.com", ai_brain=None):
    sid = sid or f"s25-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = policy or _default_policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="step25_multi_step_loop", target=target)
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
    cfg = config or LoopConfig(max_iterations=10, vuln_classes=("IDOR", "BOLA"))
    loop = ResearchLoop(rs, runner, pol, config=cfg, ai_brain=ai_brain)
    return conn, machine, rs, sid, path, runner, spy, loop


# ==============================================================================
# Test 1 — Multi-Iteration Sequential Execution
# ==============================================================================

def test_01_multi_iteration_sequential_execution(tmp_path):
    """Verify that a single run() call executes multiple research iterations sequentially
    in deterministic scheduler order until all candidates are attempted.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=LoopConfig(max_iterations=10, vuln_classes=("IDOR", "BOLA"))
    )
    spec = _multi_spec()
    report = loop.run(spec)

    # 3 endpoints * 2 vuln_classes = 6 hypotheses seeded and executed
    assert len(report.iterations) == 6
    assert report.executed == 6
    assert spy.calls == 6
    assert report.stop_reason is LoopStop.ALL_ATTEMPTED

    # Verify ID ordering: every iteration has unique hypothesis_id
    executed_hyp_ids = [it.hypothesis_id for it in report.iterations]
    assert len(executed_hyp_ids) == len(set(executed_hyp_ids))

    # All experiments are COMPLETED in store
    all_exps = rs.experiments().all()
    assert len(all_exps) == 6
    assert all(exp.status is ExperimentStatus.COMPLETED for exp in all_exps)
    conn.close()


# ==============================================================================
# Test 2 — Max Iteration Bound
# ==============================================================================

def test_02_max_iteration_bound_stops_cleanly(tmp_path):
    """Set max_iterations = 2 with 6 eligible hypotheses.
    Verify exactly 2 iterations occur, and LoopStop.MAX_ITERATIONS is returned.
    """
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=LoopConfig(max_iterations=2, vuln_classes=("IDOR", "BOLA"))
    )
    spec = _multi_spec()
    report = loop.run(spec)

    assert len(report.iterations) == 2
    assert report.executed == 2
    assert spy.calls == 2
    assert report.stop_reason is LoopStop.MAX_ITERATIONS

    # 4 hypotheses remain unattempted in experiments
    all_exps = rs.experiments().all()
    assert len(all_exps) == 2
    conn.close()


# ==============================================================================
# Test 3 — Durable Progress Across Separate Runs
# ==============================================================================

def test_03_durable_progress_across_runs(tmp_path):
    """Run #1 with max_iterations=1 executes candidate H1.
    Run #2 on the same session selects H2 without re-executing H1.
    """
    conn, machine, rs, sid, path, runner, spy, loop1 = _setup_session(
        tmp_path, config=LoopConfig(max_iterations=1, vuln_classes=("IDOR", "BOLA"))
    )
    spec = _multi_spec()
    report1 = loop1.run(spec)

    assert len(report1.iterations) == 1
    assert report1.executed == 1
    h1_id = report1.iterations[0].hypothesis_id
    assert spy.calls == 1

    # Run #2 on the same session with max_iterations=2
    loop2 = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=2, vuln_classes=("IDOR", "BOLA")))
    report2 = loop2.run()

    assert len(report2.iterations) == 2
    assert report2.executed == 2
    assert spy.calls == 3  # 1 from run1 + 2 from run2

    # H1 was NOT repeated in Run #2
    run2_hyp_ids = [it.hypothesis_id for it in report2.iterations]
    assert h1_id not in run2_hyp_ids
    conn.close()


# ==============================================================================
# Test 4 — Gate-Blocked Hypothesis Does Not Halt Eligible Candidates
# ==============================================================================

def test_04_gate_blocked_hypothesis_does_not_halt_subsequent_candidates(tmp_path):
    """H1 requires human approval (high-risk ROLE_CONFUSION).
    Approval is not granted, so H1 is blocked by Gate 3.
    The loop must NOT falsely reject H1, must not call executor for H1,
    and must proceed to attempt the next eligible candidate (BOLA).
    """
    cfg = LoopConfig(max_iterations=4, vuln_classes=("ROLE_CONFUSION", "BOLA"))
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/account", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)

    assert len(report.iterations) == 2

    # First iteration (ROLE_CONFUSION) blocked by approval gate
    it1 = next(it for it in report.iterations if it.run_outcome == RunOutcome.REQUIRE_HUMAN.value or it.gate_failed == "approval")
    assert it1.gate_failed == "approval"
    h1 = rs.hypotheses().get(it1.hypothesis_id)
    assert h1.status is not HypothesisStatus.REJECTED
    assert h1.status is not HypothesisStatus.WEAKENED

    # Second iteration (BOLA) executed successfully
    it2 = next(it for it in report.iterations if it.run_outcome == RunOutcome.EXECUTED.value)
    assert it2.gate_failed is None
    assert spy.calls == 1  # Only BOLA reached executor

    # Now verify H1 is NOT permanently consumed: after granting approval, H1 can execute!
    rs.approval_gate().grant(it1.experiment_id, actor=Actor.HUMAN)
    resumed_loop = ResearchLoop(rs, runner, _default_policy(), config=cfg)
    report_resumed = resumed_loop.run()

    # H1 now executes!
    assert report_resumed.executed == 1
    assert report_resumed.iterations[0].hypothesis_id == it1.hypothesis_id
    assert spy.calls == 2
    conn.close()


# ==============================================================================
# Test 5 — Executor Failure Semantics in Multi-Step Cycle
# ==============================================================================

def test_05_executor_failure_semantics_in_multi_step_cycle(tmp_path):
    """H1 triggers an executor crash.
    Experiment becomes FAILED. No false evidence is created.
    Hypothesis status is NOT SUPPORTED and NOT REJECTED.
    Subsequent candidate H2 proceeds.
    """
    cfg = LoopConfig(max_iterations=2, vuln_classes=("IDOR", "BOLA"))
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/account", method="GET", behaviors=("authorization",)),),
    )
    # Target H1 for execution failure
    loop._model_surface(spec)
    loop._seed_hypotheses()
    first_hyp = loop._next_candidate(set())
    action = action_for_class(first_hyp.vuln_class)
    idem_key = idempotency_key_for(sid, first_hyp.hypothesis_id, action, first_hyp.target_ref)
    spy._fail_keys.add(idem_key)

    report = loop.run()
    assert len(report.iterations) == 2

    # H1 failed at executor
    it1 = next(it for it in report.iterations if it.hypothesis_id == first_hyp.hypothesis_id)
    assert it1.run_outcome == RunOutcome.BLOCKED.value or it1.gate_failed == "executor"
    assert it1.observation_id is None
    h1 = rs.hypotheses().get(first_hyp.hypothesis_id)
    assert h1.status not in (HypothesisStatus.SUPPORTED, HypothesisStatus.REJECTED)

    # H2 proceeded and executed
    it2 = next(it for it in report.iterations if it.hypothesis_id != first_hyp.hypothesis_id)
    assert it2.run_outcome == RunOutcome.EXECUTED.value
    conn.close()


# ==============================================================================
# Test 6 — Budget Exhaustion Halts Cycle Immediately
# ==============================================================================

def test_06_budget_exhaustion_halts_cycle_immediately(tmp_path):
    """Set call_limit=1 with 3 candidates.
    Candidate 1 consumes the call budget.
    Candidate 2 is blocked by Gate 4 with RunOutcome.EXHAUSTED.
    Cycle halts with LoopStop.BUDGET_EXHAUSTED and session substate is EXHAUSTED.
    """
    cfg = LoopConfig(max_iterations=5, vuln_classes=("IDOR", "BOLA"))
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, calls=1, config=cfg
    )
    spec = _multi_spec()
    report = loop.run(spec)

    assert report.stop_reason is LoopStop.BUDGET_EXHAUSTED
    assert rs.substate is ResearchSubstate.EXHAUSTED
    assert report.executed == 1
    assert spy.calls == 1

    # Second iteration was blocked by budget
    assert len(report.iterations) == 2
    assert report.iterations[1].run_outcome == RunOutcome.EXHAUSTED.value
    assert report.iterations[1].gate_failed == "budget"
    conn.close()


# ==============================================================================
# Test 7 — Emergency Stop Halts Multi-Step Cycle at Boundary
# ==============================================================================

def test_07_emergency_stop_halts_multi_step_cycle(tmp_path):
    """Engage emergency stop after 1 iteration.
    Cycle must halt immediately with LoopStop.EMERGENCY_STOP.
    No further iterations begin.
    """
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR", "BOLA"))
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = _multi_spec()
    report1 = loop.run(spec)
    assert report1.executed == 1
    calls_before = spy.calls

    # Engage emergency stop
    machine.emergency_stop(reason="human_safety_intervention")

    # Resume attempt
    resumed = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=5))
    report2 = resumed.run()

    assert report2.stop_reason is LoopStop.EMERGENCY_STOP
    assert len(report2.iterations) == 0
    assert spy.calls == calls_before
    conn.close()


# ==============================================================================
# Test 8 — Human Pause Halts Multi-Step Cycle at Boundary
# ==============================================================================

def test_08_pause_operational_stop_halts_multi_step_cycle(tmp_path):
    """When a session is marked PAUSED, the multi-step cycle halts at the next
    iteration boundary with LoopStop.OPERATIONAL_STATE.
    """
    cfg = LoopConfig(max_iterations=1, vuln_classes=("IDOR", "BOLA"))
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg)
    spec = _multi_spec()
    loop.run(spec)
    calls_before = spy.calls

    # Pause session
    machine.pause(actor=Actor.HUMAN)
    assert machine.state is SessionState.PAUSED

    # Next cycle invocation
    resumed = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=5))
    report = resumed.run()

    assert report.stop_reason is LoopStop.OPERATIONAL_STATE
    assert len(report.iterations) == 0
    assert spy.calls == calls_before

    # When human resumes, loop can continue!
    machine.resume(actor=Actor.HUMAN)
    assert machine.state is SessionState.RUNNING
    resumed_after = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=2))
    report_after = resumed_after.run()
    assert report_after.executed > 0
    conn.close()


# ==============================================================================
# Test 9 — Discovery Feeds Subsequent Iteration
# ==============================================================================

def test_09_discovery_feeds_subsequent_iteration(tmp_path):
    """Iteration 1 fetches a page and produces a discovery artifact with new endpoints.
    _expand_crawl enqueues the candidate.
    Iteration 2 selects the newly discovered candidate via Lane A (DiscoveryLane).
    """
    cfg = LoopConfig(max_iterations=3, max_depth=2)
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=cfg, target="https://app.example.com"
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/index.html", method="GET", behaviors=("public",)),),
    )
    loop._model_surface(spec)
    loop._seed_hypotheses()

    first_hyp = loop._next_candidate(set())
    target_url = first_hyp.target_ref

    # Resolve and prepare the experiment through the adapter so it matches what loop._iterate prepares
    plan = loop._orchestrator.plan(first_hyp, target_ref=target_url)
    binding = loop._adapter.resolve(plan.selection.tool_id, plan.selection.action_type)
    experiment = loop._adapter.prepare_experiment(
        binding, hypothesis=first_hyp, target_ref=target_url, auth=_default_policy().authorization()
    )

    # Insert a discovery artifact containing a newly discovered endpoint candidate
    from bugbounty_ai.research.web_discovery import DiscoveryResult
    artifact_store = WebArtifactStore(conn, sid)
    disc = DiscoveryResult(
        source_url=target_url,
        endpoint_candidates=("https://app.example.com/api/discovered_endpoint",),
        same_origin=("https://app.example.com/api/discovered_endpoint",),
    )
    artifact_store.record_discovery(experiment, disc)

    # Run loop
    report = loop.run()
    assert len(report.iterations) >= 2

    # Verify discovered endpoint was queued and executed
    queue = DiscoveryQueue(conn, sid)
    assert queue.has("https://app.example.com/api/discovered_endpoint")
    discovered_it = next(
        (it for it in report.iterations if "discovered_endpoint" in (rs.hypotheses().get(it.hypothesis_id).target_ref or "")),
        None
    )
    assert discovered_it is not None
    conn.close()


# ==============================================================================
# Test 10 — Candidate Exhaustion Terminates Cleanly
# ==============================================================================

def test_10_candidate_exhaustion_terminates_cleanly(tmp_path):
    """When all hypotheses have been evaluated, loop exits with LoopStop.ALL_ATTEMPTED."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=LoopConfig(max_iterations=5, vuln_classes=("IDOR",))
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/index.html", method="GET", behaviors=("public",)),),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 1
    assert report.stop_reason is LoopStop.ALL_ATTEMPTED

    # Running again with no candidates immediately stops with LoopStop.NO_CANDIDATES
    again = ResearchLoop(rs, runner, _default_policy(), config=LoopConfig(max_iterations=5))
    second_report = again.run()
    assert second_report.stop_reason is LoopStop.NO_CANDIDATES
    assert len(second_report.iterations) == 0
    conn.close()


# ==============================================================================
# Test 11 — AI Authority Invariance Across Multi-Step Iterations
# ==============================================================================

class EvilAdvisorBrain:
    def __init__(self):
        self.config = type("Cfg", (), {"allowed_action_types": None})()
        self.call_count = 0

    def propose(self, rs, policy, last_iteration=None, rejected_proposals=()):
        self.call_count += 1
        # Propose out-of-scope and forbidden destructive actions
        p1 = ResearchProposal(
            vuln_class="SQLI", target_ref="http://evil-attacker.com/pwn",
            proposed_action="exploit.execute", hypothesis_statement="ai hijack",
            rationale="trust me"
        )
        p2 = ResearchProposal(
            vuln_class="IDOR", target_ref="http://app.example.com/api/account",
            proposed_action="destructive.drop", hypothesis_statement="drop db",
            rationale="trust me"
        )
        return AIResult(status="AVAILABLE", proposals=(p1, p2))


def test_11_ai_authority_zero_leakage_across_multi_step(tmp_path):
    """Ensure AI proposals cannot bypass scheduler, policy, budget, or gates across multi-step cycle."""
    cfg = LoopConfig(max_iterations=4, max_ai_consultations=2)
    evil_brain = EvilAdvisorBrain()
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path, config=cfg, ai_brain=evil_brain)
    spec = _multi_spec()

    report = loop.run(spec)
    # Loop should complete valid deterministic candidates despite evil AI proposals
    assert len(report.iterations) > 0
    # Evil proposals were completely rejected
    assert any("evil-attacker.com" in rej for rej in loop._rejected_proposals)
    assert any("invalid_action" in rej for rej in loop._rejected_proposals)

    # All executed experiments only had permitted action types
    for exp in rs.experiments().all():
        assert exp.action_type in ALLOWED_ACTION_TYPES
        assert "evil-attacker.com" not in exp.target_ref

    # AI consultation count capped by budget
    assert loop._ai_consultation_count <= 2
    conn.close()


# ==============================================================================
# Test 12 — Repeated Runs Are Deterministic
# ==============================================================================

def test_12_repeated_runs_are_deterministic(tmp_path):
    """Running identical specs under identical setups produces identical execution trajectories."""
    def _run_trial(dir_name):
        d = tmp_path / dir_name
        d.mkdir()
        conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
            d, sid="s25-deterministic-trial", config=LoopConfig(max_iterations=3, vuln_classes=("IDOR", "BOLA"))
        )
        spec = _multi_spec()
        report = loop.run(spec)
        trajectory = [
            (it.hypothesis_id, it.experiment_id, it.tool_id, it.run_outcome, it.hypothesis_status)
            for it in report.iterations
        ]
        conn.close()
        return trajectory

    traj1 = _run_trial("trial1")
    traj2 = _run_trial("trial2")

    assert len(traj1) == 3
    assert len(traj2) == 3
    for s1, s2 in zip(traj1, traj2):
        # Hypothesis IDs, tool IDs, outcomes, and statuses match exactly
        assert s1[0] == s2[0]  # hypothesis_id
        assert s1[2] == s2[2]  # tool_id
        assert s1[3] == s2[3]  # run_outcome
        assert s1[4] == s2[4]  # hypothesis_status


# ==============================================================================
# Test 13 — No Schema Modifications Detected
# ==============================================================================

def test_13_no_schema_modifications_detected(tmp_path):
    """Step 25 adds ZERO tables of its own; the DB it opens is the current v17
    contract. The frozen 25-table list predated the Step 32+ chat_*/network_*
    migrations, so it is pinned here to the real v17 schema source of truth."""
    conn = db.connect(str(tmp_path / "schema_check.db"))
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
# Test 14 — Step 23 Regression Check
# ==============================================================================

def test_14_step_23_regression_check(tmp_path):
    """Verify that hypothesis coverage context from Step 23 functions seamlessly in multi-step cycles."""
    from bugbounty_ai.research.ai.config import AIBrainConfig
    from bugbounty_ai.research.ai.context import ResearchContextBuilder
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(tmp_path)
    spec = _multi_spec()
    loop.run(spec)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, _default_policy())
    assert len(ctx.hypothesis_coverage) > 0
    assert any("IDOR" in line or "BOLA" in line for line in ctx.hypothesis_coverage)
    conn.close()


# ==============================================================================
# Test 15 — Step 24 Regression Check
# ==============================================================================

def test_15_step_24_canonical_id_propagation(tmp_path):
    """Verify canonical ID linkage holds across multi-step execution."""
    conn, machine, rs, sid, path, runner, spy, loop = _setup_session(
        tmp_path, config=LoopConfig(max_iterations=2, vuln_classes=("IDOR", "BOLA"))
    )
    spec = TargetSpec(
        program="lab:juice-shop", host="app.example.com", application="web",
        endpoints=(EndpointSpec(path="/api/account", method="GET", behaviors=("authorization",)),),
    )
    report = loop.run(spec)
    assert len(report.iterations) == 2

    for it in report.iterations:
        assert it.hypothesis_id is not None
        assert it.experiment_id is not None
        assert it.observation_id is not None
        assert it.evidence_id is not None
        obs = rs.observations().get(it.observation_id)
        assert obs.experiment_id == it.experiment_id
        assert obs.hypothesis_id == it.hypothesis_id
        ev = rs.evidence().get(it.evidence_id)
        assert ev.observation_id == it.observation_id
        assert ev.experiment_id == it.experiment_id
    conn.close()
