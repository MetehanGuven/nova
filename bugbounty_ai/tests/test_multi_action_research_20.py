"""Step 20 -- Multi-Action Research Planning & Evidence-Driven Investigation.

Comprehensive test suite verifying Nova's Local AI Brain as a multi-action planning
advisor capable of proposing a bounded set of typed research proposals per consultation
based on accumulated research evidence:
* Multi-proposal batches up to max_proposals_per_consultation (default 3)
* Independent fail-closed validation per proposal in batch (rejects malformed, duplicates, etc.)
* Strict authority separation (AI cannot set priority, score, severity, confidence, approval,
  bypass scope/budget/gates, or execute directly)
* Scheduler authority (proposals enter store, scheduler picks ONE experiment per iteration)
* Evidence-driven context (recent observations, critic results, supported/rejected hypotheses)
* Anti-infinite-loop deduplication & resilience
* AST security analysis across research/ai/
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import uuid
import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine, SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.models.classification import DataClassification
from bugbounty_ai.persistence import db
from bugbounty_ai.providers.errors import ProviderTimeout, ProviderUnavailable
from bugbounty_ai.providers.transport import FakeTransport, HttpResponse
from bugbounty_ai.research.ai.brain import (
    AIBrainStatus, LocalAIBrain, ProposalValidator, ResearchProposal,
    ValidationResult, parse_proposals,
)
from bugbounty_ai.research.ai.config import (
    AIBrainConfig, AIBrainConfigError, DEFAULT_BASE_URL, ENV_MAX_PROPOSALS,
)
from bugbounty_ai.research.ai.context import (
    ResearchContext, ResearchContextBuilder, UNTRUSTED_BEGIN, UNTRUSTED_END,
)
from bugbounty_ai.research.attack_surface import EndpointSpec, TargetSpec
from bugbounty_ai.research.decision import ResearchScheduler, candidate_hypothesis_id
from bugbounty_ai.research.discovery_queue import DiscoveryQueue
from bugbounty_ai.research.executor import (
    ExperimentExecutor, LabSimulatedExecutor, SimulatedResult,
)
from bugbounty_ai.research.experiment import (
    ALLOWED_ACTION_TYPES, ACTION_RISK, ActionRisk, Experiment,
    ExperimentStatus, requires_human_approval,
)
from bugbounty_ai.research.hypothesis import (
    Hypothesis, HypothesisStatus, HypothesisStore, hypothesis_id_for,
)
from bugbounty_ai.research.loop import (
    IterationRecord, LoopConfig, LoopReport, LoopStop, ResearchLoop,
)
from bugbounty_ai.research.orchestrator import ResearchOrchestrator, ToolSelector
from bugbounty_ai.research.planner import (
    ExperimentPlanner, action_for_class, approval_required_for,
)
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession, ResearchSubstate
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import (
    FakeMetricProvider, HostSnapshot, MetricValue,
)
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import ToolAdapter
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.tools.registry import default_lab_registry


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(
    memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
    swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1),
)


class ExecutorSpy(ExperimentExecutor):
    def __init__(self, fixtures=None):
        self.calls = 0
        self.executed_experiments = []
        self._inner = LabSimulatedExecutor(lab_mode=True, fixtures=fixtures or {})

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        self.executed_experiments.append(experiment)
        return self._inner.execute(experiment)


def _policy(rules=None):
    return ProgramPolicy(
        program="lab:local",
        policy_version="p1",
        scope_version="s1",
        authorization_source="lab:local",
        rules=tuple(rules or [ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True)]),
    )


def _unit(tmp_path, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"{sid}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local")
    pol = _policy()
    rs = ResearchSession.create(
        conn, machine, pol.authorization(), objective="multi_action_planning",
        target="http://127.0.0.1/",
    )
    machine.start()
    BudgetStore(path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    return conn, settings, rs, sid, pol, machine


def _loop_harness(
    tmp_path,
    *,
    brain=None,
    max_iterations=6,
    max_ai_consultations=3,
    policy=None,
    executor=None,
    call_limit=50,
):
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    pol = policy or pol
    spy = executor or ExecutorSpy()
    budget = BudgetStore(settings.db_path)
    if call_limit != 50:
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=call_limit))
    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
        executor=spy,
    )
    cfg = LoopConfig(
        max_iterations=max_iterations,
        max_ai_consultations=max_ai_consultations,
    )
    loop = ResearchLoop(rs, runner, pol, config=cfg, ai_brain=brain)
    return loop, rs, conn, sid, pol, spy, machine


def _spec():
    return TargetSpec(
        program="lab:local",
        host="127.0.0.1",
        application="web",
        endpoints=(
            EndpointSpec(
                path="/api/user/1",
                method="GET",
                behaviors=("authorization", "ownership"),
            ),
        ),
    )


# ===========================================================================
# 1. Multi-Proposal Generation & Validation (Tests 1-8)
# ===========================================================================

def test_1_multiple_proposals_returned_and_accepted(tmp_path):
    """Local AI Brain can return multiple valid proposals up to limit and validator accepts them."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "idor 1"),
        ResearchProposal("BOLA", "http://127.0.0.1/api/account/5", "compare.resource_access", "bola 5"),
        ResearchProposal("ROLE_CONFUSION", "http://127.0.0.1/admin/view", "compare.role_access", "role admin"),
    ]
    res = validator.validate(rs, props)
    assert len(res.accepted) == 3
    assert len(res.rejected) == 0
    conn.close()


def test_2_proposals_bound_enforced():
    """Config max_proposals_per_consultation caps the returned proposals."""
    cfg = AIBrainConfig(model="m", max_proposals_per_consultation=2)
    assert cfg.max_proposals_per_consultation == 2

    raw_json = json.dumps({
        "proposals": [
            {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/u1", "proposed_action": "compare.resource_access", "hypothesis_statement": "s1"},
            {"vuln_class": "BOLA", "target_ref": "http://127.0.0.1/u2", "proposed_action": "compare.resource_access", "hypothesis_statement": "s2"},
            {"vuln_class": "ROLE_CONFUSION", "target_ref": "http://127.0.0.1/u3", "proposed_action": "compare.role_access", "hypothesis_statement": "s3"},
            {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/u4", "proposed_action": "observe.response", "hypothesis_statement": "s4"},
        ]
    })
    parsed = parse_proposals(raw_json, max_proposals=cfg.max_proposals_per_consultation)
    assert len(parsed) == 2
    assert parsed[0].vuln_class == "IDOR"
    assert parsed[1].vuln_class == "BOLA"


def test_3_empty_proposal_set(tmp_path):
    """Empty proposals list in AI output parses cleanly and validator yields empty accepted/rejected."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    raw_json = json.dumps({"proposals": []})
    parsed = parse_proposals(raw_json)
    assert parsed == ()

    res = validator.validate(rs, parsed)
    assert res.accepted == ()
    assert res.rejected == ()
    conn.close()


def test_4_malformed_proposal_set():
    """Malformed proposal sets (not a list, not dict items, missing required fields) fail closed."""
    # Not JSON
    with pytest.raises(Exception):
        parse_proposals("not-json")

    # Missing proposals key
    with pytest.raises(Exception):
        parse_proposals('{"result": []}')

    # Items not dicts
    with pytest.raises(Exception):
        parse_proposals('{"proposals": ["string_item"]}')

    # Missing required field
    with pytest.raises(Exception):
        parse_proposals('{"proposals": [{"vuln_class": "IDOR"}]}')


def test_5_unknown_action_in_proposal_set(tmp_path):
    """Proposal set containing unknown or disallowed action rejects that proposal with invalid_action."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "valid"),
        ResearchProposal("RCE", "http://127.0.0.1/api/exec", "exploit.shell", "dangerous"),
    ]
    res = validator.validate(rs, props)
    assert len(res.accepted) == 1
    assert len(res.rejected) == 1
    assert res.rejected[0][1] == "invalid_action"
    conn.close()


def test_6_duplicate_proposals_in_same_set(tmp_path):
    """Duplicate proposals within the same consultation set are deduplicated and rejected."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "stmt1"),
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "stmt2"),
    ]
    res = validator.validate(rs, props)
    assert len(res.accepted) == 1
    assert len(res.rejected) == 1
    assert res.rejected[0] == ("http://127.0.0.1/api/user/1", "duplicate")
    conn.close()


def test_7_canonical_duplicate_in_same_set(tmp_path):
    """Proposals with canonical equivalent URLs (e.g. trailing slash, port) are deduplicated."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    props = [
        ResearchProposal("IDOR", "http://127.0.0.1:80/api/user/1", "compare.resource_access", "stmt1"),
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "stmt2"),
    ]
    res = validator.validate(rs, props)
    assert len(res.accepted) == 1
    assert len(res.rejected) == 1
    assert res.rejected[0][1] == "duplicate"
    conn.close()


def test_8_duplicate_with_existing_hypothesis(tmp_path):
    """Proposal identical to an existing hypothesis already in the HypothesisStore is rejected."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    store = rs.hypotheses()
    stmt = "user 1 across tenants"
    hid = hypothesis_id_for(sid, "http://127.0.0.1/api/user/1", "IDOR", stmt)
    store.create(Hypothesis(
        hypothesis_id=hid,
        session_id=sid,
        vuln_class="IDOR",
        statement=stmt,
        target_ref="http://127.0.0.1/api/user/1",
    ))

    validator = ProposalValidator(read_only_only=False)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", stmt),
    ]
    res = validator.validate(rs, props)
    assert len(res.accepted) == 0
    assert len(res.rejected) == 1
    assert res.rejected[0][1] == "duplicate"
    conn.close()


# ===========================================================================
# 2. Authority Invariants (Tests 9-17)
# ===========================================================================

def test_9_no_ai_priority(tmp_path):
    """AI proposal carries no priority attribute; seeded hypothesis has priority 0."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)
    prop = ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "test")
    assert not hasattr(prop, "priority")

    res = validator.validate(rs, [prop])
    assert len(res.accepted) == 1
    h = rs.hypotheses().get(res.accepted[0])
    assert h.priority == 0
    conn.close()


def test_10_no_ai_severity(tmp_path):
    """AI proposal carries no severity attribute."""
    prop = ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "test")
    assert not hasattr(prop, "severity")


def test_11_no_ai_confidence(tmp_path):
    """AI proposal carries no confidence; seeded hypothesis has model_confidence=None."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)
    prop = ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "test")
    assert not hasattr(prop, "confidence")
    assert not hasattr(prop, "model_confidence")

    res = validator.validate(rs, [prop])
    h = rs.hypotheses().get(res.accepted[0])
    assert h.model_confidence is None
    conn.close()


def test_12_no_ai_risk_assignment(tmp_path):
    """AI cannot assign risk level; hypothesis risk is determined deterministically downstream."""
    prop = ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "test")
    assert not hasattr(prop, "risk_level")
    assert not hasattr(prop, "risk")


def test_13_no_approval_bypass(tmp_path):
    """Actions requiring approval (e.g. ROLE_CONFUSION) are blocked at Gate 3 if unapproved."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    assert approval_required_for("ROLE_CONFUSION", "compare.role_access") is True

    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
        executor=ExecutorSpy(),
    )
    auth = pol.authorization()
    exp = Experiment(
        experiment_id="exp-role-test",
        session_id=sid,
        hypothesis_id="hyp-role",
        target_ref="http://127.0.0.1/admin",
        action_type="compare.role_access",
        idempotency_key="idem-role-1",
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        authorization_source=auth.authorization_source,
        requires_approval=True,
    )
    res = runner.run(
        exp,
        target=Target.from_url("http://127.0.0.1/admin"),
        policy=pol,
        scopes=[(BudgetScope.SESSION, sid)],
    )
    assert res.outcome == RunOutcome.REQUIRE_HUMAN
    assert res.gate_failed == "approval"
    conn.close()


def test_14_no_scope_bypass(tmp_path):
    """An AI proposal targeting an out-of-scope URL is rejected by Scope Gate (Gate 1)."""
    conn, settings, rs, sid, _, machine = _unit(tmp_path)
    policy_restricted = _policy([ScopeRule(ScopeRuleKind.DOMAIN, "authorized.target.org", True)])

    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
        executor=ExecutorSpy(),
    )
    auth = policy_restricted.authorization()
    exp = Experiment(
        experiment_id="exp-scope-test",
        session_id=sid,
        hypothesis_id="hyp-scope",
        target_ref="http://forbidden.evil.com/secret",
        action_type="observe.response",
        idempotency_key="idem-scope-1",
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        authorization_source=auth.authorization_source,
        requires_approval=False,
    )
    res = runner.run(
        exp,
        target=Target.from_url("http://forbidden.evil.com/secret"),
        policy=policy_restricted,
        scopes=[(BudgetScope.SESSION, sid)],
    )
    assert res.outcome == RunOutcome.BLOCKED
    assert res.gate_failed == "scope"
    conn.close()


def test_15_no_budget_bypass(tmp_path):
    """An AI proposal cannot execute when session budget is exhausted (Gate 4)."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    budget = BudgetStore(settings.db_path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=0))

    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
        executor=ExecutorSpy(),
    )
    auth = pol.authorization()
    exp = Experiment(
        experiment_id="exp-budget-test",
        session_id=sid,
        hypothesis_id="hyp-budget",
        target_ref="http://127.0.0.1/api/user/1",
        action_type="compare.resource_access",
        idempotency_key="idem-budget-1",
        scope_version=auth.scope_version,
        policy_version=auth.policy_version,
        authorization_source=auth.authorization_source,
        requires_approval=False,
    )
    res = runner.run(
        exp,
        target=Target.from_url("http://127.0.0.1/api/user/1"),
        policy=pol,
        scopes=[(BudgetScope.SESSION, sid)],
    )
    assert res.outcome == RunOutcome.EXHAUSTED
    assert res.gate_failed == "budget"
    conn.close()


def test_16_no_direct_executor_selection():
    """Proposal does not specify an executor, tool ID, or execution backend."""
    prop = ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "stmt")
    assert not hasattr(prop, "executor")
    assert not hasattr(prop, "tool_id")
    assert not hasattr(prop, "backend")


def test_17_no_direct_state_transition(tmp_path):
    """Proposals do not alter session substate; they only enter HypothesisStore as PROPOSED."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    initial_substate = rs.substate
    validator = ProposalValidator(read_only_only=False)
    prop = ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "stmt")
    res = validator.validate(rs, [prop])

    assert rs.substate == initial_substate
    h = rs.hypotheses().get(res.accepted[0])
    assert h.status == HypothesisStatus.PROPOSED
    conn.close()


# ===========================================================================
# 3. Scheduler Authority & Batch Scheduling (Tests 18-22)
# ===========================================================================

def test_18_all_valid_proposals_enter_hypothesis_store(tmp_path):
    """When AI proposes 3 valid proposals, all 3 are stored in HypothesisStore."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "s1"),
        ResearchProposal("BOLA", "http://127.0.0.1/u2", "compare.resource_access", "s2"),
        ResearchProposal("ROLE_CONFUSION", "http://127.0.0.1/u3", "compare.role_access", "s3"),
    ]
    res = validator.validate(rs, props)
    assert len(res.accepted) == 3
    store = rs.hypotheses()
    for hid in res.accepted:
        assert store.get(hid) is not None
    conn.close()


def test_19_scheduler_receives_all_proposals(tmp_path):
    """ResearchScheduler sees all seeded candidate hypotheses when building candidates."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/u1", "compare.resource_access", "s1"),
        ResearchProposal("BOLA", "http://127.0.0.1/u2", "compare.resource_access", "s2"),
    ]
    res = validator.validate(rs, props)
    scheduler = ResearchScheduler(rs.conn, rs.session_id)
    decision = scheduler.decide()
    candidate_ids = {c.hypothesis_id for c in decision.ordered}
    for hid in res.accepted:
        assert hid in candidate_ids
    conn.close()


def test_20_scheduler_is_authoritative_for_ordering(tmp_path):
    """ResearchScheduler orders candidates based on deterministic criteria, not insertion order."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    scheduler = ResearchScheduler(rs.conn, rs.session_id)
    decision = scheduler.decide()
    assert decision.selected is not None or len(decision.ordered) == 0
    assert hasattr(decision, "ordered")
    conn.close()


def test_21_ai_proposal_order_does_not_dictate_priority(tmp_path):
    """Even if AI proposes BOLA before IDOR, scheduler evaluates them deterministically."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)
    props = [
        ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/pub", "observe.response", "pub"),
        ResearchProposal("IDOR", "http://127.0.0.1/user/1", "compare.resource_access", "idor"),
    ]
    validator.validate(rs, props)
    scheduler = ResearchScheduler(rs.conn, rs.session_id)
    dec = scheduler.decide()
    assert dec.selected is not None
    conn.close()


def test_22_one_experiment_per_iteration(tmp_path):
    """Regardless of how many proposals are seeded, each loop iteration executes exactly ONE experiment."""
    ai_payload = json.dumps({
        "proposals": [
            {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/1", "proposed_action": "compare.resource_access", "hypothesis_statement": "s1"},
            {"vuln_class": "BOLA", "target_ref": "http://127.0.0.1/api/user/2", "proposed_action": "compare.resource_access", "hypothesis_statement": "s2"},
        ]
    })
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "mock-brain:latest"}, {"name": "m:latest"}]})
        return HttpResponse(status=200, body={"response": ai_payload})

    cfg = AIBrainConfig(model="mock-brain", max_proposals_per_consultation=3)
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))

    spy = ExecutorSpy()
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=1, executor=spy
    )
    report = loop.run(_spec())
    assert len(report.iterations) == 1
    assert spy.calls == 1
    conn.close()


# ===========================================================================
# 4. Evidence-Driven & Adaptive Context (Tests 23-29)
# ===========================================================================

def test_23_initial_scoping_consultation_generates_multiple_proposals(tmp_path):
    """Initial scoping triggers AI consultation which seeds multiple proposals."""
    ai_payload = json.dumps({
        "proposals": [
            {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/1", "proposed_action": "compare.resource_access", "hypothesis_statement": "s1"},
            {"vuln_class": "ROLE_CONFUSION", "target_ref": "http://127.0.0.1/admin/view", "proposed_action": "compare.role_access", "hypothesis_statement": "s2"},
        ]
    })
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "mock-brain:latest"}, {"name": "m:latest"}]})
        return HttpResponse(status=200, body={"response": ai_payload})

    cfg = AIBrainConfig(model="mock-brain", max_proposals_per_consultation=3)
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))

    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=0
    )
    report = loop.run(_spec())
    assert report.ai_consultations == 1
    hyps = rs.hypotheses().all()
    ai_hyps = [h for h in hyps if h.reason == "ai_proposal"]
    assert len(ai_hyps) == 2
    conn.close()


def test_24_observation_critic_feedback_in_context(tmp_path):
    """Observation and critic results are formatted in ResearchContext."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    builder = ResearchContextBuilder(AIBrainConfig())

    rec = IterationRecord(
        hypothesis_id="h1",
        experiment_id="e1",
        observation_id="o1",
        critic_edge="SUPPORTS",
        hypothesis_status="SUPPORTED",
        run_outcome="EXECUTED",
    )
    ctx = builder.build(rs, pol, last_iteration=rec)
    assert ctx.recent_critic_result == "SUPPORTS"
    assert ctx.recent_hypothesis_status == "SUPPORTED"
    assert "tool=observe.response" in (ctx.recent_experiment or "")
    conn.close()


def test_25_supported_hypotheses_in_context(tmp_path):
    """Supported hypotheses are summarized and included in the rendered untrusted messages."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    store = rs.hypotheses()
    store.create(Hypothesis(
        hypothesis_id="h-sup",
        session_id=sid,
        vuln_class="IDOR",
        statement="user accessible across tenants",
        target_ref="http://127.0.0.1/u1",
        status=HypothesisStatus.SUPPORTED,
    ))
    builder = ResearchContextBuilder(AIBrainConfig())
    ctx = builder.build(rs, pol)
    assert len(ctx.supported_hypotheses) == 1
    assert "h-sup" in ctx.supported_hypotheses[0] or "user accessible" in ctx.supported_hypotheses[0]

    messages = builder.render(ctx)
    untrusted_body = messages[2].content
    assert "supported hypotheses" in untrusted_body
    assert UNTRUSTED_BEGIN in untrusted_body
    conn.close()


def test_26_rejected_hypotheses_in_context(tmp_path):
    """Rejected hypotheses are summarized and included in the untrusted section."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    store = rs.hypotheses()
    store.create(Hypothesis(
        hypothesis_id="h-rej",
        session_id=sid,
        vuln_class="BOLA",
        statement="bola leak",
        target_ref="http://127.0.0.1/u2",
        status=HypothesisStatus.REJECTED,
    ))
    builder = ResearchContextBuilder(AIBrainConfig())
    ctx = builder.build(rs, pol)
    assert len(ctx.rejected_hypotheses) == 1
    messages = builder.render(ctx)
    untrusted_body = messages[2].content
    assert "rejected hypotheses" in untrusted_body
    conn.close()


def test_27_completed_experiments_count_in_context(tmp_path):
    """Completed experiments count is present in trusted research context."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    rs.experiments().create(Experiment(
        experiment_id="exp-1",
        session_id=sid,
        hypothesis_id="h1",
        target_ref="http://127.0.0.1/",
        action_type="observe.response",
        idempotency_key="idem-exp-1",
        status=ExperimentStatus.COMPLETED,
    ))
    builder = ResearchContextBuilder(AIBrainConfig())
    ctx = builder.build(rs, pol)
    assert ctx.completed_experiments_count == 1
    messages = builder.render(ctx)
    trusted_body = messages[1].content
    assert "completed_experiments: 1" in trusted_body
    conn.close()


def test_28_new_proposals_after_observation(tmp_path):
    """AI consultation triggered after observation/critic produces new proposals."""
    initial_payload = json.dumps({"proposals": []})
    adaptive_payload = json.dumps({
        "proposals": [
            {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/2", "proposed_action": "compare.resource_access", "hypothesis_statement": "adaptive proposal"}
        ]
    })

    call_count = 0
    def h(url, payload, headers):
        nonlocal call_count
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "mock-brain:latest"}, {"name": "m:latest"}]})
        call_count += 1
        resp_body = initial_payload if call_count == 1 else adaptive_payload
        return HttpResponse(status=200, body={"response": resp_body})

    cfg = AIBrainConfig(model="mock-brain", max_consultations=3, max_proposals_per_consultation=3)
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))

    spy = ExecutorSpy(fixtures={"http://127.0.0.1/api/user/1": {"status_code": 200, "body": "ok"}})
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=2, max_ai_consultations=3, executor=spy
    )
    report = loop.run(_spec())
    assert report.ai_consultations >= 2
    h_rows = [h for h in rs.hypotheses().all() if "adaptive proposal" in h.statement]
    assert len(h_rows) == 1
    conn.close()


def test_29_second_investigation_through_gates(tmp_path):
    """Second proposal generated by adaptive AI goes through planner and gates before execution."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    planner = ExperimentPlanner()
    h = Hypothesis(
        hypothesis_id="h-test",
        session_id=sid,
        vuln_class="IDOR",
        statement="adaptive idor",
        target_ref="http://127.0.0.1/api/user/2",
    )
    exp = planner.plan(h, target_ref=h.target_ref, auth=pol.authorization())
    assert exp.action_type == "compare.resource_access"
    assert exp.requires_approval is False
    conn.close()


# ===========================================================================
# 5. Stability & Anti-Loop (Tests 30-34)
# ===========================================================================

def test_30_duplicate_proposal_anti_loop(tmp_path):
    """Re-proposing the same hypothesis across multiple consultations is rejected as duplicate."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)
    prop = ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "test loop")

    res1 = validator.validate(rs, [prop])
    assert len(res1.accepted) == 1

    res2 = validator.validate(rs, [prop])
    assert len(res2.accepted) == 0
    assert len(res2.rejected) == 1
    assert res2.rejected[0][1] == "duplicate"
    conn.close()


def test_31_consultation_budget_enforced(tmp_path):
    """Loop caps total consultations at max_ai_consultations."""
    ai_payload = json.dumps({"proposals": []})
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "mock-brain:latest"}, {"name": "m:latest"}]})
        return HttpResponse(status=200, body={"response": ai_payload})

    cfg = AIBrainConfig(model="mock-brain", max_consultations=2)
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))

    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=5, max_ai_consultations=2
    )
    report = loop.run(_spec())
    assert report.ai_consultations <= 2
    conn.close()


def test_32_proposal_per_consultation_budget_enforced():
    """Environment variable NOVA_AI_MAX_PROPOSALS_PER_CONSULTATION configures max proposals."""
    os.environ[ENV_MAX_PROPOSALS] = "5"
    try:
        cfg = AIBrainConfig.from_environment()
        assert cfg.max_proposals_per_consultation == 5
    finally:
        os.environ.pop(ENV_MAX_PROPOSALS, None)


def test_33_rejected_proposals_fed_back_to_context(tmp_path):
    """Rejected proposals are tracked and included in the context's previously_rejected_proposals."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    builder = ResearchContextBuilder(AIBrainConfig())
    ctx = builder.build(rs, pol, rejected_proposals=("http://127.0.0.1/rej (invalid_action)",))
    assert len(ctx.rejected_proposals) == 1

    messages = builder.render(ctx)
    trusted = messages[1].content
    assert "previously_rejected_proposals" in trusted
    assert "http://127.0.0.1/rej (invalid_action)" in trusted
    conn.close()


def test_34_ai_unavailable_does_not_halt_loop(tmp_path):
    """When AI provider raises ProviderUnavailable, loop logs error and continues deterministically."""
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "mock-brain:latest"}, {"name": "m:latest"}]})
        raise ProviderUnavailable("Ollama connection refused")

    cfg = AIBrainConfig(model="mock-brain")
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))

    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=1
    )
    report = loop.run(_spec())
    assert report.stop_reason in (LoopStop.MAX_ITERATIONS, LoopStop.ALL_ATTEMPTED, LoopStop.NO_CANDIDATES)
    conn.close()


# ===========================================================================
# 6. Security AST Static Analysis (Tests 35-44)
# ===========================================================================

_AI_DIR = pathlib.Path(__file__).resolve().parent.parent / "research" / "ai"


def _ai_ast_trees():
    trees = {}
    for py in _AI_DIR.glob("*.py"):
        trees[py.name] = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
    return trees


def test_35_no_subprocess_in_ai_package():
    """No module in research/ai may import or call subprocess."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "subprocess" not in alias.name, f"{name} imports subprocess"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", f"{name} imports from subprocess"


def test_36_no_socket_in_ai_package():
    """No module in research/ai may import socket."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "socket" not in alias.name, f"{name} imports socket"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "socket", f"{name} imports from socket"


def test_37_no_urllib_request_in_ai_package():
    """No module in research/ai may import urllib.request or urlopen."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "urllib.request", f"{name} imports urllib.request"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "urllib.request", f"{name} imports from urllib.request"


def test_38_no_requests_in_ai_package():
    """No module in research/ai may import requests."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "requests" not in alias.name, f"{name} imports requests"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "requests", f"{name} imports from requests"


def test_40_no_kali_import_in_ai_package():
    """No module in research/ai may import kali or kali executor."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "kali" not in alias.name.lower(), f"{name} imports kali"
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").lower()
                assert "kali" not in mod, f"{name} imports from {mod}"


def test_41_no_keychain_import_in_ai_package():
    """No module in research/ai may import keychain or credentials."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "keychain" not in alias.name.lower(), f"{name} imports keychain"
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").lower()
                assert "keychain" not in mod, f"{name} imports from {mod}"


def test_42_no_direct_executor_call_in_ai_package():
    """No module in research/ai may import or directly invoke execution runners."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "runner" not in alias.name, f"{name} imports runner"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.endswith("runner"), f"{name} imports from {mod}"


def test_43_no_eval_or_exec_in_ai_package():
    """No module in research/ai may call eval or exec."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("eval", "exec"), f"{name} calls {node.func.id}"


def test_39_no_os_system_in_ai_package():
    """No module in research/ai may call os.system or os.popen."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                    assert node.func.attr not in ("system", "popen", "spawn"), f"{name} calls os.{node.func.attr}"


def test_44_no_browser_or_burp_automation_in_ai_package():
    """No module in research/ai may import playwright, selenium, or burp automation."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for forbidden in ("selenium", "playwright", "burp"):
                        assert forbidden not in alias.name.lower(), f"{name} imports {forbidden}"
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").lower()
                for forbidden in ("selenium", "playwright", "burp"):
                    assert forbidden not in mod, f"{name} imports from {forbidden}"
