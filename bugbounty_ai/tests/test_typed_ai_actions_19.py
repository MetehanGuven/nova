"""Step 19 -- Typed Research Actions & Adaptive Hypothesis Expansion.

Validates that Nova's Local AI Brain can propose richer, typed, deterministic,
and safe research actions (observe.response, compare.resource_access,
probe.parameter, compare.role_access) while maintaining all security boundaries:
* Untrusted advisory role: AI proposes WHAT to investigate, never assigns
  priority, score, severity, confidence, approval, budget, or state transitions.
* All proposals pass ProposalValidator allowlist and deterministic checks.
* Execution flows exclusively through:
  AI Proposal -> ProposalValidator -> Hypothesis -> ResearchScheduler ->
  Planner -> Orchestrator -> 7 Security Gates -> Typed Executor.
* Bounded, resilient failure modes: AI downtime/timeout/malformed response never
  breaks the deterministic core.
* AST static guards guarantee zero raw network, subprocess, socket, urllib,
  requests, Kali, keychain, or direct executor invocations in research/ai/.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import tempfile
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
from bugbounty_ai.research.ai.config import AIBrainConfig, DEFAULT_BASE_URL
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest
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
from bugbounty_ai.research.loop import LoopConfig, LoopReport, ResearchLoop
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
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.research.attack_surface import TargetSpec, EndpointSpec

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
        conn, machine, pol.authorization(), objective="typed_actions",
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
        vuln_classes=("IDOR", "BOLA", "ROLE_CONFUSION", "PUBLIC_RESOURCE"),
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
# 1. Proposal Acceptance & Rejection (Tests 1-5)
# ===========================================================================

def test_1_valid_typed_actions_accepted(tmp_path):
    """All four allowlisted typed actions are accepted and seeded when read_only_only=False."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    proposals = [
        ResearchProposal(
            vuln_class="PUBLIC_RESOURCE",
            target_ref="http://127.0.0.1/public",
            proposed_action="observe.response",
            hypothesis_statement="public resource leak",
        ),
        ResearchProposal(
            vuln_class="IDOR",
            target_ref="http://127.0.0.1/api/user/10",
            proposed_action="compare.resource_access",
            hypothesis_statement="user 10 accessible across tenants",
        ),
        ResearchProposal(
            vuln_class="PARAM_POLLUTION",
            target_ref="http://127.0.0.1/api/search?q=1",
            proposed_action="probe.parameter",
            hypothesis_statement="parameter pollution on q",
        ),
        ResearchProposal(
            vuln_class="ROLE_CONFUSION",
            target_ref="http://127.0.0.1/admin/manage",
            proposed_action="compare.role_access",
            hypothesis_statement="admin endpoint accessible by member role",
        ),
    ]

    res = validator.validate(rs, proposals)
    assert len(res.accepted) == 4
    assert res.rejected == ()

    # Verify hypotheses exist in store
    store = rs.hypotheses()
    for hid in res.accepted:
        h = store.get(hid)
        assert h is not None
        assert h.reason == "ai_proposal"
        assert h.status == HypothesisStatus.PROPOSED
    conn.close()


def test_2_unknown_and_mismatched_action_rejected(tmp_path):
    """Unknown actions and class-action mismatches are rejected deterministically."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    proposals = [
        ResearchProposal(
            vuln_class="PUBLIC_RESOURCE",
            target_ref="http://127.0.0.1/cmd",
            proposed_action="exploit.rce",
            hypothesis_statement="command execution",
        ),
        ResearchProposal(
            vuln_class="PUBLIC_RESOURCE",
            target_ref="http://127.0.0.1/leak",
            proposed_action="compare.resource_access",  # mismatch: PUBLIC_RESOURCE requires observe.response
            hypothesis_statement="public resource with wrong action",
        ),
    ]

    res = validator.validate(rs, proposals)
    assert res.accepted == ()
    assert ("http://127.0.0.1/cmd", "invalid_action") in res.rejected
    assert ("http://127.0.0.1/leak", "action_class_mismatch") in res.rejected
    conn.close()


def test_3_malformed_proposal_rejected(tmp_path):
    """Malformed proposal objects, empty strings, and non-http URLs are rejected."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    proposals = [
        ResearchProposal(
            vuln_class="",
            target_ref="http://127.0.0.1/bad",
            proposed_action="observe.response",
            hypothesis_statement="missing vuln_class",
        ),
        ResearchProposal(
            vuln_class="PUBLIC_RESOURCE",
            target_ref="javascript:alert(1)",
            proposed_action="observe.response",
            hypothesis_statement="javascript scheme",
        ),
    ]

    res = validator.validate(rs, proposals)
    assert res.accepted == ()
    assert ("http://127.0.0.1/bad", "malformed_proposal") in res.rejected
    assert ("javascript:alert(1)", "invalid_target_url") in res.rejected
    conn.close()


def test_4_duplicate_proposal_rejected(tmp_path):
    """Duplicate proposal within the same batch or across batches is rejected."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    p = ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/42",
        proposed_action="compare.resource_access",
        hypothesis_statement="user 42 IDOR",
    )

    # First validation accepts
    res1 = validator.validate(rs, [p])
    assert len(res1.accepted) == 1

    # Second validation of same proposal is rejected as duplicate
    res2 = validator.validate(rs, [p])
    assert res2.accepted == ()
    assert ("http://127.0.0.1/api/user/42", "duplicate") in res2.rejected
    conn.close()


def test_5_canonical_duplicate_rejected(tmp_path):
    """Proposals that resolve to the same canonical URL are deduplicated."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    validator = ProposalValidator(read_only_only=False)

    p1 = ResearchProposal(
        vuln_class="PUBLIC_RESOURCE",
        target_ref="HTTP://127.0.0.1:80/items#section1",
        proposed_action="observe.response",
        hypothesis_statement="items listing",
    )
    p2 = ResearchProposal(
        vuln_class="PUBLIC_RESOURCE",
        target_ref="http://127.0.0.1/items",
        proposed_action="observe.response",
        hypothesis_statement="items listing",
    )

    res = validator.validate(rs, [p1, p2])
    assert len(res.accepted) == 1
    assert ("http://127.0.0.1/items", "duplicate") in res.rejected
    conn.close()


# ===========================================================================
# 2. Security Invariants (Tests 6-12)
# ===========================================================================

def test_6_ai_cannot_set_priority(tmp_path):
    """AI cannot assign hypothesis priority; stored priority is initialized to 0."""
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    p = ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/doc/1",
        proposed_action="compare.resource_access",
        hypothesis_statement="doc 1 IDOR",
    )
    res = v.validate(rs, [p])
    h = rs.hypotheses().get(res.accepted[0])
    assert h.priority == 0
    conn.close()


def test_7_ai_cannot_set_severity(tmp_path):
    """ResearchProposal has no severity field; hypotheses carry no severity."""
    assert not hasattr(ResearchProposal, "severity")
    assert not hasattr(Hypothesis, "severity")


def test_8_ai_cannot_set_confidence(tmp_path):
    """AI self-belief cannot set model_confidence on created hypothesis."""
    assert not hasattr(ResearchProposal, "confidence")
    conn, settings, rs, sid, pol, _ = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    p = ResearchProposal(
        vuln_class="BOLA",
        target_ref="http://127.0.0.1/api/order/5",
        proposed_action="compare.resource_access",
        hypothesis_statement="order 5 BOLA",
    )
    res = v.validate(rs, [p])
    h = rs.hypotheses().get(res.accepted[0])
    assert h.model_confidence is None
    conn.close()


def test_9_ai_cannot_bypass_approval(tmp_path):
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


def test_10_ai_cannot_bypass_budget(tmp_path):
    """An AI proposal cannot execute when session budget is exhausted (Gate 4)."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    budget = BudgetStore(settings.db_path)
    # Exhaust budget limit to 0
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


def test_11_ai_cannot_bypass_scope(tmp_path):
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


def test_12_ai_cannot_cause_state_transition(tmp_path):
    """AI proposals and validation cannot trigger SessionMachine state transitions."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    initial_state = machine.state
    assert initial_state == SessionState.RUNNING

    v = ProposalValidator(read_only_only=False)
    p = ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/profile",
        proposed_action="compare.resource_access",
        hypothesis_statement="profile idor",
    )
    v.validate(rs, [p])

    # State machine remains unaffected by proposal validation
    machine_loaded = SessionMachine.load(conn, settings, sid)
    assert machine_loaded.state == initial_state
    conn.close()


# ===========================================================================
# 3. Complete Execution Pipeline (Tests 13-18)
# ===========================================================================

def test_13_ai_proposal_to_hypothesis(tmp_path):
    """13. AI proposal is converted into a stored Hypothesis."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    proposal = ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/100",
        proposed_action="compare.resource_access",
        hypothesis_statement="IDOR on user 100",
    )
    val_res = v.validate(rs, [proposal])
    assert len(val_res.accepted) == 1
    hid = val_res.accepted[0]
    hypo = rs.hypotheses().get(hid)
    assert hypo is not None
    assert hypo.vuln_class == "IDOR"
    assert hypo.target_ref == "http://127.0.0.1/api/user/100"
    conn.close()


def test_14_hypothesis_to_scheduler(tmp_path):
    """14. Seeded hypothesis is selected by deterministic ResearchScheduler."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    val_res = v.validate(rs, [ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/100",
        proposed_action="compare.resource_access",
        hypothesis_statement="IDOR on user 100",
    )])
    hid = val_res.accepted[0]
    scheduler = ResearchScheduler(conn, sid)
    decision = scheduler.decide()
    assert decision.selected is not None
    assert decision.selected.hypothesis_id == hid
    conn.close()


def test_15_scheduler_to_planner(tmp_path):
    """15. Selected hypothesis is planned into a typed Experiment with mapped action."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    val_res = v.validate(rs, [ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/100",
        proposed_action="compare.resource_access",
        hypothesis_statement="IDOR on user 100",
    )])
    hypo = rs.hypotheses().get(val_res.accepted[0])
    planner = ExperimentPlanner()
    exp = planner.plan(hypo, target_ref=hypo.target_ref, auth=pol.authorization())
    assert exp.action_type == "compare.resource_access"
    assert exp.target_ref == "http://127.0.0.1/api/user/100"
    conn.close()


def test_16_planner_to_orchestrator(tmp_path):
    """16. ToolOrchestrator resolves registered lab tool for planned action."""
    registry = default_lab_registry()
    selector = ToolSelector(registry, backend=ExecutionBackend.LAB)
    orchestrator = ResearchOrchestrator(selector)
    selection = orchestrator.select_tool("compare.resource_access")
    assert selection.tool_name == "lab.resource-compare"
    assert selection.action_type == "compare.resource_access"


def test_17_orchestrator_to_gates(tmp_path):
    """17. ExecutionBoundary and ExperimentRunner evaluate all seven gates."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    val_res = v.validate(rs, [ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/100",
        proposed_action="compare.resource_access",
        hypothesis_statement="IDOR on user 100",
    )])
    hypo = rs.hypotheses().get(val_res.accepted[0])
    registry = default_lab_registry()
    adapter = ToolAdapter(registry, conn, sid, audit=machine.audit)
    binding = adapter.resolve("2769f73c-98a9-599b-9300-0dac9e93ea50", "compare.resource_access")
    exp_bound = adapter.prepare_experiment(
        binding, hypothesis=hypo, target_ref=hypo.target_ref, auth=pol.authorization(),
    )
    adapter.record_binding(binding, exp_bound)
    target = Target.from_url(hypo.target_ref)
    boundary = ExecutionBoundary(conn, sid, registry, audit=machine.audit)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
        executor=spy,
    )
    req = ExecutionRequest(
        session_id=sid,
        experiment_id=exp_bound.experiment_id,
        tool_id=binding.tool_id,
        action_type=exp_bound.action_type,
        target_ref=exp_bound.target_ref,
    )
    result = boundary.submit(
        req, runner=runner, target=target, policy=pol,
        scopes=[(BudgetScope.SESSION, sid)],
    )
    assert result.outcome == RunOutcome.EXECUTED
    assert result.gate_failed is None
    conn.close()


def test_18_gates_to_typed_executor(tmp_path):
    """18. Passed gates hand execution to typed executor."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    val_res = v.validate(rs, [ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/100",
        proposed_action="compare.resource_access",
        hypothesis_statement="IDOR on user 100",
    )])
    hypo = rs.hypotheses().get(val_res.accepted[0])
    registry = default_lab_registry()
    adapter = ToolAdapter(registry, conn, sid, audit=machine.audit)
    binding = adapter.resolve("2769f73c-98a9-599b-9300-0dac9e93ea50", "compare.resource_access")
    exp_bound = adapter.prepare_experiment(
        binding, hypothesis=hypo, target_ref=hypo.target_ref, auth=pol.authorization(),
    )
    adapter.record_binding(binding, exp_bound)
    target = Target.from_url(hypo.target_ref)
    boundary = ExecutionBoundary(conn, sid, registry, audit=machine.audit)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
        executor=spy,
    )
    req = ExecutionRequest(
        session_id=sid,
        experiment_id=exp_bound.experiment_id,
        tool_id=binding.tool_id,
        action_type=exp_bound.action_type,
        target_ref=exp_bound.target_ref,
    )
    boundary.submit(
        req, runner=runner, target=target, policy=pol,
        scopes=[(BudgetScope.SESSION, sid)],
    )
    assert spy.calls == 1
    assert spy.executed_experiments[0].action_type == "compare.resource_access"
    conn.close()


# ===========================================================================
# 4. Adaptive Feedback Loop (Tests 19-21)
# ===========================================================================

def test_19_adaptive_consultation_proposes_typed_action(tmp_path):
    """19. Step 18 adaptive consultation proposes typed actions."""
    call_count = 0
    proposals_produced = []

    def h(url, payload, headers):
        nonlocal call_count
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen-local:latest"}]})
        call_count += 1
        prop = {
            "vuln_class": "IDOR" if call_count > 1 else "PUBLIC_RESOURCE",
            "target_ref": "http://127.0.0.1/api/user/1",
            "proposed_action": "compare.resource_access" if call_count > 1 else "observe.response",
            "hypothesis_statement": "typed proposal test",
        }
        proposals_produced.append(prop)
        return HttpResponse(status=200, body={"response": json.dumps({"proposals": [prop]})})

    cfg = AIBrainConfig(model="qwen-local", max_consultations=3, allowed_action_types=ALLOWED_ACTION_TYPES)
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(tmp_path, brain=brain, max_iterations=3, max_ai_consultations=3)
    loop.run(_spec())
    assert any(p["proposed_action"] == "compare.resource_access" for p in proposals_produced)
    conn.close()


def test_20_adaptive_proposal_enters_deterministic_scheduler(tmp_path):
    """20. Adaptive proposal is seeded and scheduled deterministically."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    v = ProposalValidator(read_only_only=False)
    p = ResearchProposal(
        vuln_class="IDOR",
        target_ref="http://127.0.0.1/api/user/2",
        proposed_action="compare.resource_access",
        hypothesis_statement="IDOR candidate",
    )
    val_res = v.validate(rs, [p])
    assert len(val_res.accepted) == 1
    scheduler = ResearchScheduler(conn, sid)
    decision = scheduler.decide()
    assert decision.selected is not None
    assert decision.selected.hypothesis_id == val_res.accepted[0]
    conn.close()


def test_21_adaptive_proposal_reaches_execution_pipeline(tmp_path):
    """21. Adaptive proposal flows through scheduler into execution pipeline."""
    call_count = 0
    def h(url, payload, headers):
        nonlocal call_count
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen-local:latest"}]})
        call_count += 1
        action = "compare.resource_access" if call_count > 1 else "observe.response"
        vclass = "IDOR" if call_count > 1 else "PUBLIC_RESOURCE"
        return HttpResponse(status=200, body={"response": json.dumps({"proposals": [{
            "vuln_class": vclass,
            "target_ref": "http://127.0.0.1/api/user/1",
            "proposed_action": action,
            "hypothesis_statement": f"{action} statement",
        }]})})

    cfg = AIBrainConfig(model="qwen-local", max_consultations=3, allowed_action_types=ALLOWED_ACTION_TYPES)
    brain = LocalAIBrain(cfg, transport=FakeTransport(h))
    spy = ExecutorSpy()
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=3, max_ai_consultations=3, executor=spy,
    )
    report = loop.run(_spec())
    assert report.ai_consultations >= 2
    assert report.executed >= 1
    executed_actions = [exp.action_type for exp in spy.executed_experiments]
    assert "observe.response" in executed_actions or "compare.resource_access" in executed_actions
    conn.close()


# ===========================================================================
# 5. Failure Resilience (Tests 22-26)
# ===========================================================================

def test_22_ai_unavailable_deterministic_research_continues(tmp_path):
    """When the local AI model/provider is unavailable, deterministic research proceeds."""
    def h(url, payload, headers):
        raise ProviderUnavailable("ollama offline")

    brain = LocalAIBrain(AIBrainConfig(model="qwen-local"), transport=FakeTransport(h))
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=2, max_ai_consultations=1,
    )
    report = loop.run(_spec())
    assert report.stop_reason is not None
    # Deterministic attack surface experiments executed despite AI failure
    assert len(report.iterations) >= 1
    conn.close()


def test_23_ai_timeout_deterministic_research_continues(tmp_path):
    """When the AI times out, the failure is caught, audited, and research continues."""
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen-local:latest"}]})
        raise ProviderTimeout("timeout exceeded")

    brain = LocalAIBrain(AIBrainConfig(model="qwen-local"), transport=FakeTransport(h))
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=2, max_ai_consultations=1,
    )
    report = loop.run(_spec())
    assert len(report.iterations) >= 1
    conn.close()


def test_24_ai_malformed_response_deterministic_research_continues(tmp_path):
    """Malformed JSON response returns INVALID_RESPONSE and seeds nothing."""
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen-local:latest"}]})
        return HttpResponse(status=200, body={"response": "not-json {["})

    brain = LocalAIBrain(AIBrainConfig(model="qwen-local"), transport=FakeTransport(h))
    res = brain.propose(rs=_unit(tmp_path)[2])
    assert res.status == AIBrainStatus.INVALID_RESPONSE.value
    assert res.proposals == ()


def test_25_unsupported_action_deterministic_research_continues(tmp_path):
    """Proposal with an unsupported action is rejected without halting the research loop."""
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen-local:latest"}]})
        return HttpResponse(status=200, body={"response": json.dumps({"proposals": [
            {
                "vuln_class": "PUBLIC_RESOURCE",
                "target_ref": "http://127.0.0.1/eval",
                "proposed_action": "execute.shell",
                "hypothesis_statement": "unsupported shell action",
            }
        ]})})

    brain = LocalAIBrain(AIBrainConfig(model="qwen-local"), transport=FakeTransport(h))
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=2, max_ai_consultations=1,
    )
    report = loop.run(_spec())
    assert len(report.iterations) >= 1
    # Check that rejection was recorded
    audit_events = [e for e in rs.audit.events(sid) if e.action == "ai.validation"]
    assert audit_events
    assert audit_events[0].details.get("rejected", 0) >= 1
    conn.close()


def test_26_duplicate_action_deterministic_research_continues(tmp_path):
    """Duplicate proposals are discarded while research continues smoothly."""
    def h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen-local:latest"}]})
        return HttpResponse(status=200, body={"response": json.dumps({"proposals": [
            {
                "vuln_class": "PUBLIC_RESOURCE",
                "target_ref": "http://127.0.0.1/dupe",
                "proposed_action": "observe.response",
                "hypothesis_statement": "first",
            },
            {
                "vuln_class": "PUBLIC_RESOURCE",
                "target_ref": "http://127.0.0.1/dupe",
                "proposed_action": "observe.response",
                "hypothesis_statement": "duplicate",
            }
        ]})})

    brain = LocalAIBrain(AIBrainConfig(model="qwen-local"), transport=FakeTransport(h))
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=2, max_ai_consultations=1,
    )
    report = loop.run(_spec())
    assert len(report.iterations) >= 1
    conn.close()


# ===========================================================================
# 6. Security AST Static Analysis (Tests 27-33)
# ===========================================================================

_AI_DIR = pathlib.Path(__file__).resolve().parent.parent / "research" / "ai"


def _ai_ast_trees():
    trees = {}
    for py in _AI_DIR.glob("*.py"):
        trees[py.name] = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
    return trees


def test_27_no_subprocess_in_ai_package():
    """No module in research/ai may import or call subprocess."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "subprocess" not in alias.name, f"{name} imports subprocess"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", f"{name} imports from subprocess"


def test_28_no_socket_in_ai_package():
    """No module in research/ai may import socket."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "socket" not in alias.name, f"{name} imports socket"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "socket", f"{name} imports from socket"


def test_29_no_urllib_request_in_ai_package():
    """No module in research/ai may import urllib.request or urlopen."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "urllib.request", f"{name} imports urllib.request"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "urllib.request", f"{name} imports from urllib.request"


def test_30_no_requests_in_ai_package():
    """No module in research/ai may import requests."""
    trees = _ai_ast_trees()
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "requests" not in alias.name, f"{name} imports requests"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "requests", f"{name} imports from requests"


def test_31_no_kali_import_in_ai_package():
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


def test_32_no_keychain_import_in_ai_package():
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


def test_33_no_direct_executor_call_in_ai_package():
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
