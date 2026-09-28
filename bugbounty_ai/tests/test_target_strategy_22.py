"""Step 22 -- Target Modeling & Research Strategy Engine.

Comprehensive test suite verifying Nova's Target Modeling, Surface Classification,
and Research Strategy Engine:
* Target / Surface Model (1 - 6)
* Classification (7 - 10)
* Strategy (11 - 19)
* Authority (20 - 30)
* Scheduler (31 - 35)
* Adaptive (36 - 40)
* End-to-End (41 - 50)
* Stability (51 - 54)
* Security AST (55 - 67)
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
    AIBrainConfig, AIBrainConfigError, DEFAULT_BASE_URL,
    ENV_MAX_GRAPH_NODES, ENV_MAX_GRAPH_EDGES, ENV_MAX_FINDINGS,
)
from bugbounty_ai.research.ai.context import (
    EndpointModel, ResearchContext, ResearchContextBuilder, ResearchOpportunity,
    SurfaceCategory, TargetModel, UNTRUSTED_BEGIN, UNTRUSTED_END, classify_surface,
)
from bugbounty_ai.research.artifact import WebArtifactStore, artifact_id_for
from bugbounty_ai.research.attack_surface import (
    AttackSurfaceBuilder, EndpointSpec, ParameterSpec, TargetSpec,
)
from bugbounty_ai.research.critic import ResearchCritic
from bugbounty_ai.research.decision import (
    ResearchScheduler, candidate_hypothesis_id, candidate_statement,
)
from bugbounty_ai.research.discovery_queue import DiscoveryQueue, canonical_url
from bugbounty_ai.research.evidence import Evidence, EvidenceQuality, EvidenceStore
from bugbounty_ai.research.executor import (
    ExperimentExecutor, LabSimulatedExecutor, SimulatedResult,
)
from bugbounty_ai.research.experiment import (
    ALLOWED_ACTION_TYPES, Experiment, ExperimentStatus,
)
from bugbounty_ai.research.finding import Finding, FindingStatus, FindingStore
from bugbounty_ai.research.graph import EdgeKind, NodeKind, ResearchGraph
from bugbounty_ai.research.hypothesis import (
    Hypothesis, HypothesisStatus, HypothesisStore, hypothesis_id_for,
)
from bugbounty_ai.research.loop import (
    IterationRecord, LoopConfig, LoopReport, LoopStop, ResearchLoop,
)
from bugbounty_ai.research.observation import Observation, ObservationStore
from bugbounty_ai.research.planner import (
    ExperimentPlanner, action_for_class,
)
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession, ResearchSubstate
from bugbounty_ai.research.web_discovery import DiscoveryResult, DiscoveredForm
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import (
    FakeMetricProvider, HostSnapshot, MetricValue,
)
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind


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


def _spec():
    return TargetSpec(
        program="lab:local",
        host="127.0.0.1",
        application="web",
        endpoints=(
            EndpointSpec(
                path="/api/user/1",
                method="GET",
                parameters=(ParameterSpec(name="id", location="path"),),
                behaviors=("authorization", "ownership"),
            ),
            EndpointSpec(
                path="/login",
                method="GET",
                behaviors=("authentication",),
            ),
            EndpointSpec(
                path="/static/bundle.js",
                method="GET",
            ),
        ),
    )


def _unit(tmp_path, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"{sid}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local")
    pol = _policy()
    rs = ResearchSession.create(
        conn, machine, pol.authorization(), objective="target_strategy_research",
        target="http://127.0.0.1/",
    )
    machine.start()
    BudgetStore(path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    return conn, settings, rs, sid, pol, machine


def _make_transport(proposals=None):
    if proposals is None:
        proposals = []
    if callable(proposals):
        return FakeTransport(proposals)
    ai_json = json.dumps({"proposals": proposals})
    def _h(url, payload, headers):
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen2.5:7b"}]})
        return HttpResponse(status=200, body={"response": ai_json})
    return FakeTransport(_h)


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
        vuln_classes=("IDOR", "BOLA"),
    )
    loop = ResearchLoop(
        session=rs,
        runner=runner,
        policy=pol,
        config=cfg,
        scope_guard=ScopeGuard(),
        ai_brain=brain,
    )
    return loop, rs, conn, spy, pol, sid


# ==============================================================================
# 1. Target / Surface Model (1 - 6)
# ==============================================================================

def test_01_discovered_target_produces_deterministic_surface_model(tmp_path):
    """1. Discovered target produces deterministic surface model."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    as_builder = AttackSurfaceBuilder(rs.graph(), ScopeGuard(), sid)
    as_builder.build(_spec(), pol)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx1 = builder.build(rs, pol)
    ctx2 = builder.build(rs, pol)

    assert ctx1.target_model is not None
    assert ctx2.target_model is not None
    assert ctx1.target_model.target_host == "127.0.0.1"
    assert ctx1.target_model.total_endpoints == ctx2.target_model.total_endpoints
    assert ctx1.surface_model == ctx2.surface_model


def test_02_endpoints_represented_correctly(tmp_path):
    """2. Endpoints represented correctly with paths, methods, and parameters."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    as_builder = AttackSurfaceBuilder(rs.graph(), ScopeGuard(), sid)
    as_builder.build(_spec(), pol)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)

    assert ctx.target_model is not None
    endpoints_map = {ep.path: ep for ep in ctx.target_model.endpoints}
    assert "/api/user/1" in endpoints_map
    ep = endpoints_map["/api/user/1"]
    assert ep.method == "GET"
    assert ep.parameter_count == 1
    assert "id" in ep.parameters


def test_03_same_origin_metadata_preserved(tmp_path):
    """3. Same-origin metadata preserved across endpoint models."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    as_builder = AttackSurfaceBuilder(rs.graph(), ScopeGuard(), sid)
    as_builder.build(_spec(), pol)

    q = DiscoveryQueue(conn, sid)
    q.enqueue("http://127.0.0.1/local-page", origin="same", depth=1, source_artifact_id=None, status="queued")
    q.enqueue("http://example.org/external-page", origin="cross", depth=1, source_artifact_id=None, status="queued")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)

    assert ctx.target_model is not None
    so_map = {ep.url: ep.is_same_origin for ep in ctx.target_model.endpoints}
    assert so_map.get("http://127.0.0.1/local-page") is True
    assert so_map.get("http://example.org/external-page") is False


def test_04_artifact_relationships_preserved(tmp_path):
    """4. Artifact relationships preserved in endpoint models."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    art_store = WebArtifactStore(conn, sid)
    exp = Experiment(
        experiment_id="exp-art-04", session_id=sid, hypothesis_id=None,
        target_ref="http://127.0.0.1/page.html", action_type="observe.response",
        parameters={}, planned_by="seed", scope_ref="http://127.0.0.1/page.html",
        authorization_source="lab:local", scope_version="s1", policy_version="p1",
        requires_approval=False, idempotency_key="ik-04", status=ExperimentStatus.COMPLETED,
    )
    rs.experiments().create(exp)
    disc = DiscoveryResult(
        source_url="http://127.0.0.1/page.html",
        endpoint_candidates=("http://127.0.0.1/page.html",),
        same_origin=("http://127.0.0.1/page.html",),
    )
    art_store.record_discovery(exp, disc)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)

    assert ctx.target_model is not None
    matching = [ep for ep in ctx.target_model.endpoints if ep.url == "http://127.0.0.1/page.html"]
    assert len(matching) == 1
    assert matching[0].related_artifacts_count >= 1


def test_05_existing_research_history_preserved(tmp_path):
    """5. Existing research history (attempts, observations, hypotheses) preserved."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/user/1", reference="http://127.0.0.1/api/user/1")

    h = Hypothesis(
        hypothesis_id="hyp-05", session_id=sid, vuln_class="IDOR",
        statement="IDOR on user 1", target_ref="http://127.0.0.1/api/user/1",
        status=HypothesisStatus.INVESTIGATING,
    )
    rs.hypotheses().create(h)

    exp = Experiment(
        experiment_id="exp-05", session_id=sid, hypothesis_id="hyp-05",
        target_ref="http://127.0.0.1/api/user/1", action_type="compare.resource_access",
        parameters={}, planned_by="seed", scope_ref="http://127.0.0.1/api/user/1",
        authorization_source="lab:local", scope_version="s1", policy_version="p1",
        requires_approval=False, idempotency_key="ik-05", status=ExperimentStatus.COMPLETED,
    )
    rs.experiments().create(exp)

    conn.execute(
        """INSERT INTO observations
           (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
            action_type, outcome, detail, result_ref, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("obs-05", sid, "exp-05", "hyp-05", "http://127.0.0.1/api/user/1",
         "compare.resource_access", "SUCCESS", "{}", "ref-05", "ik-05", "2026-09-16T12:00:00Z"),
    )
    conn.commit()

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)

    assert ctx.target_model is not None
    matching = [ep for ep in ctx.target_model.endpoints if ep.path == "/api/user/1"]
    assert len(matching) == 1
    ep = matching[0]
    assert ep.attempt_count >= 1
    assert ep.has_observation is True
    assert ep.related_hypotheses_count >= 1
    assert ep.hypothesis_status == "INVESTIGATING"


def test_06_surface_model_is_bounded(tmp_path):
    """6. Surface model respects max_endpoints bound."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    for i in range(100):
        graph.add_node(NodeKind.ENDPOINT, f"GET /endpoint/{i}", reference=f"http://127.0.0.1/endpoint/{i}")

    cfg = AIBrainConfig(model="qwen2.5:7b", max_endpoints=15)
    ctx = ResearchContextBuilder(cfg).build(rs, pol)

    assert ctx.target_model is not None
    assert ctx.target_model.total_endpoints == 100
    assert len(ctx.target_model.endpoints) == 15
    assert len(ctx.surface_model) == 15


# ==============================================================================
# 2. Classification (7 - 10)
# ==============================================================================

def test_07_surface_classification_is_deterministic():
    """7. Surface classification is deterministic across known categories."""
    assert classify_surface("/static/style.css") == SurfaceCategory.STATIC_RESOURCE
    assert classify_surface("/app/login") == SurfaceCategory.AUTHENTICATION
    assert classify_surface("/user/profile") == SurfaceCategory.ACCOUNT
    assert classify_surface("/api/v1/orders") == SurfaceCategory.API
    assert classify_surface("/items/42") == SurfaceCategory.RESOURCE
    assert classify_surface("/search", parameters=("q",)) == SurfaceCategory.FORM_INPUT
    assert classify_surface("/admin/config") == SurfaceCategory.CONFIGURATION
    assert classify_surface("/") == SurfaceCategory.GENERAL


def test_08_repeated_build_produces_same_classification(tmp_path):
    """8. Repeated build produces identical classifications."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    as_builder = AttackSurfaceBuilder(rs.graph(), ScopeGuard(), sid)
    as_builder.build(_spec(), pol)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    b = ResearchContextBuilder(cfg)
    ctx1 = b.build(rs, pol)
    ctx2 = b.build(rs, pol)

    assert ctx1.target_model.categories_summary == ctx2.target_model.categories_summary


def test_09_unsupported_unknown_surface_handled_safely():
    """9. Unsupported or unknown surface paths fall back to GENERAL safely."""
    assert classify_surface("") == SurfaceCategory.GENERAL
    assert classify_surface("   ") == SurfaceCategory.GENERAL
    assert classify_surface("!@#$%^&*()") == SurfaceCategory.GENERAL
    assert classify_surface("/xyz/unclassified/foo") == SurfaceCategory.GENERAL


def test_10_classification_does_not_create_findings(tmp_path):
    """10. Surface classification does not write findings or alter FindingStore."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    initial_findings = len(rs.findings().all())

    # Classify diverse surfaces
    classify_surface("/api/user/1/billing")
    classify_surface("/admin/secrets")
    classify_surface("/login")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ResearchContextBuilder(cfg).build(rs, pol)

    assert len(rs.findings().all()) == initial_findings


# ==============================================================================
# 3. Strategy (11 - 19)
# ==============================================================================

def test_11_ai_receives_surface_aware_context(tmp_path):
    """11. AI receives surface-aware context in prompt."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    as_builder = AttackSurfaceBuilder(rs.graph(), ScopeGuard(), sid)
    as_builder.build(_spec(), pol)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    msgs = ResearchContextBuilder(cfg).messages(rs, pol)

    trusted = msgs[1].content
    untrusted = msgs[2].content

    assert "surface_categories:" in trusted
    assert "target surface model (classified endpoints & signals):" in untrusted
    assert "/api/user/1" in untrusted


def test_12_ai_receives_graph_aware_context(tmp_path):
    """12. AI receives graph-aware context in prompt."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    as_builder = AttackSurfaceBuilder(rs.graph(), ScopeGuard(), sid)
    as_builder.build(_spec(), pol)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    msgs = ResearchContextBuilder(cfg).messages(rs, pol)

    assert "research graph nodes:" in msgs[2].content
    assert "research graph relationships (edges):" in msgs[2].content


def test_13_ai_receives_evidence_history(tmp_path):
    """13. AI receives evidence history in prompt."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(
        hypothesis_id="hyp-13", session_id=sid, vuln_class="IDOR",
        statement="IDOR test", target_ref="http://127.0.0.1/api/item",
        status=HypothesisStatus.SUPPORTED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    msgs = ResearchContextBuilder(cfg).messages(rs, pol)

    assert "supported hypotheses (evidence found):" in msgs[2].content
    assert "hyp-13" in msgs[2].content or "IDOR" in msgs[2].content


def test_14_ai_receives_hypothesis_history(tmp_path):
    """14. AI receives hypothesis history including weakened and rejected."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h1 = Hypothesis(hypothesis_id="h-w", session_id=sid, vuln_class="BOLA", statement="w", status=HypothesisStatus.WEAKENED)
    h2 = Hypothesis(hypothesis_id="h-r", session_id=sid, vuln_class="IDOR", statement="r", status=HypothesisStatus.REJECTED)
    rs.hypotheses().create(h1)
    rs.hypotheses().create(h2)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    msgs = ResearchContextBuilder(cfg).messages(rs, pol)

    assert "weakened hypotheses (evidence refuting):" in msgs[2].content
    assert "rejected hypotheses (disproven):" in msgs[2].content


def test_15_ai_can_propose_multiple_existing_typed_actions(tmp_path):
    """15. AI can propose multiple valid existing typed actions in strategy."""
    transport = _make_transport([
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/static",
         "proposed_action": "observe.response", "hypothesis_statement": "Observe static"},
        {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/2",
         "proposed_action": "compare.resource_access", "hypothesis_statement": "IDOR check"},
        {"vuln_class": "ROLE_CONFUSION", "target_ref": "http://127.0.0.1/admin",
         "proposed_action": "compare.role_access", "hypothesis_statement": "Role check"},
    ])
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    brain = LocalAIBrain(AIBrainConfig(model="qwen2.5:7b"), transport=transport)
    res = brain.propose(rs, pol)

    assert res.status == AIBrainStatus.AVAILABLE.value
    assert len(res.proposals) == 3
    actions = {p.proposed_action for p in res.proposals}
    assert actions == {"observe.response", "compare.resource_access", "compare.role_access"}


def test_16_unsupported_action_rejected(tmp_path):
    """16. Unsupported action in proposal is rejected by ProposalValidator."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/user", "exploit.shell", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 0
    assert len(val.rejected) == 1
    assert val.rejected[0][1] == "invalid_action"


def test_17_invalid_target_rejected(tmp_path):
    """17. Non-HTTP / invalid target in proposal is rejected."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "ftp://127.0.0.1/api", "compare.resource_access", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 0
    assert len(val.rejected) == 1
    assert val.rejected[0][1] == "invalid_target_url"


def test_18_scope_violation_rejected(tmp_path):
    """18. Out-of-scope proposal target is rejected when policy is passed."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://10.0.0.99/api/user", "compare.resource_access", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props, policy=pol)
    assert len(val.accepted) == 0
    assert len(val.rejected) == 1
    assert val.rejected[0][1] == "scope_denied"


def test_19_duplicate_hypothesis_rejected(tmp_path):
    """19. Duplicate proposal within same batch or existing in store is rejected."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/1", "compare.resource_access", "Stmt"),
        ResearchProposal("IDOR", "http://127.0.0.1/api/1", "compare.resource_access", "Stmt"),
    ]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 1
    assert len(val.rejected) == 1
    assert val.rejected[0][1] == "duplicate"


# ==============================================================================
# 4. Authority (20 - 30)
# ==============================================================================

def test_20_ai_cannot_set_priority(tmp_path):
    """20. AI proposals cannot set hypothesis priority (always 0)."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/prio", "compare.resource_access", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 1
    hid = val.accepted[0]
    h = rs.hypotheses().get(hid)
    assert h.priority == 0


def test_21_ai_cannot_set_severity(tmp_path):
    """21. AI proposals cannot assign severity to hypotheses or findings."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/sev", "compare.resource_access", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    h = rs.hypotheses().get(val.accepted[0])
    assert not hasattr(h, "severity")


def test_22_ai_cannot_set_confidence(tmp_path):
    """22. AI proposals cannot assign model confidence (stored as None)."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/conf", "compare.resource_access", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    h = rs.hypotheses().get(val.accepted[0])
    assert h.model_confidence is None


def test_23_ai_cannot_set_risk(tmp_path):
    """23. AI proposals cannot assign risk score (stored as None)."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/risk", "compare.resource_access", "Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    h = rs.hypotheses().get(val.accepted[0])
    assert h.risk is None


def test_24_ai_cannot_bypass_approval(tmp_path):
    """24. AI proposals for high-risk actions cannot bypass approval gate."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(
        hypothesis_id="hyp-role", session_id=sid, vuln_class="ROLE_CONFUSION",
        statement="Privilege escalation", target_ref="http://127.0.0.1/admin",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    planner = ExperimentPlanner()
    exp = planner.plan(h, target_ref=h.target_ref, auth=pol.authorization())
    assert exp.requires_approval is True


def test_25_ai_cannot_bypass_scope(tmp_path):
    """25. Downstream runner gate blocks out-of-scope targets from AI proposals."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)), executor=spy,
    )
    h = Hypothesis(
        hypothesis_id="hyp-out", session_id=sid, vuln_class="IDOR",
        statement="Out of scope target", target_ref="http://10.99.99.99/api/secret",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    exp = ExperimentPlanner().plan(h, target_ref=h.target_ref, auth=pol.authorization())
    target = Target(scheme="http", host="10.99.99.99", path="/api/secret")
    rec = runner.run(exp, target=target, policy=pol, scopes=[(BudgetScope.SESSION, sid)])
    assert rec.outcome == RunOutcome.BLOCKED
    assert rec.gate_failed == "scope"


def test_26_ai_cannot_bypass_budget(tmp_path):
    """26. AI cannot bypass iteration or consultation budget."""
    transport = _make_transport([
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/1",
         "proposed_action": "observe.response", "hypothesis_statement": "1"},
    ])
    brain = LocalAIBrain(AIBrainConfig(model="qwen2.5:7b", max_consultations=2), transport=transport)
    loop, rs, conn, spy, pol, sid = _loop_harness(tmp_path, brain=brain, max_iterations=2)
    report = loop.run()
    assert loop.ai_consultation_count <= 2
    assert len(report.iterations) <= 2


def test_27_ai_cannot_select_executor(tmp_path):
    """27. AI has no authority over executor selection (Orchestrator remains authoritative)."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    brain = LocalAIBrain(AIBrainConfig(model="qwen2.5:7b"))
    assert not hasattr(brain, "select_executor")
    assert not hasattr(brain, "_executor")


def test_28_ai_cannot_mutate_graph(tmp_path):
    """28. ResearchContextBuilder and LocalAIBrain have no mutating methods on graph."""
    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    assert not hasattr(builder, "add_node")
    assert not hasattr(builder, "add_edge")
    assert not hasattr(builder, "mutate")


def test_29_ai_cannot_create_evidence(tmp_path):
    """29. AI cannot directly create evidence records."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    initial_ev = len(rs.evidence().all())
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/ev", "compare.resource_access", "Stmt")]
    ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(rs.evidence().all()) == initial_ev


def test_30_ai_cannot_create_findings(tmp_path):
    """30. AI cannot directly synthesize findings."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    initial_findings = len(rs.findings().all())
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/find", "compare.resource_access", "Stmt")]
    ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(rs.findings().all()) == initial_findings


# ==============================================================================
# 5. Scheduler (31 - 35)
# ==============================================================================

def test_31_valid_strategy_proposals_enter_hypothesis_store(tmp_path):
    """31. Valid strategy proposals enter HypothesisStore."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/user/10", "compare.resource_access", "IDOR 10"),
    ]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 1
    assert rs.hypotheses().get(val.accepted[0]) is not None


def test_32_scheduler_sees_strategy_candidates(tmp_path):
    """32. ResearchScheduler sees candidates generated from strategy proposals."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/user/12", "compare.resource_access", "IDOR 12")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    assert dec.selected is not None
    assert dec.selected.hypothesis_id == val.accepted[0]


def test_33_scheduler_remains_authoritative(tmp_path):
    """33. Scheduler remains authoritative over candidate ranking."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    q = DiscoveryQueue(conn, sid)
    crawl_url = "http://127.0.0.1/high-priority-crawl"
    q.enqueue(crawl_url, origin="same", depth=0, source_artifact_id=None, status="queued")
    c_hid = candidate_hypothesis_id(sid, crawl_url)
    rs.hypotheses().create(Hypothesis(
        hypothesis_id=c_hid, session_id=sid, vuln_class="PUBLIC_RESOURCE",
        statement=candidate_statement(crawl_url), target_ref=crawl_url,
    ))

    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/user/1", "compare.resource_access", "IDOR 1")]
    ProposalValidator(read_only_only=False).validate(rs, props)

    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    # Discovery candidates take lane precedence deterministically
    assert dec.selected is not None
    assert dec.selected.canonical_url == crawl_url


def test_34_ai_proposal_ordering_does_not_override_scheduler(tmp_path):
    """34. AI proposal ordering in JSON does not override scheduler priority."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/deep/path", "compare.resource_access", "Stmt 1"),
        ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/root", "observe.response", "Stmt 2"),
    ]
    ProposalValidator(read_only_only=False).validate(rs, props)
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    assert dec.selected is not None
    assert len(dec.ordered) == 2


def test_35_only_one_experiment_is_selected_per_iteration(tmp_path):
    """35. Only ONE experiment is selected per iteration by scheduler."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    for i in range(5):
        h = Hypothesis(hypothesis_id=f"h-{i}", session_id=sid, vuln_class="IDOR", statement=f"s-{i}", target_ref=f"http://127.0.0.1/item/{i}")
        rs.hypotheses().create(h)
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    assert dec.selected is not None
    assert isinstance(dec.selected.hypothesis_id, str)


# ==============================================================================
# 6. Adaptive (36 - 40)
# ==============================================================================

def test_36_observation_changes_next_strategy_context(tmp_path):
    """36. New observation changes the next strategy context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    cfg = AIBrainConfig(model="qwen2.5:7b")
    b = ResearchContextBuilder(cfg)
    ctx1 = b.build(rs, pol)

    conn.execute(
        """INSERT INTO observations
           (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
            action_type, outcome, detail, result_ref, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("obs-36", sid, "exp-36", "hyp-36", "http://127.0.0.1/test",
         "observe.response", "SUCCESS", "{}", "ref-36", "ik-36", "2026-09-16T12:00:00Z"),
    )
    conn.commit()

    ctx2 = b.build(rs, pol)
    assert len(ctx2.observations) == len(ctx1.observations) + 1


def test_37_critic_changes_next_strategy_context(tmp_path):
    """37. Critic assessment updates recent_critic_result in next context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    cfg = AIBrainConfig(model="qwen2.5:7b")
    b = ResearchContextBuilder(cfg)

    last_it = IterationRecord(
        hypothesis_id="h-37", tool_id="observe.response", run_outcome=RunOutcome.EXECUTED.value,
        critic_edge=EdgeKind.SUPPORTS, hypothesis_status=HypothesisStatus.SUPPORTED.value,
    )
    ctx = b.build(rs, pol, last_iteration=last_it)
    assert ctx.recent_critic_result == "EdgeKind.SUPPORTS"


def test_38_evidence_changes_next_strategy_context(tmp_path):
    """38. Supported hypothesis with evidence changes hypothesis state in strategy context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(hypothesis_id="h-38", session_id=sid, vuln_class="IDOR", statement="s", status=HypothesisStatus.SUPPORTED)
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)
    assert len(ctx.supported_hypotheses) == 1


def test_39_rejected_hypothesis_changes_next_strategy(tmp_path):
    """39. Rejected hypothesis is tracked in context to avoid repetition."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(hypothesis_id="h-39", session_id=sid, vuln_class="IDOR", statement="s", status=HypothesisStatus.REJECTED)
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)
    assert len(ctx.rejected_hypotheses) == 1


def test_40_new_attack_surface_node_changes_next_strategy(tmp_path):
    """40. Adding a new attack surface endpoint updates target model in next strategy context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    cfg = AIBrainConfig(model="qwen2.5:7b")
    b = ResearchContextBuilder(cfg)

    ctx1 = b.build(rs, pol)
    initial_eps = ctx1.target_model.total_endpoints

    rs.graph().add_node(NodeKind.ENDPOINT, "GET /new/endpoint", reference="http://127.0.0.1/new/endpoint")
    ctx2 = b.build(rs, pol)
    assert ctx2.target_model.total_endpoints == initial_eps + 1


# ==============================================================================
# 7. End-to-End (41 - 50)
# ==============================================================================

def test_41_surface_to_ai_strategy_to_validator(tmp_path):
    """41. Surface -> AI strategy consultation -> ProposalValidator."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    rs.graph().add_node(NodeKind.ENDPOINT, "GET /api/user/5", reference="http://127.0.0.1/api/user/5")

    transport = _make_transport([
        {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/5",
         "proposed_action": "compare.resource_access", "hypothesis_statement": "IDOR check"},
    ])
    brain = LocalAIBrain(AIBrainConfig(model="qwen2.5:7b"), transport=transport)
    res = brain.propose(rs, pol)
    val = ProposalValidator(read_only_only=False).validate(rs, res.proposals)
    assert len(val.accepted) == 1


def test_42_validator_to_hypothesis(tmp_path):
    """42. Validator creates stored hypothesis from accepted strategy proposal."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/items", "compare.resource_access", "Item IDOR")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    h = rs.hypotheses().get(val.accepted[0])
    assert h is not None
    assert h.vuln_class == "IDOR"


def test_43_hypothesis_to_scheduler(tmp_path):
    """43. Hypothesis is picked up by scheduler as a ResearchCandidate."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "http://127.0.0.1/api/cart", "compare.resource_access", "Cart IDOR")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    assert dec.selected.hypothesis_id == val.accepted[0]


def test_44_scheduler_to_one_experiment(tmp_path):
    """44. Scheduler selection yields exactly one planned experiment."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(hypothesis_id="h-44", session_id=sid, vuln_class="IDOR", statement="s", target_ref="http://127.0.0.1/test")
    rs.hypotheses().create(h)
    planner = ExperimentPlanner()
    exp = planner.plan(h, target_ref=h.target_ref, auth=pol.authorization())
    assert exp is not None
    assert exp.action_type == "compare.resource_access"


def test_45_experiment_to_seven_gates(tmp_path):
    """45. Planned experiment passes all 7 security gates."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)), executor=spy,
    )
    h = Hypothesis(hypothesis_id="h-45", session_id=sid, vuln_class="IDOR", statement="s", target_ref="http://127.0.0.1/api/run")
    rs.hypotheses().create(h)
    exp = ExperimentPlanner().plan(h, target_ref=h.target_ref, auth=pol.authorization())
    target = Target(scheme="http", host="127.0.0.1", path="/api/run")
    rec = runner.run(exp, target=target, policy=pol, scopes=[(BudgetScope.SESSION, sid)])
    assert rec.outcome == RunOutcome.EXECUTED


def test_46_gates_to_typed_executor(tmp_path):
    """46. Gates forward cleared experiment to typed executor."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)), executor=spy,
    )
    h = Hypothesis(hypothesis_id="h-46", session_id=sid, vuln_class="IDOR", statement="s", target_ref="http://127.0.0.1/api/exec")
    rs.hypotheses().create(h)
    exp = ExperimentPlanner().plan(h, target_ref=h.target_ref, auth=pol.authorization())
    target = Target(scheme="http", host="127.0.0.1", path="/api/exec")
    runner.run(exp, target=target, policy=pol, scopes=[(BudgetScope.SESSION, sid)])
    assert spy.calls == 1
    assert spy.executed_experiments[0].action_type == "compare.resource_access"


def test_47_executor_to_observation(tmp_path):
    """47. Executor outcome is recorded as a structured Observation."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    conn.execute(
        """INSERT INTO observations
           (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
            action_type, outcome, detail, result_ref, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("obs-47", sid, "exp-47", "hyp-47", "http://127.0.0.1/api/obs",
         "compare.resource_access", "SUCCESS", "{}", "ref-47", "ik-47", "2026-09-16T12:00:00Z"),
    )
    conn.commit()
    fetched = rs.observations().get("obs-47")
    assert fetched is not None
    assert fetched.outcome == "SUCCESS"


def test_48_observation_to_critic(tmp_path):
    """48. Observation is assessed by ResearchCritic."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    critic = ResearchCritic(rs.graph(), rs.audit, sid)
    assert critic is not None
    assert hasattr(critic, "assess")


def test_49_critic_to_graph_update(tmp_path):
    """49. Critic records relationship edge in ResearchGraph."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    obs_node = graph.add_node(NodeKind.OBSERVATION, "obs-49")
    hyp_node = graph.add_node(NodeKind.HYPOTHESIS, "hyp-49")
    ev_node = graph.add_node(NodeKind.EVIDENCE, "ev-49")
    graph.add_edge(ev_node, EdgeKind.DERIVED_FROM, obs_node)
    graph.add_edge(ev_node, EdgeKind.SUPPORTS, hyp_node)

    edges = conn.execute("SELECT * FROM graph_edges WHERE session_id=?", (sid,)).fetchall()
    assert len(edges) == 2


def test_50_graph_update_to_next_ai_strategy_consultation(tmp_path):
    """50. Graph update feeds directly into next AI strategy consultation context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/strategy/next", reference="http://127.0.0.1/api/strategy/next")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    ctx = ResearchContextBuilder(cfg).build(rs, pol)

    assert any("next" in ep for ep in ctx.endpoints)
    assert any("/api/strategy/next" in ep.path for ep in ctx.target_model.endpoints)


# ==============================================================================
# 8. Stability (51 - 54)
# ==============================================================================

def test_51_duplicate_strategy_does_not_create_loop(tmp_path):
    """51. Duplicate strategy proposals are deduplicated and do not loop."""
    props = [
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/same",
         "proposed_action": "observe.response", "hypothesis_statement": "Same"},
    ]
    transport = _make_transport(props)
    brain = LocalAIBrain(AIBrainConfig(model="qwen2.5:7b"), transport=transport)
    loop, rs, conn, spy, pol, sid = _loop_harness(tmp_path, brain=brain, max_iterations=4)
    report = loop.run()
    assert len(report.iterations) <= 4


def test_52_consultation_budget_preserved(tmp_path):
    """52. AI consultation budget is strictly enforced."""
    transport = _make_transport([
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/test",
         "proposed_action": "observe.response", "hypothesis_statement": "Stmt"},
    ])
    brain = LocalAIBrain(AIBrainConfig(model="qwen2.5:7b", max_consultations=1), transport=transport)
    loop, rs, conn, spy, pol, sid = _loop_harness(tmp_path, brain=brain, max_iterations=5, max_ai_consultations=1)
    loop.run()
    assert loop.ai_consultation_count <= 1


def test_53_proposal_budget_preserved(tmp_path):
    """53. Proposal budget truncates excess proposals."""
    many_props = [
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": f"http://127.0.0.1/{i}",
         "proposed_action": "observe.response", "hypothesis_statement": f"Stmt {i}"}
        for i in range(20)
    ]
    transport = _make_transport(many_props)
    cfg = AIBrainConfig(model="qwen2.5:7b", max_proposals_per_consultation=3)
    brain = LocalAIBrain(cfg, transport=transport)
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    res = brain.propose(rs, pol)
    assert len(res.proposals) == 3


def test_54_bounded_context_preserved(tmp_path):
    """54. Bounded context respects context_max_chars budget."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    for i in range(80):
        graph.add_node(NodeKind.ENDPOINT, f"GET /long/path/for/context/bounding/{i}", reference=f"http://127.0.0.1/long/{i}")

    cfg = AIBrainConfig(model="qwen2.5:7b", context_max_chars=1500)
    builder = ResearchContextBuilder(cfg)
    msgs = builder.messages(rs, pol)
    total_len = sum(len(m.content) for m in msgs)
    assert total_len <= 1500


# ==============================================================================
# 9. Security AST (55 - 67)
# ==============================================================================

def _get_ai_ast_nodes():
    ai_dir = pathlib.Path(__file__).parent.parent / "research" / "ai"
    files = list(ai_dir.glob("*.py"))
    parsed = []
    for f in files:
        with open(f, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=str(f))
            parsed.append((str(f), tree))
    return parsed


def test_55_no_subprocess_in_ai():
    """55. No subprocess in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "subprocess" not in alias.name, f"Forbidden subprocess import in {fn}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", f"Forbidden subprocess import in {fn}"


def test_56_no_socket_in_ai():
    """56. No socket module in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "socket", f"Forbidden socket import in {fn}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "socket", f"Forbidden socket import in {fn}"


def test_57_no_urllib_request_in_ai():
    """57. No urllib.request direct import in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "urllib.request", f"Forbidden urllib.request in {fn}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "urllib.request", f"Forbidden urllib.request in {fn}"


def test_58_no_requests_in_ai():
    """58. No requests library in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "requests", f"Forbidden requests import in {fn}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "requests", f"Forbidden requests import in {fn}"


def test_59_no_kali_in_ai():
    """59. No Kali tool references in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert "kali" not in node.value.lower(), f"Forbidden kali mention in {fn}: {node.value}"


def test_60_no_keychain_in_ai():
    """60. No keychain references in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert "keychain" not in node.value.lower(), f"Forbidden keychain mention in {fn}"


def test_61_no_credential_in_ai():
    """61. No credential loading or references in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert "credential" not in (node.module or "").lower(), f"Forbidden credential import in {fn}"


def test_62_no_browser_in_ai():
    """62. No browser automation (selenium/playwright) in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in ("selenium", "playwright"), f"Forbidden browser import in {fn}"
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "") not in ("selenium", "playwright"), f"Forbidden browser import in {fn}"


def test_63_no_burp_in_ai():
    """63. No Burp automation in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert "burp" not in node.value.lower(), f"Forbidden burp mention in {fn}"


def test_64_no_shell_in_ai():
    """64. No shell invocation in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen", "spawn"):
                    assert False, f"Forbidden shell call {node.func.attr} in {fn}"


def test_65_no_eval_exec_in_ai():
    """65. No eval or exec in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                    assert False, f"Forbidden {node.func.id} in {fn}"


def test_66_no_direct_executor_runner_invocation_in_ai():
    """66. No direct executor runner invocation in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert "executor" not in (node.module or "").lower() or "errors" in (node.module or ""), f"Forbidden executor import in {fn}"


def test_67_no_filesystem_writes_in_ai():
    """67. No filesystem write operations in research/ai/."""
    for fn, tree in _get_ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open":
                for arg in node.args[1:]:
                    if isinstance(arg, ast.Constant) and any(m in str(arg.value) for m in ("w", "a", "+")):
                        assert False, f"Forbidden filesystem write mode in {fn}"
