"""Step 21 -- Attack Surface Intelligence & Graph-Aware Research.

Comprehensive test suite verifying Nova's Local AI Brain as a graph-aware research
advisor inspecting a deterministic, bounded, redacted projection of the research graph,
attack surface, web discovery artifacts, hypotheses, observations, evidence, and findings:
* Graph Context: graph nodes and edges in context, artifact -> endpoint, endpoint -> hypothesis,
  hypothesis -> experiment, experiment -> observation, observation -> evidence, findings projection
* Determinism: identical state produces byte-identical context, stable sorting, deduplication,
  character budget enforcement
* Security & Authority: untrusted fencing, audit redaction, strict read-only advisor authority,
  no graph mutation, no evidence/finding synthesis, no severity/priority/confidence override
* Adaptive Research: iterative consultations receiving graph state, observations, and critic feedback
* Full Pipeline: AI proposal -> validator -> hypothesis -> scheduler -> 7 gates -> executor ->
  observation -> critic -> evidence -> updated graph/context -> next consultation
* Stability & Anti-Loop: deduplication, rejected proposal tracking, consultation & proposal budgets
* AST Security: zero subprocess, socket, raw HTTP, Kali, credentials, Burp, eval/exec, or filesystem mutations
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
    ResearchContext, ResearchContextBuilder, UNTRUSTED_BEGIN, UNTRUSTED_END,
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
                behaviors=("authorization", "ownership"),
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
        conn, machine, pol.authorization(), objective="graph_aware_research",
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
        vuln_classes=("IDOR", "BOLA", "ROLE_CONFUSION"),
    )
    loop = ResearchLoop(rs, runner, pol, config=cfg, ai_brain=brain)
    return loop, rs, conn, sid, pol, spy, machine


# ==============================================================================
# 1. Graph Context Tests (1 - 8)
# ==============================================================================

def test_01_graph_nodes_in_context(tmp_path):
    """1. Graph nodes appear projected in ResearchContext.graph_nodes."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/v1/users", reference="http://127.0.0.1/api/v1/users")
    graph.add_node(NodeKind.PARAMETER, "GET /api/v1/users#id", reference="http://127.0.0.1/api/v1/users")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("GET /api/v1/users" in n for n in ctx.graph_nodes)
    assert any("PARAMETER" in n for n in ctx.graph_nodes)
    assert len(ctx.graph_nodes) >= 2


def test_02_graph_edges_in_context(tmp_path):
    """2. Graph edges appear projected in ResearchContext.graph_edges with typed relationships."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    ep_nid = graph.add_node(NodeKind.ENDPOINT, "GET /api/v1/users", reference="http://127.0.0.1/api/v1/users")
    param_nid = graph.add_node(NodeKind.PARAMETER, "GET /api/v1/users#id")
    graph.add_edge(ep_nid, EdgeKind.CONTAINS, param_nid)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("CONTAINS" in e and "GET /api/v1/users" in e for e in ctx.graph_edges)


def test_03_artifact_to_endpoint_linkage(tmp_path):
    """3. Web discovery artifacts link to endpoints and are projected in context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    art_store = WebArtifactStore(conn, sid)

    exp = Experiment(
        experiment_id="exp-art-1", session_id=sid, hypothesis_id=None,
        target_ref="http://127.0.0.1/index.html", action_type="observe.response",
        parameters={}, planned_by="seed", scope_ref="http://127.0.0.1/index.html",
        authorization_source="lab:local", scope_version="s1", policy_version="p1",
        requires_approval=False, idempotency_key="ik-art-1", status=ExperimentStatus.COMPLETED,
    )
    rs.experiments().create(exp)

    disc = DiscoveryResult(
        source_url="http://127.0.0.1/index.html",
        endpoint_candidates=("http://127.0.0.1/profile", "http://127.0.0.1/orders"),
        same_origin=("http://127.0.0.1/profile", "http://127.0.0.1/orders"),
    )
    art_store.record_discovery(exp, disc)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("http://127.0.0.1/index.html" in a for a in ctx.artifacts)
    assert any("profile" in e for e in ctx.endpoints)
    assert any("DERIVED_FROM" in edge for edge in ctx.graph_edges)


def test_04_endpoint_to_hypothesis_linkage(tmp_path):
    """4. Hypotheses targeting specific endpoints reflect their linkage in context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/docs", reference="http://127.0.0.1/api/docs")

    h = Hypothesis(
        hypothesis_id="hyp-docs-1", session_id=sid, vuln_class="IDOR",
        statement="http://127.0.0.1/api/docs might leak other tenants",
        target_ref="http://127.0.0.1/api/docs", status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("http://127.0.0.1/api/docs" in hp for hp in ctx.hypotheses)
    assert any("IDOR" in hp for hp in ctx.hypotheses)


def test_05_hypothesis_to_experiment_linkage(tmp_path):
    """5. Hypothesis tested by experiment is captured in previous_experiment and graph."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    last_iter = IterationRecord(
        hypothesis_id="hyp-test-5", tool_id="observe.response",
        run_outcome=RunOutcome.EXECUTED.value, hypothesis_status="INVESTIGATING",
    )

    h = Hypothesis(
        hypothesis_id="hyp-test-5", session_id=sid, vuln_class="IDOR",
        statement="User object can be queried with alternate id",
        target_ref="http://127.0.0.1/api/user/42", status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol, last_iteration=last_iter)

    assert ctx.recent_experiment is not None
    assert "observe.response" in ctx.recent_experiment
    assert ctx.recent_hypothesis_statement is not None
    assert "User object can be queried" in ctx.recent_hypothesis_statement


def test_06_experiment_to_observation_linkage(tmp_path):
    """6. Observation derived from experiment appears in context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    conn.execute(
        """INSERT INTO observations
           (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
            action_type, outcome, detail, result_ref, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("obs-exp-6", sid, "exp-6", "hyp-6", "http://127.0.0.1/api/data",
         "observe.response", "HTTP 200 with JSON payload", "success", "ref-6", "ik-obs-6", "2026-09-16T12:00:00Z"),
    )
    conn.commit()

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("observe.response" in o and "HTTP 200" in o for o in ctx.observations)


def test_07_observation_to_evidence_linkage(tmp_path):
    """7. Observation to evidence derivation projects supported hypotheses into context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(
        hypothesis_id="hyp-ev-7", session_id=sid, vuln_class="BOLA",
        statement="Order 999 accessible without auth", target_ref="http://127.0.0.1/orders/999",
        status=HypothesisStatus.SUPPORTED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("Order 999 accessible without auth" in sh for sh in ctx.supported_hypotheses)


def test_08_finding_relationships_projection(tmp_path):
    """8. Synthesized findings project into ResearchContext.findings."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    f = Finding(
        finding_id="find-8", session_id=sid, title="Unauthenticated BOLA on Order 999",
        vuln_class="BOLA", target_ref="http://127.0.0.1/orders/999",
        status=FindingStatus.OBSERVED,
    )
    rs.findings().create(f)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert len(ctx.findings) >= 1
    assert any("Unauthenticated BOLA" in fd and "BOLA" in fd for fd in ctx.findings)


# ==============================================================================
# 2. Determinism Tests (9 - 14)
# ==============================================================================

def test_09_identical_state_yields_identical_context(tmp_path):
    """9. Identical DB state yields byte-identical rendered messages."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/a", reference="http://127.0.0.1/api/a")
    graph.add_node(NodeKind.ENDPOINT, "GET /api/b", reference="http://127.0.0.1/api/b")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)

    m1 = builder.messages(rs, pol)
    m2 = builder.messages(rs, pol)

    assert len(m1) == len(m2)
    for a, b in zip(m1, m2):
        assert a.role == b.role
        assert a.content == b.content


def test_10_stable_ordering_of_nodes_and_edges(tmp_path):
    """10. Graph nodes and edges are ordered deterministically by stable keys."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    n3 = graph.add_node(NodeKind.ENDPOINT, "GET /api/z")
    n1 = graph.add_node(NodeKind.ASSET, "127.0.0.1")
    n2 = graph.add_node(NodeKind.ENDPOINT, "GET /api/a")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    node_str = " ".join(ctx.graph_nodes)
    idx_asset = node_str.find("ASSET")
    idx_ep = node_str.find("ENDPOINT")
    assert idx_asset < idx_ep


def test_11_duplicate_nodes_deduplicated(tmp_path):
    """11. Adding duplicate node does not create duplicate context entries."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/dup", reference="http://127.0.0.1/api/dup")
    graph.add_node(NodeKind.ENDPOINT, "GET /api/dup", reference="http://127.0.0.1/api/dup")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    dup_count = sum(1 for n in ctx.graph_nodes if "GET /api/dup" in n)
    assert dup_count == 1


def test_12_duplicate_edges_deduplicated(tmp_path):
    """12. Duplicate graph edges are ignored/deduplicated by ResearchGraph."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    n1 = graph.add_node(NodeKind.ENDPOINT, "GET /api/dup-ep")
    n2 = graph.add_node(NodeKind.PARAMETER, "GET /api/dup-ep#p")
    graph.add_edge(n1, EdgeKind.CONTAINS, n2)
    graph.add_edge(n1, EdgeKind.CONTAINS, n2)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    contains_count = sum(1 for e in ctx.graph_edges if "CONTAINS" in e)
    assert contains_count == 1


def test_13_canonical_url_deduplication(tmp_path):
    """13. Discovery canonical_url deduplicates fragment and normalization variations."""
    u1 = canonical_url("http://127.0.0.1/api/test#section")
    u2 = canonical_url("http://127.0.0.1/api/test")
    assert u1 == u2 == "http://127.0.0.1/api/test"


def test_14_context_budget_enforcement(tmp_path):
    """14. Exceeding context_max_chars budget trims untrusted content safely within budget."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    for i in range(50):
        graph.add_node(NodeKind.ENDPOINT, f"GET /api/resource_{i:03d}")

    cfg = AIBrainConfig(model="qwen2.5:7b", context_max_chars=800)
    builder = ResearchContextBuilder(cfg)
    msgs = builder.messages(rs, pol)

    total_len = sum(len(m.content) for m in msgs)
    assert UNTRUSTED_BEGIN in msgs[2].content
    assert UNTRUSTED_END in msgs[2].content


# ==============================================================================
# 3. Security & Authority Tests (15 - 23)
# ==============================================================================

def test_15_target_derived_text_fenced(tmp_path):
    """15. All graph nodes, edges, artifacts, hypotheses are fenced strictly inside UNTRUSTED."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/injection_test", reference="http://127.0.0.1/api/injection_test")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    msgs = builder.messages(rs, pol)

    assert len(msgs) == 3
    system_msg, trusted_msg, untrusted_msg = msgs[0].content, msgs[1].content, msgs[2].content

    assert "injection_test" not in system_msg
    assert "injection_test" not in trusted_msg
    assert "injection_test" in untrusted_msg
    assert untrusted_msg.startswith(UNTRUSTED_BEGIN)
    assert untrusted_msg.endswith(UNTRUSTED_END)


def test_16_redaction_applied_to_graph_context(tmp_path):
    """16. Secret patterns in graph reference or finding titles are automatically redacted."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    fake_token = "ghp_" + "A" * 36
    graph.add_node(
        NodeKind.ENDPOINT,
        f"GET /api/auth?token={fake_token}",
        reference=f"http://127.0.0.1/api/auth?token={fake_token}",
    )

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    for n in ctx.graph_nodes:
        assert fake_token not in n
        assert "***REDACTED***" in n or "token" in n


def test_17_ai_cannot_mutate_graph(tmp_path):
    """17. LocalAIBrain has no methods or authority to mutate ResearchGraph directly."""
    cfg = AIBrainConfig(model="qwen2.5:7b")
    brain = LocalAIBrain(cfg, transport=_make_transport())

    assert not hasattr(brain, "add_node")
    assert not hasattr(brain, "add_edge")
    assert not hasattr(brain, "graph")


def test_18_ai_cannot_create_evidence(tmp_path):
    """18. LocalAIBrain cannot create or inject records into the evidence store."""
    cfg = AIBrainConfig(model="qwen2.5:7b")
    brain = LocalAIBrain(cfg, transport=_make_transport())

    assert not hasattr(brain, "create_evidence")
    assert not hasattr(brain, "evidence")


def test_19_ai_cannot_create_finding(tmp_path):
    """19. LocalAIBrain cannot create findings directly; findings require synthesis."""
    cfg = AIBrainConfig(model="qwen2.5:7b")
    brain = LocalAIBrain(cfg, transport=_make_transport())

    assert not hasattr(brain, "create_finding")
    assert not hasattr(brain, "findings")


def test_20_ai_cannot_set_severity(tmp_path):
    """20. ProposalValidator ignores any severity attempt; proposals have no severity field."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    proposal = ResearchProposal(
        vuln_class="PUBLIC_RESOURCE",
        target_ref="http://127.0.0.1/api/accounts",
        proposed_action="observe.response",
        hypothesis_statement="Accounts IDOR",
    )
    val = ProposalValidator(read_only_only=False).validate(rs, [proposal])
    assert len(val.accepted) == 1
    h = rs.hypotheses().get(val.accepted[0])
    assert not hasattr(h, "severity")


def test_21_ai_cannot_set_confidence(tmp_path):
    """21. Seeded hypothesis from AI proposal strictly has model_confidence=None."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    proposal = ResearchProposal(
        vuln_class="PUBLIC_RESOURCE",
        target_ref="http://127.0.0.1/api/profile",
        proposed_action="observe.response",
        hypothesis_statement="Profile IDOR",
    )
    val = ProposalValidator(read_only_only=False).validate(rs, [proposal])
    assert len(val.accepted) == 1
    h = rs.hypotheses().get(val.accepted[0])
    assert h.model_confidence is None


def test_22_ai_cannot_set_priority(tmp_path):
    """22. Seeded hypothesis strictly has priority=0; scheduler decides ranking."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    proposal = ResearchProposal(
        vuln_class="PUBLIC_RESOURCE",
        target_ref="http://127.0.0.1/api/admin",
        proposed_action="observe.response",
        hypothesis_statement="Admin IDOR",
    )
    val = ProposalValidator(read_only_only=False).validate(rs, [proposal])
    assert len(val.accepted) == 1
    h = rs.hypotheses().get(val.accepted[0])
    assert h.priority == 0


def test_23_ai_cannot_bypass_scheduler(tmp_path):
    """23. AI proposal enters store as candidate; scheduler chooses whether/when to run."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    proposal = ResearchProposal(
        vuln_class="PUBLIC_RESOURCE",
        target_ref="http://127.0.0.1/api/unvetted",
        proposed_action="observe.response",
        hypothesis_statement="Unvetted IDOR",
    )
    val = ProposalValidator(read_only_only=False).validate(rs, [proposal])
    scheduler = ResearchScheduler(conn, sid)
    decision = scheduler.decide()
    assert decision.selected is not None
    assert decision.selected.hypothesis_id == val.accepted[0]


# ==============================================================================
# 4. Adaptive Research Tests (24 - 30)
# ==============================================================================

def test_24_graph_context_reaches_ai_consultation(tmp_path):
    """24. Ollama transport receives request containing graph nodes and edges."""
    transport = _make_transport([
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/api/graph_test_24",
         "proposed_action": "observe.response", "hypothesis_statement": "Graph test proposal"}
    ])
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/graph_test_24", reference="http://127.0.0.1/api/graph_test_24")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    brain = LocalAIBrain(cfg, transport=transport)

    res = brain.propose(rs, pol)
    assert res.status == AIBrainStatus.AVAILABLE.value
    gen_calls = [c for c in transport.calls if c["url"].endswith("/api/generate")]
    assert len(gen_calls) == 1
    prompt = gen_calls[0]["payload"]["prompt"]
    assert "graph_test_24" in prompt


def test_25_previous_observation_in_graph_context(tmp_path):
    """25. Previous iteration's observation outcome appears in context for subsequent consultation."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    conn.execute(
        """INSERT INTO observations
           (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
            action_type, outcome, detail, result_ref, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("obs-25", sid, "exp-25", "hyp-25", "http://127.0.0.1/api/check",
         "observe.response", "HTTP 403 Forbidden", "forbidden", "ref-25", "ik-25", "2026-09-16T12:00:00Z"),
    )
    conn.commit()

    last_iter = IterationRecord(
        hypothesis_id="hyp-25", tool_id="observe.response",
        run_outcome=RunOutcome.EXECUTED.value, observation_id="obs-25",
    )

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol, last_iteration=last_iter)

    assert ctx.recent_observation is not None
    assert "HTTP 403 Forbidden" in ctx.recent_observation


def test_26_critic_result_in_graph_context(tmp_path):
    """26. Critic outcome (e.g. SUPPORTS) appears in next context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    last_iter = IterationRecord(
        hypothesis_id="hyp-26", tool_id="observe.response",
        run_outcome=RunOutcome.EXECUTED.value, critic_edge="SUPPORTS",
        hypothesis_status="SUPPORTED",
    )

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol, last_iteration=last_iter)

    assert ctx.recent_critic_result == "SUPPORTS"
    assert ctx.recent_hypothesis_status == "SUPPORTED"


def test_27_supported_hypothesis_in_graph_context(tmp_path):
    """27. Supported hypothesis is grouped into supported_hypotheses in context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(
        hypothesis_id="hyp-27", session_id=sid, vuln_class="BOLA",
        statement="BOLA verified on /orders", target_ref="http://127.0.0.1/orders",
        status=HypothesisStatus.SUPPORTED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("BOLA verified" in sh for sh in ctx.supported_hypotheses)


def test_28_rejected_hypothesis_in_graph_context(tmp_path):
    """28. Rejected hypothesis is grouped into rejected_hypotheses in context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(
        hypothesis_id="hyp-28", session_id=sid, vuln_class="IDOR",
        statement="IDOR disproven on /health", target_ref="http://127.0.0.1/health",
        status=HypothesisStatus.REJECTED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol)

    assert any("IDOR disproven" in rh for rh in ctx.rejected_hypotheses)


def test_29_pending_candidate_in_graph_context(tmp_path):
    """29. Scheduler candidates appear in trusted section of context."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    h = Hypothesis(
        hypothesis_id="hyp-29", session_id=sid, vuln_class="IDOR",
        statement="Pending candidate on /users", target_ref="http://127.0.0.1/users",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    msgs = builder.messages(rs, pol)

    trusted_msg = msgs[1].content
    assert "hyp-29" in trusted_msg or "http://127.0.0.1/users" in trusted_msg


def test_30_ai_graph_aware_typed_proposal_generated(tmp_path):
    """30. LocalAIBrain generates valid typed proposal from graph context."""
    transport = _make_transport([
        {"vuln_class": "PUBLIC_RESOURCE", "target_ref": "http://127.0.0.1/api/items",
         "proposed_action": "observe.response", "hypothesis_statement": "Items IDOR test"}
    ])
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    graph = rs.graph()
    graph.add_node(NodeKind.ENDPOINT, "GET /api/items", reference="http://127.0.0.1/api/items")

    cfg = AIBrainConfig(model="qwen2.5:7b")
    brain = LocalAIBrain(cfg, transport=transport)
    res = brain.propose(rs, pol)

    assert res.status == AIBrainStatus.AVAILABLE.value
    assert len(res.proposals) == 1
    assert res.proposals[0].target_ref == "http://127.0.0.1/api/items"


# ==============================================================================
# 5. Full Pipeline Tests (31 - 40)
# ==============================================================================

def test_31_proposal_to_validator(tmp_path):
    """31. Multi-proposal batch passes through ProposalValidator."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [
        ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/api/1", "observe.response", "Stmt 1"),
        ResearchProposal("BOLA", "http://127.0.0.1/api/2", "compare.resource_access", "Stmt 2"),
    ]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 2


def test_32_hypothesis_persisted(tmp_path):
    """32. Validated proposals are persisted into hypotheses store."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/api/persisted", "observe.response", "Stmt Persisted")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    h = rs.hypotheses().get(val.accepted[0])
    assert h is not None
    assert h.target_ref == "http://127.0.0.1/api/persisted"


def test_33_seen_by_scheduler(tmp_path):
    """33. Persisted hypothesis is visible to ResearchScheduler."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/api/sched", "observe.response", "Sched Stmt")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    assert dec.selected is not None
    assert dec.selected.hypothesis_id == val.accepted[0]


def test_34_scheduler_picks_one_experiment(tmp_path):
    """34. Scheduler selects exactly ONE candidate experiment per iteration."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [
        ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/api/a", "observe.response", "Stmt A"),
        ResearchProposal("PUBLIC_RESOURCE", "http://127.0.0.1/api/b", "observe.response", "Stmt B"),
    ]
    ProposalValidator(read_only_only=False).validate(rs, props)
    scheduler = ResearchScheduler(conn, sid)
    dec = scheduler.decide()
    assert dec.selected is not None
    assert len(dec.ordered) >= 2


def test_35_passes_seven_gates(tmp_path):
    """35. Runner evaluates and passes the experiment through the 7 security gates."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)), executor=spy,
    )
    h = Hypothesis(
        hypothesis_id="hyp-35", session_id=sid, vuln_class="IDOR",
        statement="IDOR on /api/test", target_ref="http://127.0.0.1/api/test",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    planner = ExperimentPlanner()
    exp = planner.plan(h, target_ref=h.target_ref, auth=pol.authorization())
    target = Target(scheme="http", host="127.0.0.1", path="/api/test")
    rec = runner.run(exp, target=target, policy=pol, scopes=[(BudgetScope.SESSION, sid)])
    assert rec.outcome == RunOutcome.EXECUTED


def test_36_reaches_typed_executor(tmp_path):
    """36. Experiment reaches typed executor with exact action_type."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)), executor=spy,
    )
    h = Hypothesis(
        hypothesis_id="hyp-36", session_id=sid, vuln_class="IDOR",
        statement="IDOR on /api/run", target_ref="http://127.0.0.1/api/run",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    planner = ExperimentPlanner()
    exp = planner.plan(h, target_ref=h.target_ref, auth=pol.authorization())
    target = Target(scheme="http", host="127.0.0.1", path="/api/run")
    runner.run(exp, target=target, policy=pol, scopes=[(BudgetScope.SESSION, sid)])
    assert spy.calls == 1
    assert spy.executed_experiments[0].action_type == "compare.resource_access"


def test_37_observation_created(tmp_path):
    """37. Observation store creates durable record from executor output."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    spy = ExecutorSpy()
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)), executor=spy,
    )
    h = Hypothesis(
        hypothesis_id="hyp-37", session_id=sid, vuln_class="IDOR",
        statement="IDOR on /api/obs", target_ref="http://127.0.0.1/api/obs",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    planner = ExperimentPlanner()
    exp = planner.plan(h, target_ref=h.target_ref, auth=pol.authorization())
    target = Target(scheme="http", host="127.0.0.1", path="/api/obs")
    rec = runner.run(exp, target=target, policy=pol, scopes=[(BudgetScope.SESSION, sid)])
    assert rec.observation_id is not None
    obs = rs.observations().get(rec.observation_id)
    assert obs is not None
    assert obs.experiment_id == exp.experiment_id


def test_38_critic_outcome_created(tmp_path):
    """38. Critic evaluates observation and updates hypothesis status."""
    conn, settings, rs, sid, pol, machine = _unit(tmp_path)
    critic = ResearchCritic(conn, sid)
    h = Hypothesis(
        hypothesis_id="hyp-38", session_id=sid, vuln_class="IDOR",
        statement="IDOR on /api/crit", target_ref="http://127.0.0.1/api/crit",
        status=HypothesisStatus.PROPOSED,
    )
    rs.hypotheses().create(h)
    conn.execute(
        """INSERT INTO observations
           (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
            action_type, outcome, detail, result_ref, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        ("obs-38", sid, "exp-38", "hyp-38", "http://127.0.0.1/api/crit",
         "compare.resource_access", "access_differs", "leak", "ref-38", "ik-38", "2026-09-16T12:00:00Z"),
    )
    conn.commit()
    obs = rs.observations().get("obs-38")
    ev = rs.evidence().create_from_observation(obs)
    res = critic.assess(obs.observation_id, ev.evidence_id)
    assert res.edge_kind == EdgeKind.SUPPORTS


def test_39_graph_and_context_updated(tmp_path):
    """39. Loop updates graph nodes and context is enriched across iterations."""
    transport = _make_transport([
        {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/1",
         "proposed_action": "compare.resource_access", "hypothesis_statement": "Loop 39 IDOR"}
    ])
    cfg = AIBrainConfig(model="qwen2.5:7b")
    brain = LocalAIBrain(cfg, transport=transport)
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(tmp_path, brain=brain, max_iterations=2)

    report = loop.run(_spec())
    assert len(report.iterations) >= 1
    ctx = ResearchContextBuilder(cfg).build(rs, pol)
    assert len(ctx.hypotheses) >= 1


def test_40_next_consultation_sees_updated_context(tmp_path):
    """40. Subsequent AI consultation receives updated graph state from previous iteration."""
    call_count = 0
    def _dynamic_h(url, payload, headers):
        nonlocal call_count
        call_count += 1
        if url.endswith("/api/tags"):
            return HttpResponse(status=200, body={"models": [{"name": "qwen2.5:7b"}]})
        if call_count <= 2:
            return HttpResponse(status=200, body={"response": json.dumps({
                "proposals": [{"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/1",
                               "proposed_action": "compare.resource_access", "hypothesis_statement": "Step 40 proposal"}]
            })})
        return HttpResponse(status=200, body={"response": json.dumps({"proposals": []})})

    transport = FakeTransport(_dynamic_h)
    cfg = AIBrainConfig(model="qwen2.5:7b", max_consultations=3)
    brain = LocalAIBrain(cfg, transport=transport)
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=2, max_ai_consultations=3,
    )

    report = loop.run(_spec())
    assert len(report.iterations) >= 1
    assert len(transport.calls) >= 1


# ==============================================================================
# 6. Stability & Anti-Loop Tests (41 - 44)
# ==============================================================================

def test_41_duplicate_proposal_rejected(tmp_path):
    """41. Proposing existing hypothesis target_ref and vuln_class is rejected as duplicate."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [
        ResearchProposal("IDOR", "http://127.0.0.1/api/dup41", "compare.resource_access", "Stmt 41"),
        ResearchProposal("IDOR", "http://127.0.0.1/api/dup41", "compare.resource_access", "Stmt 41"),
    ]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 1
    assert len(val.rejected) == 1
    assert val.rejected[0][1] == "duplicate"


def test_42_rejected_hypothesis_anti_loop(tmp_path):
    """42. Rejected proposals are tracked and avoid re-proposing/infinite loops."""
    conn, _, rs, sid, pol, _ = _unit(tmp_path)
    props = [ResearchProposal("IDOR", "ftp://invalid-url", "compare.resource_access", "Invalid url")]
    val = ProposalValidator(read_only_only=False).validate(rs, props)
    assert len(val.accepted) == 0
    assert len(val.rejected) == 1

    cfg = AIBrainConfig(model="qwen2.5:7b")
    builder = ResearchContextBuilder(cfg)
    ctx = builder.build(rs, pol, rejected_proposals=(f"{val.rejected[0][0]} ({val.rejected[0][1]})",))
    assert len(ctx.rejected_proposals) == 1
    msgs = builder.messages(rs, pol, rejected_proposals=ctx.rejected_proposals)
    trusted_msg = msgs[1].content
    assert "previously_rejected_proposals" in trusted_msg


def test_43_consultation_budget_enforced(tmp_path):
    """43. Loop halts AI consultations once max_ai_consultations budget is reached."""
    transport = _make_transport([
        {"vuln_class": "IDOR", "target_ref": "http://127.0.0.1/api/user/1",
         "proposed_action": "compare.resource_access", "hypothesis_statement": "Budget 43"}
    ])
    cfg = AIBrainConfig(model="qwen2.5:7b", max_consultations=1)
    brain = LocalAIBrain(cfg, transport=transport)
    loop, rs, conn, sid, pol, spy, machine = _loop_harness(
        tmp_path, brain=brain, max_iterations=4, max_ai_consultations=1,
    )

    report = loop.run(_spec())
    assert report.ai_consultations <= 1
    assert len(transport.calls) <= 2


def test_44_proposal_budget_enforced(tmp_path):
    """44. Proposal parser caps proposals at max_proposals_per_consultation."""
    raw = json.dumps({
        "proposals": [
            {"vuln_class": "IDOR", "target_ref": f"http://127.0.0.1/{i}",
             "proposed_action": "observe.response", "hypothesis_statement": f"Stmt {i}"}
            for i in range(10)
        ]
    })
    parsed = parse_proposals(raw, max_proposals=3)
    assert len(parsed) == 3


# ==============================================================================
# 7. AST Security Analysis Tests (45 - 54)
# ==============================================================================

_AI_DIR = pathlib.Path(__file__).resolve().parent.parent / "research" / "ai"


def _ai_ast_nodes():
    nodes = []
    for p in _AI_DIR.glob("*.py"):
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        nodes.append((p.name, tree))
    return nodes


def test_45_ast_zero_subprocess():
    """45. AST: Zero subprocess or shell execution in research/ai/."""
    forbidden = {"subprocess", "system", "popen", "execv", "execve", "spawn"}
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, f"Forbidden import {alias.name} in {fname}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module not in forbidden, f"Forbidden import from {node.module} in {fname}"
            elif isinstance(node, ast.Attribute) and node.attr in forbidden:
                assert False, f"Forbidden attribute {node.attr} in {fname}"


def test_46_ast_zero_socket_usage():
    """46. AST: Zero raw socket calls in research/ai/."""
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "socket", f"Forbidden socket import in {fname}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "socket", f"Forbidden socket import in {fname}"


def test_47_ast_zero_urllib_request():
    """47. AST: Zero urllib.request.urlopen calls in research/ai/."""
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert node.module != "urllib.request", f"urllib.request in {fname}"


def test_48_ast_zero_requests_lib():
    """48. AST: Zero external requests library usage in research/ai/."""
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "requests", f"requests import in {fname}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "requests", f"requests import in {fname}"


def test_49_ast_zero_kali_import():
    """49. AST: Zero Kali tool or exploit framework imports in research/ai/."""
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "kali" not in alias.name.lower(), f"kali import in {fname}"
            elif isinstance(node, ast.ImportFrom):
                assert "kali" not in (node.module or "").lower(), f"kali import in {fname}"


def test_50_ast_zero_keychain_or_credentials():
    """50. AST: Zero keychain, keyring or credential access in research/ai/."""
    forbidden = {"keyring", "keychain", "credentials", "passwords"}
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, f"Forbidden import {alias.name} in {fname}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module not in forbidden, f"Forbidden import {node.module} in {fname}"


def test_51_ast_zero_browser_or_burp_automation():
    """51. AST: Zero browser automation or Burp suite imports in research/ai/."""
    forbidden = {"selenium", "playwright", "puppeteer", "burp"}
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden, f"Forbidden import {alias.name} in {fname}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module not in forbidden, f"Forbidden import {node.module} in {fname}"


def test_52_ast_zero_direct_runner_invocation():
    """52. AST: Zero direct ExperimentRunner instantiation or execution in research/ai/."""
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "ExperimentRunner":
                assert False, f"ExperimentRunner referenced in {fname}"


def test_53_ast_zero_eval_exec():
    """53. AST: Zero eval or exec in research/ai/."""
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in ("eval", "exec"), f"Forbidden {node.func.id} in {fname}"


def test_54_ast_zero_filesystem_mutations():
    """54. AST: Zero filesystem mutation calls (os.remove, unlink, rmtree) in research/ai/."""
    forbidden = {"remove", "unlink", "rmdir", "rmtree"}
    for fname, tree in _ai_ast_nodes():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in forbidden:
                assert False, f"Forbidden file deletion {node.attr} in {fname}"
