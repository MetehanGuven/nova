"""Step 16 -- deterministic research prioritization & reasoning substrate.

The substrate turns persisted state (discovery queue + hypotheses + graph +
experiments) into an EXPLAINABLE, deterministic next-action decision. It orders
research work; it authorizes nothing. Every test here holds two lines at once:

* the order is deterministic and independent of the (random) session id, and
* priority is never authorization and never a vulnerability severity -- a
  high-priority candidate still faces the seven gates, and out-of-scope,
  cross-origin, emergency-stopped and budget-exhausted work never runs.

Unit tests drive the scheduler over hand-seeded state; the integration tests
drive the REAL application service (create -> start) against a 127.0.0.1
multi-page site, so the whole chain is exercised end to end.
"""
import ast
import dataclasses
import http.server
import pathlib
import threading
import uuid

import pytest

from bugbounty_ai.app.commands import CreateResearch, StartResearch
from bugbounty_ai.app.dto import NextActionDTO
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.decision import (
    CRAWL_CLASS,
    DISCOVERY_LANE_BONUS,
    LANE_DISCOVERY,
    LANE_HYPOTHESIS,
    DecisionState,
    PriorityInputs,
    ReasonCode,
    ResearchCandidate,
    ResearchDecision,
    ResearchScheduler,
    candidate_hypothesis_id,
    candidate_statement,
)
from bugbounty_ai.research.discovery_queue import DiscoveryQueue, canonical_url
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus
from bugbounty_ai.research.loop import LoopConfig, LoopStop, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import ScopeGuard
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend, build_executor
from bugbounty_ai.tools.http_observer import (
    LoopbackHttpTransport, default_http_observer_registry)

_ENGINE = pathlib.Path(__file__).resolve().parent.parent


def _code_only(path: pathlib.Path) -> str:
    """Source with comments and docstrings removed, so a scan sees only CODE.

    The substrate DOCUMENTS what it refuses to touch ("model_confidence is never
    read", "no secret"), so a raw substring scan would flag the documentation as
    the violation. Comments never survive `ast.unparse`; docstrings are blanked
    first."""
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)) and body:
            first = body[0]
            if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)):
                first.value.value = ""
    return ast.unparse(tree).lower()


def _M(v):
    return MetricValue.ok(v)


_NORMAL = HostSnapshot(memory_pressure=_M(0.2), free_memory_gb=_M(6.0),
                       total_memory_gb=_M(16.0), swap_used_gb=_M(0.0),
                       cpu_load_ratio=_M(0.3), thermal_pressure=_M(0.1))


def _governor():
    return ResourceGovernor(FakeMetricProvider(_NORMAL))


# ===================== unit harness (hand-seeded state) =====================

def _auth():
    return AuthorizationContext(
        program="lab:local", program_version="1", scope_version="s1",
        policy_version="p1", authorization_source="lab:local")


def _unit(tmp_path, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"{sid}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local")
    rs = ResearchSession.create(conn, machine, _auth(), objective="rank",
                                target="http://h/")
    machine.start()
    BudgetStore(path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    return conn, settings, rs, sid


def _seed_discovery(rs, url, *, depth, origin="same", source_artifact_id=None,
                    status="queued"):
    """Enqueue a discovery candidate and (for queued ones) seed its backing
    hypothesis, exactly as the loop does -- canonical URL for both."""
    canon = canonical_url(url)
    DiscoveryQueue(rs.conn, rs.session_id).enqueue(
        canon, origin=origin, depth=depth, source_artifact_id=source_artifact_id,
        status=status)
    if status == "queued":
        rs.hypotheses().create(Hypothesis(
            hypothesis_id=candidate_hypothesis_id(rs.session_id, canon),
            session_id=rs.session_id, vuln_class=CRAWL_CLASS,
            statement=candidate_statement(canon), target_ref=canon))
    return canon


def _seed_hypothesis(rs, vuln_class, *, target, key):
    from bugbounty_ai.research.hypothesis import hypothesis_id_for
    hid = hypothesis_id_for(rs.session_id, target, vuln_class, key)
    rs.hypotheses().create(Hypothesis(
        hypothesis_id=hid, session_id=rs.session_id, vuln_class=vuln_class,
        statement=key, target_ref=target))
    return hid


# ===================== A: candidate construction ============================

def test_A_candidate_is_constructed_from_persisted_state(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1, source_artifact_id="art-1")
    decision = ResearchScheduler(conn, sid).decide()
    sel = decision.selected
    assert isinstance(sel, ResearchCandidate)
    assert decision.state == DecisionState.SELECTED.value
    assert sel.kind == LANE_DISCOVERY
    assert sel.canonical_url == "http://h/a"
    assert sel.target_ref == "http://h/a"
    assert sel.source_artifact_id == "art-1"
    assert sel.inputs.depth == 1
    assert sel.inputs.same_origin is True
    assert sel.inputs.unattempted is True
    assert sel.reasons  # structured, non-empty
    conn.close()


def test_A_no_candidates_is_an_honest_decision(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    decision = ResearchScheduler(conn, sid).decide()
    assert decision.state == DecisionState.NO_CANDIDATES.value
    assert decision.selected is None and decision.ordered == ()
    conn.close()


# ===================== B: deterministic priority ============================

def test_B_same_state_same_priority(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    _seed_hypothesis(rs, "IDOR", target="http://h/x", key="idor")
    sched = ResearchScheduler(conn, sid)
    p1 = {c.hypothesis_id: c.inputs.priority for c in sched.candidates()}
    p2 = {c.hypothesis_id: c.inputs.priority for c in sched.candidates()}
    assert p1 == p2 and len(p1) == 2
    conn.close()


# ===================== C: deterministic ordering ============================

def test_C_same_candidate_set_same_order(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    for i, url in enumerate(("http://h/a", "http://h/b", "http://h/c")):
        _seed_discovery(rs, url, depth=1)
    sched = ResearchScheduler(conn, sid)
    orders = {tuple(c.hypothesis_id for c in sched.candidates()) for _ in range(5)}
    assert len(orders) == 1
    conn.close()


# ===================== D: session independence ==============================

def test_D_order_is_independent_of_the_random_session_id(tmp_path):
    def build(sub):
        conn, settings, rs, sid = _unit(tmp_path / sub, sid=f"s-{sub}-{uuid.uuid4().hex[:6]}")
        for url, depth in (("http://h/a", 1), ("http://h/b", 1), ("http://h/c", 2)):
            _seed_discovery(rs, url, depth=depth)
        rows = [(c.canonical_url, c.inputs.priority, c.inputs.depth,
                 c.inputs.discovery_order) for c in ResearchScheduler(conn, sid).candidates()]
        conn.close()
        return rows
    a = build("one")
    b = build("two")
    assert a == b                                   # identical logical order
    assert [r[0] for r in a] == ["http://h/a", "http://h/b", "http://h/c"]


# ===================== E: tie breaking ======================================

def test_E_equal_priority_breaks_deterministically(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    _seed_discovery(rs, "http://h/b", depth=1)
    ordered = ResearchScheduler(conn, sid).candidates()
    # equal priority + equal depth -> item-7 tiebreak: discovery_order then url.
    assert all(c.inputs.priority == DISCOVERY_LANE_BONUS for c in ordered)
    assert ordered == sorted(
        ordered, key=lambda c: (c.inputs.discovery_order, c.canonical_url or ""))
    conn.close()


# ===================== F: duplicate canonical URL ===========================

def test_F_duplicate_canonical_url_is_one_candidate(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/x", depth=1)
    _seed_discovery(rs, "http://h/x#frag", depth=1)      # same canonical resource
    _seed_discovery(rs, "http://h/x", depth=2)           # dedup: no new row
    ordered = ResearchScheduler(conn, sid).candidates()
    xs = [c for c in ordered if c.canonical_url == "http://h/x"]
    assert len(xs) == 1
    conn.close()


# ===================== G: depth =============================================

def test_G_shallower_depth_is_scheduled_first(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/deep", depth=2)
    _seed_discovery(rs, "http://h/shallow", depth=1)
    ordered = ResearchScheduler(conn, sid).candidates()
    assert [c.inputs.depth for c in ordered] == [1, 2]
    assert ordered[0].canonical_url == "http://h/shallow"
    conn.close()


# ===================== H: discovery order ===================================

def test_H_discovery_order_is_preserved_within_a_depth(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    for url in ("http://h/first", "http://h/second", "http://h/third"):
        _seed_discovery(rs, url, depth=1)
    ordered = ResearchScheduler(conn, sid).candidates()
    assert [c.inputs.discovery_order for c in ordered] == [0, 1, 2]
    conn.close()


# ===================== I: cross-origin ======================================

def test_I_cross_origin_candidate_is_never_selectable(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/ok", depth=1)                       # queued same
    _seed_discovery(rs, "https://ext/x", depth=1, origin="cross",     # skipped cross
                    status="skipped")
    ordered = ResearchScheduler(conn, sid).candidates()
    urls = [c.canonical_url for c in ordered]
    assert "http://h/ok" in urls
    assert not any("ext" in (u or "") for u in urls)                 # cross not a candidate
    conn.close()


# ===================== Q: hypothesis linkage ================================

def test_Q_candidate_links_to_a_real_hypothesis(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    sel = ResearchScheduler(conn, sid).decide().selected
    h = rs.hypotheses().get(sel.hypothesis_id)
    assert h is not None and h.vuln_class == CRAWL_CLASS
    assert sel.hypothesis_id == candidate_hypothesis_id(sid, "http://h/a")
    conn.close()


# ===================== L: idempotency / completed candidates ================

def test_L_attempted_candidate_is_excluded(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    hid = candidate_hypothesis_id(sid, "http://h/a")
    sched = ResearchScheduler(conn, sid)
    assert sched.decide().selected.hypothesis_id == hid          # first time: selected
    d2 = sched.decide(attempted={hid})                           # already attempted
    assert d2.selected is None
    assert (hid, "attempted") in d2.excluded
    conn.close()


def test_L_experiment_makes_a_candidate_attempted_for_the_ui(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    hid = candidate_hypothesis_id(sid, "http://h/a")
    rs.experiments().create(Experiment(
        experiment_id="x1", session_id=sid, hypothesis_id=hid,
        target_ref="http://h/a", action_type="observe.response",
        idempotency_key="k1"))
    svc = NovaApplicationService(conn, settings, policy=None)
    assert svc._next_action_from(rs) is None                     # not re-offered
    conn.close()


# ===================== R: rejected candidate excluded =======================

def test_R_rejected_candidate_is_excluded(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    hid = _seed_hypothesis(rs, "IDOR", target="http://h/x", key="idor")
    rs.hypotheses().set_status(hid, HypothesisStatus.INVESTIGATING)
    rs.hypotheses().set_status(hid, HypothesisStatus.REJECTED)
    d = ResearchScheduler(conn, sid).decide()
    assert d.selected is None
    assert (hid, "rejected") in d.excluded
    conn.close()


# ===================== S: structured reason =================================

def test_S_decision_has_structured_reasons(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    d = ResearchScheduler(conn, sid).decide()
    assert d.reason == d.selected.reasons
    assert ReasonCode.SAME_ORIGIN.value in d.reason
    assert ReasonCode.REACHABLE_FROM_SURFACE.value in d.reason
    assert ReasonCode.UNATTEMPTED.value in d.reason
    assert ReasonCode.ELIGIBLE_TYPED_ACTION.value in d.reason
    # every reason is a known, typed code -- never free-form prose
    known = {r.value for r in ReasonCode}
    assert all(r in known for r in d.reason)
    conn.close()


def test_S_lanes_carry_distinct_reasons(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_hypothesis(rs, "IDOR", target="http://h/x", key="idor")
    d = ResearchScheduler(conn, sid).decide()
    assert d.selected.kind == LANE_HYPOTHESIS
    assert ReasonCode.FROM_ATTACK_SURFACE.value in d.reason
    conn.close()


# ===================== T: no vulnerability severity =========================

def test_T_no_severity_anywhere_in_the_substrate():
    banned = {"severity", "cvss", "critical", "impact_score", "risk_score"}
    for cls in (ResearchCandidate, PriorityInputs, ResearchDecision, NextActionDTO):
        names = {f.name.lower() for f in dataclasses.fields(cls)}
        assert names & banned == set(), (cls.__name__, names & banned)
    assert not (banned & {r.value for r in ReasonCode})


def test_T_priority_is_scheduling_not_severity(tmp_path):
    # A PUBLIC_RESOURCE discovery candidate outranks a seed hypothesis by
    # SCHEDULE (reachable, read-only, breadth-first), not by danger.
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_discovery(rs, "http://h/a", depth=1)
    _seed_hypothesis(rs, "ROLE_CONFUSION", target="http://h/x", key="rc")
    ordered = ResearchScheduler(conn, sid).candidates()
    assert ordered[0].kind == LANE_DISCOVERY          # ordered by schedule, not risk
    assert ordered[0].inputs.priority == DISCOVERY_LANE_BONUS
    conn.close()


# ===================== U: no model confidence ===============================

def test_U_no_confidence_field_and_never_read():
    for cls in (ResearchCandidate, PriorityInputs, ResearchDecision, NextActionDTO):
        names = {f.name.lower() for f in dataclasses.fields(cls)}
        assert not any("confidence" in n for n in names), cls.__name__
    code = _code_only(_ENGINE / "research" / "decision.py")
    assert "model_confidence" not in code and "confidence" not in code


def test_U_saturated_confidence_changes_no_order(tmp_path):
    conn, settings, rs, sid = _unit(tmp_path)
    _seed_hypothesis(rs, "IDOR", target="http://h/x", key="a")
    _seed_hypothesis(rs, "BOLA", target="http://h/y", key="b")
    before = [c.hypothesis_id for c in ResearchScheduler(conn, sid).candidates()]
    conn.execute("UPDATE hypotheses SET model_confidence=0.999 WHERE session_id=?", (sid,))
    conn.commit()
    after = [c.hypothesis_id for c in ResearchScheduler(conn, sid).candidates()]
    assert before == after
    conn.close()


# ===================== live multi-page harness ==============================

class _Site:
    def __init__(self, pages):
        self.pages = pages
        self.requests: list[str] = []
        self.methods: list[str] = []
        self._lock = threading.Lock()


def _make_server(site: _Site):
    parent = site

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def _record(self, method):
            with parent._lock:
                parent.requests.append(self.path)
                parent.methods.append(method)

        def do_GET(self):     # noqa: N802
            self._record("GET")
            path = self.path.split("#")[0]
            body = parent.pages.get(path, b"<html><body>x</body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):    # noqa: N802
            self._record("POST")
            self.send_response(200)
            self.end_headers()

    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)


_MULTI = {
    "/": b'<html><body><a href="/login">L</a><a href="/dashboard">D</a>'
         b'<a href="https://external.example.com/out">X</a></body></html>',
    "/login": b'<html><body><a href="/api/user">U</a><a href="/">home</a></body></html>',
    "/dashboard": b'<html><body><a href="/settings">S</a><a href="/login">L</a></body></html>',
    "/api/user": b'<html><body>user</body></html>',
    "/settings": b'<html><body><a href="/dashboard">D</a></body></html>',
}


def _config(**over):
    base = dict(max_iterations=40, vuln_classes=("PUBLIC_RESOURCE",),
                max_depth=2, max_pages=25, max_candidates=200)
    base.update(over)
    return LoopConfig(**base)


def _service(tmp_path, *, rules, config, budget_call_limit=50):
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    pol = ProgramPolicy(program="lab:local", policy_version="p1", scope_version="s1",
                        authorization_source="lab:local", rules=rules)
    svc = NovaApplicationService.build(
        conn, settings, policy=pol, resource_governor=_governor(),
        loop_config=config, web_discovery=True, budget_call_limit=budget_call_limit)
    return svc, conn, settings, pol


def _crawl(tmp_path, site, *, target_path="/", rules=None, config=None,
           budget_call_limit=50):
    srv = _make_server(site)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    rules = rules or (ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True),)
    svc, conn, settings, pol = _service(tmp_path, rules=rules,
                                        config=config or _config(),
                                        budget_call_limit=budget_call_limit)
    target = f"http://127.0.0.1:{port}{target_path}"
    summary = svc.create_research(
        CreateResearch.from_input(target=target, objective="probe", scope="127.0.0.1"))
    sid = summary.session_id
    svc.start_research(StartResearch(session_id=sid))
    svc._worker.wait(60)
    srv.shutdown()
    srv.server_close()
    return svc, conn, settings, pol, sid, port


def _manual_loop(conn, settings, sid, policy, config, transport=None):
    machine = SessionMachine.load(conn, settings, sid)
    rs = ResearchSession.load(conn, machine)
    ex = build_executor(ExecutionBackend.LAB, conn=conn, session_id=sid,
                        web_discovery=True, transport=transport)
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(settings.db_path),
        resource_governor=_governor(), executor=ex)
    loop = ResearchLoop(rs, runner, policy, config=config,
                        registry=default_http_observer_registry())
    return machine, rs, loop


# ===================== X: real multi-page priority ordering =================

def test_X_multi_page_candidates_enter_in_deterministic_priority_order(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site)
    fetched = [r.split("#")[0] for r in site.requests]
    # BFS priority order: depth0, then depth1 (parser order), then depth2.
    assert fetched == ["/", "/login", "/dashboard", "/api/user", "/settings"]
    conn.close()


# ===================== Y: full worker chain =================================

def test_Y_create_start_worker_loop_discovery_prioritization_experiment(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site)
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    # discovery -> candidate -> experiment: every fetched page ran an experiment
    experiments = rs.experiments().all()
    assert len(experiments) == 5
    # each experiment is bound to a candidate (PUBLIC_RESOURCE) hypothesis
    by_hyp = {x.hypothesis_id for x in experiments}
    assert all(rs.hypotheses().get(h).vuln_class == CRAWL_CLASS for h in by_hyp)
    # the substrate audited a decision for each selection
    decisions = [e for e in rs.audit.events(sid) if e.action == "research.decision"]
    assert len(decisions) >= 5
    conn.close()


# ===================== Z: repeated run deterministic ========================

def test_Z_repeated_run_same_ordering(tmp_path):
    s1 = _Site(dict(_MULTI))
    _crawl(tmp_path / "a", s1)
    s2 = _Site(dict(_MULTI))
    _crawl(tmp_path / "b", s2)
    assert [r.split("#")[0] for r in s1.requests] == [r.split("#")[0] for r in s2.requests]


# ===================== W: artifact / graph linkage ==========================

def test_W_selected_discovery_candidate_carries_its_source_artifact(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site)
    q = DiscoveryQueue(conn, sid)
    sourced = [c for c in q.all() if c.origin == "same" and c.depth >= 1]
    assert sourced and all(c.source_artifact_id for c in sourced)
    conn.close()


# ===================== V: audit is bounded and safe =========================

def test_V_decision_audit_is_bounded_and_secret_free(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site)
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    decisions = [e for e in rs.audit.events(sid) if e.action == "research.decision"]
    assert decisions
    for e in decisions:
        blob = str(e.details).lower()
        for bad in ("authorization", "cookie", "bearer", "<html", "<a href",
                    "severity", "confidence", "set-cookie"):
            assert bad not in blob, bad
        assert len(str(e.details)) < 4000
        assert "selected" in e.details and "reason" in e.details
    conn.close()


# ===================== 21: priority != authorization ========================

def test_21_high_priority_out_of_scope_candidate_is_not_executed(tmp_path):
    # URL_PREFIX scope allows only /app/*. /admin is same-origin, so the
    # substrate gives it the (high) discovery priority -- but the scope gate
    # refuses it, so it is NEVER fetched. Priority ranked it; authorization
    # denied it.
    site = _Site({
        "/app/": b'<html><body><a href="/app/inner">I</a>'
                 b'<a href="/admin">A</a></body></html>',
        "/app/inner": b'<html><body>inner</body></html>',
        "/admin": b'<html><body>SECRET</body></html>',
    })
    srv = _make_server(site)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    rules = (ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{port}/app", True),)
    svc, conn, settings, pol = _service(tmp_path, rules=rules, config=_config())
    summary = svc.create_research(CreateResearch.from_input(
        target=f"http://127.0.0.1:{port}/app/", objective="o", scope="127.0.0.1"))
    sid = summary.session_id
    svc.start_research(StartResearch(session_id=sid))
    svc._worker.wait(60)
    srv.shutdown(); srv.server_close()
    fetched = {r.split("#")[0] for r in site.requests}
    assert "/admin" not in fetched                     # authorization denied it
    # yet the substrate DID rank it with the full discovery priority
    admin = f"http://127.0.0.1:{port}/admin"
    q = DiscoveryQueue(conn, sid)
    assert q.has(admin)                                # discovered / queued
    conn.close()


# ===================== K: emergency stop ====================================

def test_K_emergency_stop_blocks_execution_whatever_the_priority(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site,
                                                 config=_config(max_iterations=2))
    before = len(site.requests)
    SessionMachine.load(conn, settings, sid).emergency_stop(reason="test")
    # re-drive the loop against a DOWN server: no execution may occur.
    spy = _SpyTransport()
    _m, _rs, loop = _manual_loop(conn, settings, sid, pol, _config(), transport=spy)
    report = loop.run(None)
    assert report.stop_reason is LoopStop.EMERGENCY_STOP
    assert report.iterations == ()
    assert spy.calls == 0 and len(site.requests) == before
    conn.close()


# ===================== O: stop starts no new experiment =====================

def test_O_stopped_session_starts_no_new_experiment(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site,
                                                 config=_config(max_iterations=2))
    machine = SessionMachine.load(conn, settings, sid)
    machine.stop()                                     # RUNNING -> STOPPED
    spy = _SpyTransport()
    _m, _rs, loop = _manual_loop(conn, settings, sid, pol, _config(), transport=spy)
    report = loop.run(None)
    assert report.stop_reason is LoopStop.OPERATIONAL_STATE
    assert report.iterations == () and spy.calls == 0
    conn.close()


# ===================== M: pause preserves state =============================

def test_M_pause_preserves_state_and_a_reproducible_decision(tmp_path):
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site,
                                                 config=_config(max_iterations=2))
    machine = SessionMachine.load(conn, settings, sid)
    rs = ResearchSession.load(conn, machine)
    before = {c.url: c.status for c in DiscoveryQueue(conn, sid).all()}
    substate_before = rs.substate.value
    rs.pause(actor=Actor.HUMAN)                        # RUNNING -> PAUSED (snapshot)
    assert machine.state.value == "PAUSED"
    # State survives the pause: the queue and the research substate are intact.
    assert {c.url: c.status for c in DiscoveryQueue(conn, sid).all()} == before
    assert rs.substate.value == substate_before
    # And the substrate's decision over the paused state is reproducible.
    sched = ResearchScheduler(conn, sid)
    d1 = tuple(c.hypothesis_id for c in sched.candidates())
    d2 = tuple(c.hypothesis_id for c in sched.candidates())
    assert d1 == d2
    conn.close()


# ===================== N: resume continues, re-runs nothing =================

def test_N_resume_reruns_no_completed_experiment(tmp_path):
    """A fully-crawled session, resumed in-process (RUNNING again), re-selects
    candidates but the idempotency gate issues no new fetch -- priority is not
    permission to re-run."""
    site = _Site(dict(_MULTI))
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site)   # full crawl
    machine = SessionMachine.load(conn, settings, sid)
    assert machine.state.value == "RUNNING"
    spy = _SpyTransport()
    _m, _rs, loop = _manual_loop(conn, settings, sid, pol, _config(), transport=spy)
    loop.run(None)                                    # resume the same session
    assert spy.calls == 0                             # nothing re-fetched
    conn.close()


# ===================== P: budget authority ==================================

def test_P_budget_exhaustion_stops_execution(tmp_path):
    site = _Site(dict(_MULTI))
    # tiny call budget: the substrate keeps ranking, but the budget gate stops
    # execution well before the crawl is complete.
    svc, conn, settings, pol, sid, port = _crawl(tmp_path, site, budget_call_limit=2)
    fetched = {r.split("#")[0] for r in site.requests}
    assert 1 <= len(fetched) < 5                        # budget stopped it early
    conn.close()


# ===================== spy transport ========================================

class _SpyTransport(LoopbackHttpTransport):
    def __init__(self):
        super().__init__()
        self.calls = 0
        self.urls: list[str] = []

    def observe(self, req, limits):
        self.calls += 1
        self.urls.append(getattr(req, "url", ""))
        return super().observe(req, limits)


# ===================== 22: dependency / security static scan ================

def test_22_substrate_has_no_network_or_llm_dependency():
    tree = ast.parse((_ENGINE / "research" / "decision.py").read_text())
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    for banned in ("requests", "httpx", "aiohttp", "subprocess", "selenium",
                   "playwright", "pycurl", "socket", "urllib", "http",
                   "openai", "anthropic", "ollama"):
        assert banned not in imported, banned


def test_22_substrate_reads_no_credentials_and_runs_nothing():
    # The substrate reads persisted state (SELECT only) and never writes, spawns
    # or evaluates. It holds no credential, no secret and no command. Scanned on
    # CODE only, so the module's own documentation of these refusals is ignored.
    code = _code_only(_ENGINE / "research" / "decision.py")
    for banned in ("password", "secret", "token", "cookie", "credential",
                   "authorization:", "subprocess", "os.system", "eval(",
                   "exec(", "commit(", "insert ", "update ", "delete "):
        assert banned not in code, banned
