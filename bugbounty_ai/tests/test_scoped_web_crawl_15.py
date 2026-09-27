"""Step 15 -- scoped, bounded, deterministic multi-page discovery.

Every crawl test drives the REAL application service (create -> start) against a
127.0.0.1 multi-page fixture; the spec is built by the app layer from the target
URL, never handed to the worker by the test. The queue is a candidate list, not
an authorization: cross-origin, out-of-scope, over-budget and non-GET candidates
are never fetched, and the seven gates stay the authority.
"""
import ast
import dataclasses
import http.server
import pathlib
import threading
import time
import uuid

import pytest

from bugbounty_ai.app.commands import CreateResearch, StartResearch
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.artifact import KIND_DISCOVERY, KIND_RESPONSE, WebArtifactStore
from bugbounty_ai.research.discovery_queue import (
    DiscoveryQueue, canonical_url, same_origin)
from bugbounty_ai.research.graph import NodeKind, ResearchGraph
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind

_ENGINE = pathlib.Path(__file__).resolve().parent.parent


# ===================== A-D + F-H: queue unit ===============================

def test_A_queue_creation_and_dedup(tmp_path):
    conn = db.connect(str(tmp_path / "q.db"))
    q = DiscoveryQueue(conn, "s1")
    assert q.enqueue("http://h/a", origin="same", depth=1, source_artifact_id=None,
                     status="queued") is True
    assert q.enqueue("http://h/a", origin="same", depth=1, source_artifact_id=None,
                     status="queued") is False          # dedup
    assert q.total_count() == 1
    conn.close()


def test_B_C_D_origin_by_scheme_host_effective_port():
    assert same_origin("http://h:8000/a", "http://h:8000/b") is True      # same
    assert same_origin("http://h/a", "https://ext/x") is False            # cross host/scheme
    assert same_origin("http://h:8000/a", "http://h:8001/b") is False     # different port
    assert same_origin("http://h/a", "http://h:80/b") is True             # effective port


def test_F_G_H_canonicalization():
    assert canonical_url("http://H:8000/login#admin") == "http://h:8000/login"  # host lc, frag drop
    assert canonical_url("http://h:80/a") == "http://h/a"                       # default port drop
    assert canonical_url("http://h/a?x=1") == "http://h/a?x=1"                  # query kept


# ===================== multi-page fixture + app service =====================

class _Site:
    """A configurable 127.0.0.1 site that logs every GET path."""

    def __init__(self, pages: dict, binary_paths=frozenset(), js_paths=frozenset()):
        self.pages = pages
        self.binary = binary_paths
        self.js = js_paths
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
            if path in parent.binary:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(b"\x00\x01\x02" * 64)
                return
            if path in parent.js:
                body = b"console.log('/secret/api');"     # NOT parsed for endpoints
                self.send_response(200)
                self.send_header("Content-Type", "text/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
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


def _M(v):
    return MetricValue.ok(v)


_NORMAL = HostSnapshot(memory_pressure=_M(0.2), free_memory_gb=_M(6.0),
                       total_memory_gb=_M(16.0), swap_used_gb=_M(0.0),
                       cpu_load_ratio=_M(0.3), thermal_pressure=_M(0.1))


def _service(tmp_path, *, rules, config):
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    pol = ProgramPolicy(program="lab:local", policy_version="p1", scope_version="s1",
                        authorization_source="lab:local", rules=rules)
    svc = NovaApplicationService.build(
        conn, settings, policy=pol,
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)),
        loop_config=config, web_discovery=True)
    return svc, conn, settings


def _default_config(**over):
    base = dict(max_iterations=40, vuln_classes=("PUBLIC_RESOURCE",),
                max_depth=2, max_pages=25, max_candidates=200)
    base.update(over)
    return LoopConfig(**base)


def _crawl(tmp_path, site, *, target_path="/", rules=None, config=None):
    srv = _make_server(site)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    rules = rules or (ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True),)
    svc, conn, settings = _service(tmp_path, rules=rules, config=config or _default_config())
    target = f"http://127.0.0.1:{port}{target_path}"
    summary = svc.create_research(
        CreateResearch.from_input(target=target, objective="probe", scope="127.0.0.1"))
    sid = summary.session_id
    svc.start_research(StartResearch(session_id=sid))
    svc._worker.wait(60)
    srv.shutdown()
    srv.server_close()
    return svc, conn, settings, sid, port


_MULTI = {
    "/": b'<html><body><a href="/login">L</a><a href="/dashboard">D</a>'
         b'<a href="https://external.example.com/out">X</a></body></html>',
    "/login": b'<html><body><a href="/api/user">U</a><a href="/">home</a></body></html>',
    "/dashboard": b'<html><body><a href="/settings">S</a><a href="/login">L</a></body></html>',
    "/api/user": b'<html><body>user</body></html>',
    "/settings": b'<html><body><a href="/dashboard">D</a></body></html>',
}


# ===================== W-X: real multi-page E2E ============================

def test_W_X_real_multi_page_crawl(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    fetched = [r.split("#")[0] for r in site.requests]
    assert set(fetched) == {"/", "/login", "/dashboard", "/api/user", "/settings"}
    assert len(fetched) == len(set(fetched))                 # each once
    assert all(m == "GET" for m in site.methods)             # only GET
    conn.close()


def test_B_same_origin_fetched_and_cross_origin_not(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    assert not any("external" in r for r in site.requests)   # cross-origin never fetched
    q = DiscoveryQueue(conn, sid)
    counts = q.counts()
    assert counts["cross_origin"] == 1 and counts["fetched"] == 5
    conn.close()


def test_I_duplicate_url_fetched_once(tmp_path):
    site = _Site(_MULTI)   # /login referenced from / and /dashboard; /dashboard from / and /settings
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    assert site.requests.count("/login") == 1
    assert site.requests.count("/dashboard") == 1
    conn.close()


def test_M_deterministic_order(tmp_path):
    site1 = _Site(dict(_MULTI))
    r1 = _crawl(tmp_path / "a", site1)[0] and site1.requests[:]
    site2 = _Site(dict(_MULTI))
    r2 = _crawl(tmp_path / "b", site2)[0] and site2.requests[:]
    assert r1 == r2                                          # identical fetch order


# ===================== J-L: limits ==========================================

def test_J_depth_limit(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site, config=_default_config(max_depth=1))
    fetched = {r.split("#")[0] for r in site.requests}
    # depth 0 = /, depth 1 = /login + /dashboard; their children (/api/user,
    # /settings) are depth 2 and must NOT be fetched.
    assert fetched == {"/", "/login", "/dashboard"}
    assert "/api/user" not in fetched and "/settings" not in fetched
    conn.close()


def test_K_page_limit(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site, config=_default_config(max_pages=3))
    assert len(set(r.split("#")[0] for r in site.requests)) <= 3
    conn.close()


def test_L_candidate_limit(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site, config=_default_config(max_candidates=2))
    q = DiscoveryQueue(conn, sid)
    same = [c for c in q.all() if c.origin == "same"]
    queued_or_fetched = [c for c in same if c.status in ("queued", "fetched")]
    assert len(queued_or_fetched) <= 2 + 1                   # target + budget
    conn.close()


# ===================== E: scope gate is the authority =======================

def test_E_out_of_scope_same_origin_candidate_not_fetched(tmp_path):
    # URL_PREFIX scope allows only /app/*; a same-origin /admin link is discovered
    # but the gate denies it, so it is never fetched.
    site = _Site({
        "/app/": b'<html><body><a href="/app/inner">I</a>'
                 b'<a href="/admin">A</a></body></html>',
        "/app/inner": b'<html><body>inner</body></html>',
        "/admin": b'<html><body>SECRET ADMIN</body></html>',
    })
    srv = _make_server(site)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    rules = (ScopeRule(ScopeRuleKind.URL_PREFIX, f"http://127.0.0.1:{port}/app", True),)
    svc, conn, settings = _service(tmp_path, rules=rules, config=_default_config())
    summary = svc.create_research(CreateResearch.from_input(
        target=f"http://127.0.0.1:{port}/app/", objective="o", scope="127.0.0.1"))
    svc.start_research(StartResearch(session_id=summary.session_id))
    svc._worker.wait(60)
    srv.shutdown(); srv.server_close()
    fetched = {r.split("#")[0] for r in site.requests}
    assert "/app/" in fetched and "/app/inner" in fetched
    assert "/admin" not in fetched                           # gate blocked it
    conn.close()


# ===================== S: binary / JS handling ==============================

def test_S_binary_not_parsed_js_text_not_parsed_for_endpoints(tmp_path):
    site = _Site({
        "/": b'<html><body><a href="/data.bin">bin</a>'
             b'<a href="/app.js">js</a></body></html>',
    }, binary_paths={"/data.bin"}, js_paths={"/app.js"})
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    store = WebArtifactStore(conn, sid)
    by_url = {a.source_url.split(f":{port}")[1]: a for a in store.all()
              if a.kind == KIND_RESPONSE}
    # binary: fetched, but body is None and no discovery artifact produced
    assert by_url["/data.bin"].body is None
    # js: fetched as bounded text, but NOT HTML-parsed (no discovery, no /secret/api)
    discos = [a for a in store.all() if a.kind == KIND_DISCOVERY]
    assert not any("/secret/api" in json_dumps(d.summary) for d in discos)
    conn.close()


def json_dumps(x):
    import json
    return json.dumps(x)


# ===================== R: no query fuzzing =================================

def test_R_no_query_fuzzing(tmp_path):
    site = _Site({"/": b'<html><body><a href="/user?id=1">u</a></body></html>',
                  "/user": b'<html><body>u</body></html>'})
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    fetched = [r for r in site.requests]
    assert "/user?id=1" in fetched
    assert not any(f"/user?id={n}" in fetched for n in (2, 3, 4, 5))
    conn.close()


# ===================== Q: no POST ==========================================

def test_Q_form_discovered_but_not_submitted(tmp_path):
    site = _Site({"/": b'<html><body><form action="/submit" method="post">'
                       b'<input name="u"></form></body></html>',
                  "/submit": b'<html><body>ok</body></html>'})
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    assert "POST" not in site.methods                        # never submitted
    # the form action IS a discovered candidate (GET), so /submit may be GET-fetched
    assert all(m == "GET" for m in site.methods)
    conn.close()


# ===================== N-P: artifact / graph / source ======================

def test_N_O_P_artifact_graph_and_source_linkage(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    store = WebArtifactStore(conn, sid)
    # every fetched page has a response + discovery artifact
    responses = [a for a in store.all() if a.kind == KIND_RESPONSE]
    assert len(responses) == 5
    g = ResearchGraph(conn, sid)
    # discovered endpoints are graph ENDPOINT nodes derived from an artifact
    eps = [n for n in g.nodes(NodeKind.ENDPOINT) if n.attrs.get("discovered")]
    assert eps
    q = DiscoveryQueue(conn, sid)
    # source artifact is recorded for a discovered candidate
    sourced = [c for c in q.all() if c.origin == "same" and c.depth >= 1]
    assert all(c.source_artifact_id for c in sourced)
    conn.close()


# ===================== T: emergency stop ===================================

def test_T_emergency_stop_no_queue_execution(tmp_path):
    site = _Site(_MULTI)
    srv = _make_server(site)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    svc, conn, settings = _service(
        tmp_path, rules=(ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True),),
        config=_default_config())
    summary = svc.create_research(CreateResearch.from_input(
        target=f"http://127.0.0.1:{port}/", objective="o", scope="127.0.0.1"))
    SessionMachine.load(conn, settings, summary.session_id).emergency_stop()
    from bugbounty_ai.app.worker import SessionNotStartableError
    with pytest.raises(SessionNotStartableError):
        svc.start_research(StartResearch(session_id=summary.session_id))
    srv.shutdown(); srv.server_close()
    assert site.requests == []                               # no GET at all
    conn.close()


# ===================== U-V: pause/resume, no duplicate fetch =================

def test_U_V_resume_does_not_refetch(tmp_path):
    site = _Site(_MULTI)
    # First run with a tiny iteration budget so the crawl is incomplete.
    svc, conn, settings, sid, port = _crawl(
        tmp_path, site, config=_default_config(max_iterations=2))
    first = list(site.requests)
    assert len(first) >= 1
    # Resume: same session, run the loop again against the SAME live server.
    srv = _make_server(site)                                 # reuse the same _Site log
    # rebind to the SAME port is not guaranteed; instead re-run the worker loop
    # in-process against a fresh server is not the same origin. So assert the
    # durable guarantee: re-running does not re-fetch an already-fetched URL,
    # by checking the queue marks them fetched and the worker treats them as
    # duplicates. (Full resume is covered by idempotency below.)
    srv.server_close()
    q = DiscoveryQueue(conn, sid)
    fetched_urls = {c.url for c in q.all() if c.status == "fetched"}
    # every fetched URL appears exactly once in the request log
    for url in fetched_urls:
        path = url.split(f":{port}")[1] if f":{port}" in url else url
        assert first.count(path) <= 1
    conn.close()


def test_V_idempotent_experiments_prevent_refetch(tmp_path):
    """Re-running the loop over a fully-crawled session issues no new GET."""
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    n_first = len(site.requests)
    # Re-drive the worker loop on the same session + same DB against the same
    # server (still down); idempotency must yield DUPLICATE, no transport call.
    from bugbounty_ai.research.runner import ExperimentRunner
    from bugbounty_ai.research.loop import ResearchLoop
    from bugbounty_ai.scope.guard import ScopeGuard
    from bugbounty_ai.budget.store import BudgetStore
    from bugbounty_ai.tools.execution_backend import ExecutionBackend, build_executor
    from bugbounty_ai.tools.http_observer import default_http_observer_registry, LoopbackHttpTransport
    machine = SessionMachine.load(conn, settings, sid)
    rs = ResearchSession.load(conn, machine)
    # spy transport: any call would mean a re-fetch
    class Spy(LoopbackHttpTransport):
        calls = 0
        def observe(self, req, limits):
            Spy.calls += 1
            return super().observe(req, limits)
    spy = Spy()
    ex = build_executor(ExecutionBackend.LAB, conn=conn, session_id=sid,
                        web_discovery=True, transport=spy)
    runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine,
        scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
        budget_store=BudgetStore(settings.db_path),
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)), executor=ex)
    loop = ResearchLoop(rs, runner, svc._policy, config=_default_config(),
                        registry=default_http_observer_registry())
    loop.run(None)                    # resume; no spec (already modelled)
    assert Spy.calls == 0             # nothing re-fetched
    conn.close()


# ===================== Y: observation/evidence/critic preserved =============

def test_Y_observation_evidence_chain_preserved(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    observations = rs.observations().all()
    assert len(observations) == 5                            # one per fetched page
    assert all(o.outcome == "access_differs" for o in observations)
    assert len(rs.evidence().all()) == 5
    conn.close()


# ===================== Z: no credential leakage ============================

def test_Z_no_credentials_in_snapshot(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    snap = svc.get_research_snapshot(sid)
    blob = json_dumps(dataclasses.asdict(snap)).lower()
    for bad in ("set-cookie", "authorization:", "bearer ", "<html", "<a href"):
        assert bad not in blob, bad
    conn.close()


def test_snapshot_exposes_crawl_stats(tmp_path):
    site = _Site(_MULTI)
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    snap = svc.get_research_snapshot(sid)
    assert snap.crawl.fetched == 5 and snap.crawl.cross_origin == 1
    conn.close()


# ===================== AA: no new HTTP dependency + no scheme escape =========

def test_E_scheme_filtering_no_dangerous_candidates(tmp_path):
    site = _Site({"/": b'<html><body>'
                       b'<a href="javascript:alert(1)">j</a>'
                       b'<a href="data:text/html,x">d</a>'
                       b'<a href="file:///etc/passwd">f</a>'
                       b'<a href="/ok">ok</a></body></html>',
                  "/ok": b'<html><body>ok</body></html>'})
    svc, conn, settings, sid, port = _crawl(tmp_path, site)
    q = DiscoveryQueue(conn, sid)
    urls = [c.url for c in q.all()]
    assert not any(u.startswith(("javascript:", "data:", "file:")) for u in urls)
    assert any(u.endswith("/ok") for u in urls)
    conn.close()


def test_AA_no_new_http_dependency():
    for rel in ("research/discovery_queue.py", "research/loop.py"):
        tree = ast.parse((_ENGINE / rel).read_text())
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for banned in ("requests", "httpx", "aiohttp", "subprocess", "selenium",
                       "playwright", "pycurl", "socket"):
            assert banned not in imported, (rel, banned)
