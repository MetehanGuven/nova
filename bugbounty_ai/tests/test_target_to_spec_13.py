"""Step 13 -- user target URL becomes a real ResearchSpec through the app path.

Proves the missing link: a URL entered at CreateResearch is persisted, and
StartResearch turns it into a real TargetSpec/EndpointSpec that the REAL
ResearchWorker researches -- no test ever hands the worker a hand-built spec.

    CreateResearch(url) -> persisted target
      -> StartResearch -> parse_target -> TargetSpec/EndpointSpec
      -> ResearchWorker -> HttpObserver -> WebArtifact -> WebDiscovery -> graph
      -> Observation -> Evidence -> Critic

Offline: every fetch targets a 127.0.0.1 server started inside the test.
"""
import ast
import http.server
import pathlib
import threading
import uuid

import pytest

from bugbounty_ai.app.commands import (
    CommandValidationError, CreateResearch, ParsedTarget, StartResearch, parse_target)
from bugbounty_ai.app.service import ApplicationServiceError, NovaApplicationService
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.artifact import KIND_DISCOVERY, KIND_RESPONSE, WebArtifactStore
from bugbounty_ai.research.graph import NodeKind, ResearchGraph
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.http_observer import HttpTransport, LoopbackHttpTransport

_ENGINE = pathlib.Path(__file__).resolve().parent.parent


# ===================== A-F: URL parsing / preservation ======================

def test_A_target_url_is_parsed():
    pt = parse_target("http://127.0.0.1:49152/login")
    assert isinstance(pt, ParsedTarget)


def test_B_scheme_is_preserved():
    assert parse_target("http://127.0.0.1:49152/").scheme == "http"
    assert parse_target("https://lab.local/").scheme == "https"


def test_C_host_is_preserved():
    assert parse_target("http://127.0.0.1:49152/").host == "127.0.0.1"
    assert parse_target("https://Lab.Local/").host == "lab.local"     # lowercased


def test_D_port_is_preserved_and_never_lost():
    assert parse_target("http://127.0.0.1:49152/").port == 49152
    assert parse_target("localhost:8080").port == 8080
    assert parse_target("http://lab.local/").port is None            # default kept as None


def test_E_path_is_preserved():
    assert parse_target("http://127.0.0.1:49152/login").path == "/login"
    assert parse_target("http://127.0.0.1:49152/").path == "/"
    assert parse_target("http://127.0.0.1:49152").path == "/"        # empty -> "/"


def test_F_query_kept_fragment_dropped():
    assert parse_target("http://h/a?x=1&y=2").path == "/a?x=1&y=2"
    assert "#" not in parse_target("http://h/a#section").path
    assert parse_target("http://h/a#section").path == "/a"


# ===================== P-Q: schemes & malformed rejected ====================

@pytest.mark.parametrize("bad", [
    "javascript:alert(1)", "file:///tmp/test", "data:text/html,x",
    "ftp://127.0.0.1/", "mailto:a@b.c", "tel:+1", "vbscript:x", "blob:http://h/u",
    "gopher://h/", "ws://h/", "http://", "http:// h", "http://h:99999/",
    "a b", "", "   ",
])
def test_P_Q_unsupported_or_malformed_targets_are_rejected(bad):
    with pytest.raises(CommandValidationError):
        parse_target(bad)
    with pytest.raises(CommandValidationError):
        CreateResearch.from_input(target=bad, objective="o", scope="127.0.0.1")


def test_bare_host_and_host_port_are_accepted():
    assert parse_target("app.example.com").host == "app.example.com"
    assert parse_target("127.0.0.1:8080").port == 8080


# ===================== the local server + app-service harness ================

_HTML = (b'<!doctype html><html><head>'
         b'<script src="/static/app.js"></script>'
         b'<link rel="stylesheet" href="/style.css"></head><body>'
         b'<a href="/login">Login</a><a href="/api/user">User API</a>'
         b'<a href="https://ext.example.com/x">External</a>'
         b'<form action="/submit" method="post"><input name="username">'
         b'<input name="password" type="password">'
         b'<button type="submit">Submit</button></form></body></html>')

_requests: list[str] = []
_headers: list[dict] = []


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def do_GET(self):     # noqa: N802
        _requests.append(self.path)
        _headers.append(dict(self.headers))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_HTML)))
        self.end_headers()
        self.wfile.write(_HTML)


@pytest.fixture()
def server():
    _requests.clear()
    _headers.clear()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _M(v):
    return MetricValue.ok(v)


_NORMAL = HostSnapshot(memory_pressure=_M(0.2), free_memory_gb=_M(6.0),
                       total_memory_gb=_M(16.0), swap_used_gb=_M(0.0),
                       cpu_load_ratio=_M(0.3), thermal_pressure=_M(0.1))


class _SpyTransport(HttpTransport):
    def __init__(self):
        self.urls: list[str] = []
        self._inner = LoopbackHttpTransport()
        self._lock = threading.Lock()

    def observe(self, request, limits):
        with self._lock:
            self.urls.append(request.url)
        return self._inner.observe(request, limits)


def _service(tmp_path, *, scope_host="127.0.0.1", transport=None):
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    pol = ProgramPolicy(program="lab:local", policy_version="p1", scope_version="s1",
                        authorization_source="lab:local",
                        rules=(ScopeRule(ScopeRuleKind.DOMAIN, scope_host, True),))
    svc = NovaApplicationService.build(
        conn, settings, policy=pol,
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)),
        # Step 13 is target->spec->single fetch; max_depth=0 keeps it single-page
        # (multi-page crawl is exercised by Step 15).
        loop_config=LoopConfig(max_iterations=4, vuln_classes=("PUBLIC_RESOURCE",),
                               max_depth=0),
        web_discovery=True, transport=transport)
    return svc, conn, settings, path


def _create_and_start(svc, target, *, scope="127.0.0.1", objective="probe"):
    summary = svc.create_research(
        CreateResearch.from_input(target=target, objective=objective, scope=scope))
    svc.start_research(StartResearch(session_id=summary.session_id))
    svc._worker.wait(30)
    return summary.session_id


# ===================== G: CreateResearch persistence ========================

def test_G_create_persists_target_objective_backend(tmp_path):
    svc, conn, settings, path = _service(tmp_path)
    summary = svc.create_research(CreateResearch.from_input(
        target="http://127.0.0.1:8080/login", objective="my objective", scope="127.0.0.1"))
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, summary.session_id))
    assert rs.target == "http://127.0.0.1:8080/login"
    assert summary.objective_summary == "my objective"
    assert summary.backend == "lab"
    conn.close()


# ===================== H: StartResearch builds the real spec ================

def test_H_start_builds_a_real_spec_from_the_target(tmp_path, server):
    """The spec is derived by the application layer, not handed in by the test."""
    svc, conn, settings, path = _service(tmp_path)
    sid = _create_and_start(svc, f"http://127.0.0.1:{server}/")
    # The server actually received GET / -- proof the spec's scheme/host/port/path
    # all came from the target and reached the transport.
    assert _requests == ["/"]
    conn.close()


def test_spec_fields_match_the_target(tmp_path):
    """Assert the generated EndpointSpec directly (scheme/host/port/path)."""
    svc, conn, settings, path = _service(tmp_path)
    summary = svc.create_research(CreateResearch.from_input(
        target="http://127.0.0.1:54321/login", objective="o", scope="127.0.0.1"))
    spec = svc._spec_for_session(summary.session_id)
    (endpoint,) = spec.endpoints
    assert spec.host == "127.0.0.1"
    assert endpoint.scheme == "http"          # NOT upgraded to https
    assert endpoint.port == 54321
    assert endpoint.path == "/login"
    conn.close()


# ===================== I-O: real application E2E ============================

def test_I_J_K_L_M_N_O_full_application_e2e(tmp_path, server):
    svc, conn, settings, path = _service(tmp_path)
    sid = _create_and_start(svc, f"http://127.0.0.1:{server}/")

    # K: HTTP GET happened
    assert _requests == ["/"]

    # L + M: artifacts created
    store = WebArtifactStore(conn, sid)
    arts = {a.kind: a for a in store.all()}
    assert arts[KIND_RESPONSE].status == 200
    assert arts[KIND_RESPONSE].content_type.startswith("text/html")
    assert arts[KIND_RESPONSE].body
    counts = arts[KIND_DISCOVERY].summary["counts"]
    assert counts["links"] >= 2 and counts["scripts"] == 1
    assert counts["stylesheets"] == 1 and counts["forms"] == 1
    assert counts["endpoint_candidates"] >= 3

    # N: graph linkage
    g = ResearchGraph(conn, sid)
    assert g.nodes(NodeKind.ARTIFACT)
    discovered = {n.attrs["url"] for n in g.nodes(NodeKind.ENDPOINT) if n.attrs.get("discovered")}
    assert f"http://127.0.0.1:{server}/login" in discovered
    assert f"http://127.0.0.1:{server}/submit" in discovered

    # O: Observation -> Evidence -> Critic
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    assert rs.observations().all()[0].outcome == "access_differs"
    assert len(rs.evidence().all()) == 1
    conn.close()


# ===================== R: scope violation blocks fetch ======================

def test_R_scope_violation_blocks_fetch(tmp_path, server):
    # Policy authorises 127.0.0.1; the user targets a different host.
    spy = _SpyTransport()
    svc, conn, settings, path = _service(tmp_path, scope_host="127.0.0.1", transport=spy)
    sid = _create_and_start(svc, f"http://10.0.0.9:{server}/")
    assert spy.urls == []                      # no HTTP request at all
    assert WebArtifactStore(conn, sid).all() == []
    conn.close()


# ===================== S: emergency stop blocks fetch =======================

def test_S_emergency_stop_blocks_fetch(tmp_path, server):
    spy = _SpyTransport()
    svc, conn, settings, path = _service(tmp_path, transport=spy)
    summary = svc.create_research(CreateResearch.from_input(
        target=f"http://127.0.0.1:{server}/", objective="o", scope="127.0.0.1"))
    SessionMachine.load(conn, settings, summary.session_id).emergency_stop()
    from bugbounty_ai.app.worker import SessionNotStartableError
    with pytest.raises((SessionNotStartableError, ApplicationServiceError)):
        svc.start_research(StartResearch(session_id=summary.session_id))
    assert spy.urls == []
    assert WebArtifactStore(conn, summary.session_id).all() == []
    conn.close()


# ===================== missing target -> deterministic error ================

def test_start_without_a_target_is_a_deterministic_error(tmp_path):
    svc, conn, settings, path = _service(tmp_path)
    # Create a session directly with no target (older-style), then start.
    from bugbounty_ai.budget.limits import BudgetScope, LimitSet
    from bugbounty_ai.budget.store import BudgetStore
    sid = f"s-{uuid.uuid4().hex[:8]}"
    machine = SessionMachine.create(conn, settings, sid, program="lab:local")
    ResearchSession.create(conn, machine, svc._policy.authorization(),
                           objective="o", target=None)
    BudgetStore(path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=10))
    with pytest.raises(ApplicationServiceError):
        svc.start_research(StartResearch(session_id=sid))
    conn.close()


# ===================== J-cross-origin discovered not fetched ================

def test_cross_origin_discovered_but_not_fetched(tmp_path, server):
    spy = _SpyTransport()
    svc, conn, settings, path = _service(tmp_path, transport=spy)
    sid = _create_and_start(svc, f"http://127.0.0.1:{server}/")
    assert spy.urls == [f"http://127.0.0.1:{server}/"]      # only the target
    g = ResearchGraph(conn, sid)
    urls = {n.attrs["url"] for n in g.nodes(NodeKind.ENDPOINT) if n.attrs.get("discovered")}
    assert "https://ext.example.com/x" in urls              # discovered
    conn.close()


# ===================== U: no credential headers =============================

def test_U_no_credential_headers(tmp_path, server):
    svc, conn, settings, path = _service(tmp_path)
    _create_and_start(svc, f"http://127.0.0.1:{server}/")
    assert _headers
    for h in _headers:
        low = {k.lower() for k in h}
        assert "authorization" not in low and "cookie" not in low
    conn.close()


# ===================== HTTPS-mismatch guard ================================

def test_explicit_http_is_not_upgraded_to_https(tmp_path, server):
    """A local http:// server must not be probed over https."""
    svc, conn, settings, path = _service(tmp_path)
    spec = None
    summary = svc.create_research(CreateResearch.from_input(
        target=f"http://127.0.0.1:{server}/", objective="o", scope="127.0.0.1"))
    spec = svc._spec_for_session(summary.session_id)
    assert spec.endpoints[0].scheme == "http"
    conn.close()


# ===================== T: single active session preserved ===================

def test_T_single_active_session_preserved(tmp_path):
    """Building a spec from a target does not change the worker's
    single-active-session model (a structural check; runtime concurrency is
    covered by the worker's own suite)."""
    svc, conn, settings, path = _service(tmp_path)
    worker = svc._worker
    # The worker still coordinates with a single lock + one active slot.
    assert hasattr(worker, "_lock") and hasattr(worker, "_active_session_id")
    conn.close()


# ===================== V: no new HTTP dependency ===========================

def test_V_no_new_http_client_dependency():
    for rel in ("app/commands.py", "app/service.py", "app/worker.py",
                "research/session.py"):
        tree = ast.parse((_ENGINE / rel).read_text())
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for banned in ("requests", "httpx", "aiohttp", "subprocess", "pycurl"):
            assert banned not in imported, (rel, banned)
    # commands only uses urllib.parse (pure), never urllib.request
    ct = (_ENGINE / "app" / "commands.py").read_text()
    assert "urllib.request" not in ct
