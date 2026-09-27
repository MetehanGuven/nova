"""Step 12 -- web discovery through the REAL ResearchWorker production path.

Proves the Step 11 capability runs from the actual runtime wiring, not an
injected test executor:

    ResearchWorker.start(spec) -> background thread -> ResearchLoop
      -> orchestrator -> build_executor(LAB, web_discovery=True)
      -> HttpObserverExecutor -> HTTP GET (127.0.0.1) -> WebArtifactStore
      -> web_discovery -> graph -> Observation -> Evidence -> Critic

Deterministic and offline: every fetch targets a 127.0.0.1 server started
inside the test. No public internet, no LLM, no Kali, no credentials.
"""
import ast
import http.server
import pathlib
import threading
import time
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.persistence import db
from bugbounty_ai.research.artifact import KIND_DISCOVERY, KIND_RESPONSE, WebArtifactStore
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.graph import EdgeKind, NodeKind, ResearchGraph
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.http_observer import HttpTransport, LoopbackHttpTransport
from bugbounty_ai.app.worker import (
    ResearchWorker, SessionNotStartableError, WorkerBusyError)

_ENGINE = pathlib.Path(__file__).resolve().parent.parent

_HTML = (b'<html><head><script src="/static/app.js"></script>'
         b'<link rel="stylesheet" href="/style.css"></head><body>'
         b'<a href="/login">Login</a><a href="/api/user">User API</a>'
         b'<a href="https://ext.example.com/x">External</a>'
         b'<form action="/submit" method="post"><input name="username">'
         b'<input name="password" type="password">'
         b'<button type="submit">Submit</button></form></body></html>')

_captured_headers: list[dict] = []
_gate = threading.Event()          # lets a test hold a request open (single-session)


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def do_GET(self):          # noqa: N802
        _captured_headers.append(dict(self.headers))
        if self.path == "/binary":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(b"\x00\x01\x02\x03" * 256)
            return
        if self.path == "/big":
            body = b"<a href=/x>" + b"A" * 200000
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/hold":
            _gate.wait(10)      # block until the test releases it
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_HTML)))
        self.end_headers()
        self.wfile.write(_HTML)


@pytest.fixture()
def server():
    _captured_headers.clear()
    _gate.clear()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    _gate.set()
    srv.shutdown()
    srv.server_close()


def _M(v):
    return MetricValue.ok(v)


_NORMAL = HostSnapshot(memory_pressure=_M(0.2), free_memory_gb=_M(6.0),
                       total_memory_gb=_M(16.0), swap_used_gb=_M(0.0),
                       cpu_load_ratio=_M(0.3), thermal_pressure=_M(0.1))


class _SpyTransport(HttpTransport):
    """Wraps the real loopback transport and counts every fetch."""
    def __init__(self):
        self.urls: list[str] = []
        self._inner = LoopbackHttpTransport()
        self._lock = threading.Lock()

    def observe(self, request, limits):
        with self._lock:
            self.urls.append(request.url)
        return self._inner.observe(request, limits)


def _policy(host="127.0.0.1"):
    return ProgramPolicy(program="lab:local", policy_version="p1", scope_version="s1",
                         authorization_source="lab:local",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec(host, port, *, path="/"):
    return TargetSpec(program="lab:local", host=host, application="web",
                      endpoints=(EndpointSpec(path=path, method="GET", scheme="http",
                                 port=port, parameters=(ParameterSpec(name="q"),),
                                 behaviors=("authorization",)),))


def _make_worker(tmp_path, *, policy, transport=None, web_discovery=True,
                 max_iterations=4):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    worker = ResearchWorker(
        settings, policy=policy,
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)),
        loop_config=LoopConfig(max_iterations=max_iterations,
                               vuln_classes=("PUBLIC_RESOURCE",)),
        web_discovery=web_discovery, transport=transport)
    return worker, settings, path


def _create_session(settings, policy, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    conn = db.connect(settings.db_path)
    machine = SessionMachine.create(conn, settings, sid, program="lab:local")
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="step12")
    BudgetStore(settings.db_path).set_limit(
        BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    conn.close()
    return sid


def _run(worker, sid, spec, timeout=30):
    worker.start(sid, spec)
    return worker.wait(timeout)


# ===================== A-G: the real worker E2E =============================

def test_A_B_C_D_E_F_G_full_worker_chain(tmp_path, server):
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol)
    sid = _create_session(settings, pol)
    status = _run(worker, sid, _spec("127.0.0.1", server))
    assert status.executed == 1                                  # A: real execution

    conn = db.connect(path)
    store = WebArtifactStore(conn, sid)
    arts = {a.kind: a for a in store.all()}

    # C: response artifact
    resp = arts[KIND_RESPONSE]
    assert resp.status == 200
    assert resp.content_type.startswith("text/html")
    assert resp.body and "<a href" in resp.body

    # D: discovery artifact
    disc = arts[KIND_DISCOVERY]
    counts = disc.summary["counts"]
    assert counts["links"] == 3 and counts["scripts"] == 1
    assert counts["stylesheets"] == 1 and counts["forms"] == 1
    assert counts["endpoint_candidates"] >= 3

    # E + F: graph linkage and endpoint extraction
    g = ResearchGraph(conn, sid)
    artifact_nodes = g.nodes(NodeKind.ARTIFACT)
    assert artifact_nodes
    discovered = {n.attrs["url"] for n in g.nodes(NodeKind.ENDPOINT)
                  if n.attrs.get("discovered")}
    assert f"http://127.0.0.1:{server}/login" in discovered
    assert f"http://127.0.0.1:{server}/api/user" in discovered
    assert f"http://127.0.0.1:{server}/submit" in discovered
    # ENDPOINT -DERIVED_FROM-> ARTIFACT edge exists (Step 11 semantics preserved)
    ep = next(n for n in g.nodes(NodeKind.ENDPOINT) if n.attrs.get("discovered"))
    assert g.neighbors(ep.node_id, EdgeKind.DERIVED_FROM, direction="out")

    # G: Observation -> Evidence -> Critic chain preserved
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    assert rs.observations().all()[0].outcome == "access_differs"
    assert len(rs.evidence().all()) == 1
    conn.close()


# ===================== H: scope violation blocks fetch ======================

def test_H_out_of_scope_host_blocks_fetch(tmp_path, server):
    # Policy authorises 127.0.0.1; the spec targets a DIFFERENT host.
    pol = _policy(host="127.0.0.1")
    spy = _SpyTransport()
    worker, settings, path = _make_worker(tmp_path, policy=pol, transport=spy)
    sid = _create_session(settings, pol)
    status = _run(worker, sid, _spec("10.0.0.5", server))   # not in scope
    assert status.executed == 0
    assert spy.urls == []                                   # no HTTP request at all
    conn = db.connect(path)
    assert WebArtifactStore(conn, sid).all() == []          # no artifacts
    conn.close()


# ===================== I: emergency stop blocks fetch =======================

def test_I_emergency_stop_blocks_fetch(tmp_path, server):
    pol = _policy()
    spy = _SpyTransport()
    worker, settings, path = _make_worker(tmp_path, policy=pol, transport=spy)
    sid = _create_session(settings, pol)
    # Engage the out-of-band kill switch before starting.
    conn = db.connect(path)
    SessionMachine.load(conn, settings, sid).emergency_stop()
    conn.close()
    with pytest.raises(SessionNotStartableError):
        worker.start(sid, _spec("127.0.0.1", server))
    assert spy.urls == []
    conn = db.connect(path)
    assert WebArtifactStore(conn, sid).all() == []
    conn.close()


# ===================== J: cross-origin discovered, not fetched ==============

def test_J_cross_origin_is_discovered_but_not_fetched(tmp_path, server):
    pol = _policy()
    spy = _SpyTransport()
    worker, settings, path = _make_worker(tmp_path, policy=pol, transport=spy)
    sid = _create_session(settings, pol)
    _run(worker, sid, _spec("127.0.0.1", server))
    # Exactly one fetch: the authorised target. The cross-origin link is not hit.
    assert spy.urls == [f"http://127.0.0.1:{server}/"]
    conn = db.connect(path)
    g = ResearchGraph(conn, sid)
    urls = {n.attrs["url"] for n in g.nodes(NodeKind.ENDPOINT) if n.attrs.get("discovered")}
    assert "https://ext.example.com/x" in urls               # discovered as a node
    # ...but no response artifact was created for it.
    assert all(a.source_url.startswith(f"http://127.0.0.1:{server}")
               for a in WebArtifactStore(conn, sid).all())
    conn.close()


# ===================== K: no credential headers =============================

def test_K_no_credential_headers_are_sent(tmp_path, server):
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol)
    sid = _create_session(settings, pol)
    _run(worker, sid, _spec("127.0.0.1", server))
    assert _captured_headers
    for headers in _captured_headers:
        lower = {k.lower() for k in headers}
        assert "authorization" not in lower and "cookie" not in lower


# ===================== L: bounded response body =============================

def test_L_response_body_is_bounded(tmp_path, server):
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol)
    sid = _create_session(settings, pol)
    _run(worker, sid, _spec("127.0.0.1", server, path="/big"))
    conn = db.connect(path)
    resp = [a for a in WebArtifactStore(conn, sid).all() if a.kind == KIND_RESPONSE][0]
    assert resp.truncated is True
    assert len(resp.body) <= 64 * 1024        # default cap; never the full 200 KB
    conn.close()


# ===================== M: binary is not parsed ==============================

def test_M_binary_response_is_not_parsed(tmp_path, server):
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol)
    sid = _create_session(settings, pol)
    _run(worker, sid, _spec("127.0.0.1", server, path="/binary"))
    conn = db.connect(path)
    arts = WebArtifactStore(conn, sid).all()
    resp = [a for a in arts if a.kind == KIND_RESPONSE][0]
    assert resp.body is None                                  # binary never decoded
    assert [a for a in arts if a.kind == KIND_DISCOVERY] == []  # parser not run
    conn.close()


# ===================== N + O: determinism & idempotency =====================

def test_N_O_repeated_run_is_idempotent(tmp_path, server):
    """A second research run over the same target adds no duplicate artifact or
    node, and issues no second fetch for an already-executed experiment."""
    pol = _policy()
    spy = _SpyTransport()
    worker, settings, path = _make_worker(tmp_path, policy=pol, transport=spy)
    sid = _create_session(settings, pol)
    _run(worker, sid, _spec("127.0.0.1", server))
    conn = db.connect(path)
    first_artifacts = len(WebArtifactStore(conn, sid).all())
    first_nodes = len(ResearchGraph(conn, sid).nodes(NodeKind.ENDPOINT))
    conn.close()
    fetches_after_first = len(spy.urls)

    # The session is no longer CREATED, so start it through the loop again by
    # re-driving the worker's own loop path on a fresh connection would bypass
    # the lifecycle; instead assert the durable idempotency: re-running the loop
    # for the same session produces the same rows. We reuse the worker's build.
    from bugbounty_ai.research.runner import ExperimentRunner
    from bugbounty_ai.research.loop import ResearchLoop
    from bugbounty_ai.scope.guard import ScopeGuard
    from bugbounty_ai.tools.execution_backend import ExecutionBackend, build_executor
    from bugbounty_ai.tools.http_observer import default_http_observer_registry
    conn = db.connect(path)
    machine = SessionMachine.load(conn, settings, sid)
    rs = ResearchSession.load(conn, machine)
    ex = build_executor(ExecutionBackend.LAB, conn=conn, session_id=sid,
                        web_discovery=True, transport=spy)
    runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine,
        scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
        budget_store=BudgetStore(settings.db_path), resource_governor=worker._resource_governor,
        executor=ex)
    loop = ResearchLoop(rs, runner, pol, config=LoopConfig(max_iterations=4,
                        vuln_classes=("PUBLIC_RESOURCE",)),
                        registry=default_http_observer_registry())
    loop.run(_spec("127.0.0.1", server))
    assert len(WebArtifactStore(conn, sid).all()) == first_artifacts   # no dup artifacts
    assert len(ResearchGraph(conn, sid).nodes(NodeKind.ENDPOINT)) == first_nodes
    assert len(spy.urls) == fetches_after_first                        # no second fetch
    conn.close()


# ===================== P + Q: single active session preserved ===============

def test_P_Q_single_active_session_is_preserved(tmp_path, server):
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol, max_iterations=2)
    sid_a = _create_session(settings, pol)
    sid_b = _create_session(settings, pol)
    # Session A holds a request open (server /hold blocks on the gate), so A is
    # still running when B tries to start.
    worker.start(sid_a, _spec("127.0.0.1", server, path="/hold"))
    try:
        deadline = time.time() + 5
        while not worker.is_running(sid_a) and time.time() < deadline:
            time.sleep(0.02)
        with pytest.raises(WorkerBusyError):
            worker.start(sid_b, _spec("127.0.0.1", server))
    finally:
        _gate.set()                       # release A
    worker.wait(30)
    # After A reaches a terminal state, B may start.
    status_b = _run(worker, sid_b, _spec("127.0.0.1", server))
    assert status_b.session_id == sid_b


# ===================== R: audit is bounded and secret-free ==================

def test_R_audit_events_are_bounded_and_redacted(tmp_path, server):
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol)
    sid = _create_session(settings, pol)
    _run(worker, sid, _spec("127.0.0.1", server))
    conn = db.connect(path)
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    for event in rs.audit.events(sid):
        blob = str(event.details).lower()
        assert "authorization" not in blob and "cookie" not in blob
        assert "<html" not in blob and "<a href" not in blob   # no raw body
        assert len(str(event.details)) < 4000                  # bounded
    # the discovery event carries counts, never a body
    discovered = [e for e in rs.audit.events(sid) if e.action == "artifact.discovered"]
    assert discovered and "counts" in discovered[0].details
    conn.close()


# ===================== S: Step 10/9 behaviour preserved =====================

def test_S_default_worker_has_no_web_discovery(tmp_path):
    """Opt-in: a worker built without the flag never wires the HTTP observer,
    so all prior behaviour is unchanged."""
    pol = _policy()
    worker, settings, path = _make_worker(tmp_path, policy=pol, web_discovery=False)
    assert worker._web_discovery is False


def test_build_executor_default_is_still_the_controlled_lab_executor():
    from bugbounty_ai.tools.execution_backend import build_executor, ExecutionBackend
    from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
    conn = db.connect(":memory:")
    ex = build_executor(ExecutionBackend.LAB, conn=conn, session_id="s")
    assert isinstance(ex, LabControlledToolExecutor)          # default unchanged
    conn.close()


def test_observe_response_metadata_is_unchanged():
    """The tool's risk/approval/read-only contract is preserved (Step 9)."""
    from bugbounty_ai.tools.http_observer import http_observer_definition
    from bugbounty_ai.research.experiment import ActionRisk
    tool = http_observer_definition()
    assert tool.effective_risk is ActionRisk.LOW
    assert tool.requires_human_approval is False
    assert tool.read_only is True


# ===================== security regression (source scan) ====================

def test_no_new_http_client_dependency_was_added():
    """Still only the typed stdlib transport -- no requests/httpx/aiohttp/curl."""
    for rel in ("app/worker.py", "app/service.py", "app/desktop_backend.py",
                "tools/execution_backend.py"):
        tree = ast.parse((_ENGINE / rel).read_text())
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for banned in ("requests", "httpx", "aiohttp", "subprocess", "pycurl"):
            assert banned not in imported, (rel, banned)
