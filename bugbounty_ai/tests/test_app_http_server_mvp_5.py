"""Desktop MVP step 5 -- loopback HTTP server.

Every test drives a REAL server on a real 127.0.0.1 ephemeral port over real
sockets (stdlib http.client), against the real engine. No VM, no credential, no
Kali, no frontend. Temp DB + temp control dir per test.
"""
import ast
import http.client
import json
import pathlib
import threading
import uuid

import pytest

from bugbounty_ai.app.activity import NovaActivityReader
from bugbounty_ai.app.http_server import NovaHttpServer, RequestApp
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.persistence import db
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.app.worker import ResearchWorker

_ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = "app.example.com"


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0),
                      total_memory_gb=M(16.0), swap_used_gb=M(0.0),
                      cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))


def _policy(host=HOST):
    return ProgramPolicy(program="lab:juice-shop", policy_version="p1",
                         scope_version="s1", authorization_source="lab:juice-shop",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


@pytest.fixture()
def server(tmp_path):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()                    # create schema once
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    policy = _policy()
    worker = ResearchWorker(settings, policy=policy,
                            resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL)),
                            backend=ExecutionBackend.LAB,
                            loop_config=LoopConfig(max_iterations=2))

    def app_factory() -> RequestApp:
        conn = db.connect(path)
        svc = NovaApplicationService(conn, settings, backend=ExecutionBackend.LAB,
                                     worker=worker, policy=policy)
        reader = NovaActivityReader(conn)
        return RequestApp(service=svc, activity=reader, _closer=conn.close)

    srv = NovaHttpServer(app_factory, port=0).start()
    yield srv, settings, worker
    srv.stop()


def _conn(srv):
    host, port = srv.address
    return http.client.HTTPConnection(host, port, timeout=15)


def _req(srv, method, path, *, token="__use__", body=None, origin="__default__",
         content_type="application/json"):
    c = _conn(srv)
    headers = {}
    if token == "__use__":
        headers["Authorization"] = f"Bearer {srv.token}"
    elif token is not None:
        headers["Authorization"] = token
    if origin == "__default__":
        headers["Origin"] = f"http://127.0.0.1:{srv.address[1]}"
    elif origin is not None:
        headers["Origin"] = origin
    payload = None
    if body is not None:
        payload = body if isinstance(body, (bytes, str)) else json.dumps(body)
        if isinstance(payload, str):
            payload = payload.encode()
        if content_type is not None:
            headers["Content-Type"] = content_type
    c.request(method, path, body=payload, headers=headers)
    resp = c.getresponse()
    raw = resp.read()
    c.close()
    data = json.loads(raw) if raw else {}
    return resp.status, data


def _create(srv, backend="lab"):
    status, data = _req(srv, "POST", "/api/research",
                        body={"target": HOST, "objective": "find BOLA",
                              "scope": HOST, "backend": backend})
    assert status == 201, data
    return data["session_id"]


# ===================== binding =============================================

def test_server_binds_loopback_only(server):
    srv, settings, worker = server
    host, port = srv.address
    assert host == "127.0.0.1" and port > 0


def test_refuses_non_loopback_host(tmp_path):
    with pytest.raises(ValueError):
        NovaHttpServer(lambda: None, host="0.0.0.0", port=0)


def test_start_stop_leaves_no_thread(server):
    srv, settings, worker = server
    assert any(t.name == "nova-http" for t in threading.enumerate())
    # (stop is exercised by the fixture teardown; see the dedicated test below)


def test_independent_server_instances(tmp_path):
    def make():
        path = str(tmp_path / f"{uuid.uuid4().hex}.db")
        db.connect(path).close()
        settings = Settings(db_path=path, control_dir=str(tmp_path / uuid.uuid4().hex))

        def factory():
            conn = db.connect(path)
            svc = NovaApplicationService(conn, settings, policy=_policy(),
                                         worker=None)
            return RequestApp(svc, NovaActivityReader(conn), conn.close)
        return NovaHttpServer(factory, port=0).start()
    a, b = make(), make()
    try:
        assert a.address[1] != b.address[1]
        assert a.token != b.token
    finally:
        a.stop(); b.stop()


def test_stop_joins_the_http_thread(tmp_path):
    path = str(tmp_path / "bb.db"); db.connect(path).close()
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))

    def factory():
        conn = db.connect(path)
        return RequestApp(NovaApplicationService(conn, settings, policy=_policy()),
                          NovaActivityReader(conn), conn.close)
    srv = NovaHttpServer(factory, port=0).start()
    assert any(t.name == "nova-http" for t in threading.enumerate())
    srv.stop()
    assert not any(t.name == "nova-http" for t in threading.enumerate())


# ===================== authentication ======================================

def test_missing_token_is_401(server):
    srv, *_ = server
    status, data = _req(srv, "POST", "/api/research", token=None,
                        body={"target": HOST, "objective": "o", "scope": HOST})
    assert status == 401 and data["error"]["code"] == "UNAUTHORIZED"


def test_wrong_token_is_401(server):
    srv, *_ = server
    status, _ = _req(srv, "GET", "/api/research/s-x", token="Bearer nope")
    assert status == 401


def test_correct_token_passes(server):
    srv, *_ = server
    sid = _create(srv)
    status, _ = _req(srv, "GET", f"/api/research/{sid}")
    assert status == 200


def test_token_in_query_string_is_not_accepted(server):
    srv, *_ = server
    status, data = _req(srv, "GET",
                        f"/api/research/s-x?access_token={srv.token}", token=None)
    assert status == 401 and data["error"]["code"] == "UNAUTHORIZED"


def test_token_never_in_any_response_body(server):
    srv, *_ = server
    sid = _create(srv)
    for method, path in [("GET", "/api/health"), ("GET", f"/api/research/{sid}"),
                         ("GET", f"/api/research/{sid}/activity")]:
        _, data = _req(srv, method, path)
        assert srv.token not in json.dumps(data)


def test_token_looks_cryptographically_random(server):
    srv, *_ = server
    assert len(srv.token) >= 32 and srv.token.strip() == srv.token


# ===================== origin ==============================================

def test_allowed_loopback_origin_passes(server):
    srv, *_ = server
    sid = _create(srv)
    for origin in (f"http://127.0.0.1:{srv.address[1]}",
                   f"http://localhost:{srv.address[1]}"):
        status, _ = _req(srv, "GET", f"/api/research/{sid}", origin=origin)
        assert status == 200


def test_untrusted_origin_is_403(server):
    srv, *_ = server
    status, data = _req(srv, "GET", "/api/research/s-x",
                        origin="http://evil.example.com")
    assert status == 403 and data["error"]["code"] == "FORBIDDEN_ORIGIN"


def test_absent_origin_is_allowed_for_authenticated_client(server):
    """Documented: a non-browser client sends no Origin; the bearer token is the
    authority there."""
    srv, *_ = server
    sid = _create(srv)
    status, _ = _req(srv, "GET", f"/api/research/{sid}", origin=None)
    assert status == 200


def test_origin_checked_independently_of_token(server):
    """A bad Origin is rejected even with a valid token."""
    srv, *_ = server
    status, data = _req(srv, "GET", "/api/research/s-x", origin="http://evil.com")
    assert status == 403       # origin layer fires before/independently of auth


# ===================== request safety ======================================

def test_invalid_json_is_400(server):
    srv, *_ = server
    status, data = _req(srv, "POST", "/api/research", body=b"{not json",
                        content_type="application/json")
    assert status == 400 and data["error"]["code"] == "BAD_JSON"


def test_non_json_content_type_is_415(server):
    srv, *_ = server
    status, data = _req(srv, "POST", "/api/research", body=b"target=x",
                        content_type="text/plain")
    assert status == 415 and data["error"]["code"] == "UNSUPPORTED_MEDIA_TYPE"


def test_oversized_body_is_413(tmp_path):
    path = str(tmp_path / "bb.db"); db.connect(path).close()
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))

    def factory():
        conn = db.connect(path)
        return RequestApp(NovaApplicationService(conn, settings, policy=_policy()),
                          NovaActivityReader(conn), conn.close)
    srv = NovaHttpServer(factory, port=0, max_body_bytes=1024).start()
    try:
        status, data = _req(srv, "POST", "/api/research",
                            body=b"x" * 4096, content_type="application/json")
        assert status == 413 and data["error"]["code"] == "PAYLOAD_TOO_LARGE"
    finally:
        srv.stop()


def test_malformed_session_id_rejected(server):
    srv, *_ = server
    status, data = _req(srv, "GET", "/api/research/bad%20id")
    assert status == 400 and data["error"]["code"] == "VALIDATION_ERROR"


def test_unknown_route_is_404(server):
    srv, *_ = server
    status, data = _req(srv, "GET", "/api/nope")
    assert status == 404


# ===================== health ==============================================

def test_health_ok_and_unauthenticated(server):
    srv, *_ = server
    status, data = _req(srv, "GET", "/api/health", token=None, origin=None)
    assert status == 200 and data == {"status": "ok"}


def test_health_reveals_nothing_sensitive(server):
    srv, *_ = server
    _, data = _req(srv, "GET", "/api/health", token=None, origin=None)
    assert set(data.keys()) == {"status"}


# ===================== research API =========================================

def test_create_research_maps_to_command(server):
    srv, settings, worker = server
    sid = _create(srv)
    assert sid.startswith("s-")
    assert SessionMachine.load(db.connect(settings.db_path), settings, sid).state \
        is SessionState.CREATED


def test_create_research_validates_input(server):
    srv, *_ = server
    status, data = _req(srv, "POST", "/api/research",
                        body={"target": "a b; rm -rf /", "objective": "o",
                              "scope": HOST})
    assert status == 400 and data["error"]["code"] == "VALIDATION_ERROR"


def test_create_research_rejects_mismatched_backend(server):
    srv, *_ = server
    status, data = _req(srv, "POST", "/api/research",
                        body={"target": HOST, "objective": "o", "scope": HOST,
                              "backend": "kali"})
    # LAB-only server refuses a KALI request as a validation error (no fallback).
    assert status == 400 and data["error"]["code"] == "VALIDATION_ERROR"


def test_get_snapshot_returns_dtos(server):
    srv, *_ = server
    sid = _create(srv)
    status, data = _req(srv, "GET", f"/api/research/{sid}")
    assert status == 200
    assert data["research"]["session_id"] == sid
    for key in ("attack_surface", "hypotheses", "experiments", "observations",
                "findings"):
        assert key in data and isinstance(data[key], list)


def test_unknown_session_snapshot_is_404(server):
    srv, *_ = server
    status, data = _req(srv, "GET", "/api/research/s-doesnotexist")
    assert status == 404 and data["error"]["code"] == "UNKNOWN_SESSION"


def test_start_stop_via_http(server):
    srv, settings, worker = server
    sid = _create(srv)
    status, data = _req(srv, "POST", f"/api/research/{sid}/start")
    assert status == 200 and data["running"] is True
    worker.wait(30)
    if SessionMachine.load(db.connect(settings.db_path), settings, sid).state \
            is SessionState.RUNNING:
        s2, _ = _req(srv, "POST", f"/api/research/{sid}/stop")
        assert s2 == 200
    assert SessionMachine.load(db.connect(settings.db_path), settings, sid).state \
        is SessionState.STOPPED


def test_emergency_stop_via_http(server):
    srv, settings, worker = server
    sid = _create(srv)
    _req(srv, "POST", f"/api/research/{sid}/start")
    worker.wait(30)
    status, _ = _req(srv, "POST", f"/api/research/{sid}/emergency-stop")
    assert status == 200
    assert SessionMachine.load(db.connect(settings.db_path), settings, sid).state \
        is SessionState.EMERGENCY_STOPPED
    assert (pathlib.Path(settings.control_dir) / f"EMERGENCY_{sid}").exists()


def test_activity_returns_dtos_and_respects_cursor(server):
    srv, settings, worker = server
    sid = _create(srv)
    _req(srv, "POST", f"/api/research/{sid}/start")
    worker.wait(30)
    status, data = _req(srv, "GET", f"/api/research/{sid}/activity?after_seq=0&limit=100")
    assert status == 200 and isinstance(data["events"], list) and data["events"]
    first = data["events"][0]
    assert set(first) == {"seq", "session_id", "created_at", "actor", "action",
                          "summary"}
    assert "hash" not in first and "details" not in first    # no chain/raw payload
    last_seq = data["events"][-1]["seq"]
    _, page2 = _req(srv, "GET",
                    f"/api/research/{sid}/activity?after_seq={last_seq}&limit=100")
    assert all(e["seq"] > last_seq for e in page2["events"])


def test_activity_invalid_limit_is_400(server):
    srv, *_ = server
    sid = _create(srv)
    status, data = _req(srv, "GET", f"/api/research/{sid}/activity?limit=0")
    assert status == 400 and data["error"]["code"] == "VALIDATION_ERROR"


# ===================== concurrency / single active session =================

def test_concurrent_starts_only_one_succeeds(server):
    srv, settings, worker = server
    a, b = _create(srv), _create(srv)
    results: list[tuple[str, int]] = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def attempt(sid):
        barrier.wait(timeout=10)
        status, _ = _req(srv, "POST", f"/api/research/{sid}/start")
        with lock:
            results.append((sid, status))

    threads = [threading.Thread(target=attempt, args=(s,)) for s in (a, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    worker.wait(30)

    oks = [r for r in results if r[1] == 200]
    busy = [r for r in results if r[1] == 409]
    assert len(oks) == 1 and len(busy) == 1
    loser = busy[0][0]
    assert SessionMachine.load(db.connect(settings.db_path), settings, loser).state \
        is SessionState.CREATED


def test_duplicate_start_is_409(server):
    srv, settings, worker = server
    # long run so the first start is still active for the second request
    worker._loop_config = LoopConfig(max_iterations=200)
    sid = _create(srv)
    s1, _ = _req(srv, "POST", f"/api/research/{sid}/start")
    try:
        s2, data = _req(srv, "POST", f"/api/research/{sid}/start")
        assert s1 == 200 and s2 == 409 and data["error"]["code"] in ("WORKER_BUSY", "CONFLICT")
    finally:
        _req(srv, "POST", f"/api/research/{sid}/emergency-stop")
        worker.wait(30)


# ===================== error safety ========================================

def test_errors_never_leak_internals(server):
    srv, *_ = server
    for method, path, body in [
        ("GET", "/api/research/s-doesnotexist", None),
        ("POST", "/api/research", {"target": "bad;id", "objective": "o", "scope": HOST}),
        ("GET", "/api/research/bad%20id", None),
    ]:
        status, data = _req(srv, method, path, body=body)
        blob = json.dumps(data)
        assert set(data.get("error", {})) == {"code", "message"}
        for banned in ("Traceback", 'File "', "sqlite", "SELECT", "INSERT",
                       srv.token, ".py"):
            assert banned not in blob, banned


# ===================== static security boundary =============================

def _scan(rel):
    src = (_ROOT / rel).read_text()
    tree = ast.parse(src)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and \
               isinstance(body[0].value, ast.Constant) and \
               isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
    modules, names, literals, identifiers = set(), set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.name.split(".")[0] for a in node.names)
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                modules.add(node.module.split(".")[-1])
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings:
                literals.add(node.value)
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
            identifiers.add(node.id)
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}
            identifiers.add(node.attr)
    return modules, names, literals, identifiers


def test_http_module_does_not_import_engine_execution():
    _, names, _, identifiers = _scan("app/http_server.py")
    banned = {"ResearchLoop", "ExperimentRunner", "ExecutionBoundary", "ToolAdapter",
              "ToolRegistry", "LabControlledToolExecutor", "KaliControlledExecutor",
              "VmrunProgramAdapter", "MacOSKeychainCredentialProvider",
              "GuestCredential", "SessionMachine", "ResearchSession"}
    assert names & banned == set(), names & banned
    assert identifiers & banned == set(), identifiers & banned


def test_http_module_has_no_credentials_or_sql_or_kali():
    modules, _, literals, _ = _scan("app/http_server.py")
    assert modules & {"subprocess", "sqlite3", "keyring"} == set()
    for text in literals:
        upper = text.upper()
        for banned in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "VMRUN",
                       "-GU", "-GP", "KEYCHAIN", "RUNPROGRAMINGUEST"):
            assert banned not in upper, (banned, text)


def test_http_binds_only_loopback_literal():
    modules, _, literals, _ = _scan("app/http_server.py")
    assert "127.0.0.1" in literals
    for bad in ("0.0.0.0", "::", "*"):
        assert bad not in literals


def test_http_module_delegates_lifecycle_to_the_service_only():
    """Lifecycle verbs are only ever called on app.service, never on an engine
    object the handler built itself."""
    src = (_ROOT / "app" / "http_server.py").read_text()
    tree = ast.parse(src)
    verbs = {"start_research", "stop_research", "emergency_stop",
             "create_research", "get_research_snapshot"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in verbs:
                recv = node.func.value
                # called as app.service.<verb> (Attribute on 'service')
                assert isinstance(recv, ast.Attribute) and recv.attr == "service", \
                    node.func.attr
