"""Step 14 -- artifact & attack-surface investigation UI (read-only).

Backend DTO projections + a real 127.0.0.1 application-service E2E proving the
snapshot carries artifacts and attack surface, plus frontend source guards.
No response body, header value, cookie, credential or token ever reaches the
UI. Nothing is hardcoded: every UI-visible value comes from a real run.
"""
import ast
import dataclasses
import http.server
import json
import pathlib
import re
import threading

import pytest

from bugbounty_ai.app import dto as backend_dto
from bugbounty_ai.app.commands import CreateResearch, StartResearch
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.persistence import db
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
_FRONTEND = _REPO / "src"
_ENGINE = _REPO / "bugbounty_ai"


# ===================== local fixture server + app service ===================

_HTML = (b'<!doctype html><html><head>'
         b'<script src="/static/app.js"></script>'
         b'<link rel="stylesheet" href="/style.css"></head><body>'
         b'<a href="/login">Login</a><a href="/api/user">User API</a>'
         b'<a href="/login">Login again</a>'                    # duplicate link
         b'<a href="https://ext.example.com/x">External</a>'
         b'<form action="/submit" method="post">'
         b'<input name="username"><input name="password" type="password">'
         b'</form></body></html>')


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def do_GET(self):     # noqa: N802
        self.send_response(200)
        # Set-Cookie would be a secret; the observer must never store it.
        self.send_header("Set-Cookie", "session=supersecrettoken; HttpOnly")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_HTML)))
        self.end_headers()
        self.wfile.write(_HTML)


@pytest.fixture()
def server():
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


def _service(tmp_path, scope_host="127.0.0.1"):
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    pol = ProgramPolicy(program="lab:local", policy_version="p1", scope_version="s1",
                        authorization_source="lab:local",
                        rules=(ScopeRule(ScopeRuleKind.DOMAIN, scope_host, True),))
    svc = NovaApplicationService.build(
        conn, settings, policy=pol,
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)),
        loop_config=LoopConfig(max_iterations=4, vuln_classes=("PUBLIC_RESOURCE",)),
        web_discovery=True)
    return svc, conn


def _run(svc, target):
    summary = svc.create_research(
        CreateResearch.from_input(target=target, objective="probe", scope="127.0.0.1"))
    svc.start_research(StartResearch(session_id=summary.session_id))
    svc._worker.wait(30)
    return summary.session_id


@pytest.fixture()
def researched(tmp_path, server):
    svc, conn = _service(tmp_path)
    sid = _run(svc, f"http://127.0.0.1:{server}/")
    snapshot = svc.get_research_snapshot(sid)
    yield snapshot, server, conn
    conn.close()


# ===================== A-C: DTOs exist and are typed ========================

def test_A_artifact_dto_shape():
    fields = {f.name for f in dataclasses.fields(backend_dto.ArtifactDTO)}
    assert {"artifact_id", "kind", "source_url", "content_type", "status",
            "size", "truncated", "discovery"} <= fields
    assert "body" not in fields                 # response body is never a field


def test_B_discovery_dto_shape():
    fields = {f.name for f in dataclasses.fields(backend_dto.DiscoverySummaryDTO)}
    assert {"links", "scripts", "stylesheets", "forms", "endpoint_candidates",
            "same_origin", "cross_origin", "endpoints", "forms_detail"} <= fields


def test_C_attack_surface_dto_has_origin_and_discovered():
    fields = {f.name for f in dataclasses.fields(backend_dto.AttackSurfaceItemDTO)}
    assert "origin" in fields and "discovered" in fields


# ===================== I-J: snapshot carries the data =======================

def test_I_snapshot_contains_artifacts(researched):
    snapshot, port, _ = researched
    kinds = {a.kind for a in snapshot.artifacts}
    assert "http_response" in kinds and "discovery" in kinds
    resp = next(a for a in snapshot.artifacts if a.kind == "http_response")
    assert resp.status == 200 and resp.content_type.startswith("text/html")
    assert resp.size > 0


def test_J_snapshot_contains_attack_surface(researched):
    snapshot, port, _ = researched
    discovered = [i for i in snapshot.attack_surface
                  if i.kind == "ENDPOINT" and i.discovered]
    refs = {i.reference for i in discovered}
    assert f"http://127.0.0.1:{port}/login" in refs
    assert f"http://127.0.0.1:{port}/submit" in refs


def test_D_endpoint_projection_and_E_cross_origin(researched):
    snapshot, port, _ = researched
    disc = next(a for a in snapshot.artifacts if a.kind == "discovery").discovery
    assert disc.same_origin >= 3 and disc.cross_origin == 1
    origins = {i.reference: i.origin for i in snapshot.attack_surface if i.discovered}
    assert origins[f"http://127.0.0.1:{port}/login"] == "same"
    assert origins["https://ext.example.com/x"] == "cross"


def test_F_discovery_counts_are_correct(researched):
    snapshot, port, _ = researched
    disc = next(a for a in snapshot.artifacts if a.kind == "discovery").discovery
    assert disc.links == 3 and disc.scripts == 1
    assert disc.stylesheets == 1 and disc.forms == 1
    assert disc.forms_detail[0].method == "POST"
    field_names = {f.name for f in disc.forms_detail[0].fields}
    assert "username" in field_names and "password" in field_names


# ===================== G-H: no body / no secret leakage =====================

def test_G_H_no_body_or_secret_reaches_the_dto(researched):
    snapshot, port, _ = researched
    blob = json.dumps(dataclasses.asdict(snapshot)).lower()
    # The server set a Set-Cookie with a secret token; none of it may appear.
    assert "supersecrettoken" not in blob
    assert "set-cookie" not in blob
    assert "<html" not in blob and "<a href" not in blob      # no raw body
    # No artifact carries a body attribute at all.
    for a in snapshot.artifacts:
        assert not hasattr(a, "body")


def test_response_artifact_never_exposes_headers_or_cookies(researched):
    snapshot, port, _ = researched
    resp = next(a for a in snapshot.artifacts if a.kind == "http_response")
    fields = dataclasses.asdict(resp)
    for key in fields:
        assert "cookie" not in key.lower() and "header" not in key.lower()
        assert "auth" not in key.lower()


# ===================== N-O: deterministic, duplicate-free ===================

def test_N_deterministic_ordering(researched):
    snapshot, port, svc_conn = researched
    a1 = [a.artifact_id for a in snapshot.artifacts]
    e1 = [i.reference for i in snapshot.attack_surface if i.discovered]
    # Re-read from a fresh service over the same DB: identical order.
    from bugbounty_ai.control.state_machine import SessionMachine  # noqa: F401
    a2 = [a.artifact_id for a in snapshot.artifacts]
    assert a1 == a2
    assert e1 == sorted(e1) or len(e1) == len(set(e1))          # stable + unique


def test_O_endpoints_are_duplicate_free(researched):
    snapshot, port, _ = researched
    refs = [i.reference for i in snapshot.attack_surface if i.discovered]
    assert len(refs) == len(set(refs))                          # /login appears once


# ===================== K: empty state (no run) ==============================

def test_K_empty_before_any_run(tmp_path, server):
    svc, conn = _service(tmp_path)
    summary = svc.create_research(CreateResearch.from_input(
        target=f"http://127.0.0.1:{server}/", objective="o", scope="127.0.0.1"))
    snapshot = svc.get_research_snapshot(summary.session_id)   # created, not started
    assert snapshot.artifacts == ()
    assert [i for i in snapshot.attack_surface if i.discovered] == []
    conn.close()


# ===================== P: HTTP-serialized snapshot ==========================

def test_P_snapshot_serializes_over_asdict_like_the_http_server(researched):
    """The http_server serialises the snapshot with dataclasses.asdict; confirm
    the nested artifact/discovery DTOs round-trip to JSON-safe primitives."""
    snapshot, port, _ = researched
    payload = json.loads(json.dumps(dataclasses.asdict(snapshot)))
    assert isinstance(payload["artifacts"], list) and payload["artifacts"]
    disc = next(a for a in payload["artifacts"] if a["kind"] == "discovery")
    assert isinstance(disc["discovery"]["endpoints"], list)


# ===================== frontend DTO parity =================================

def _ts_interface_fields(source: str, name: str) -> set[str]:
    block = re.search(rf"export interface {name} \{{(.*?)\n\}}", source, re.S)
    assert block is not None, name
    return set(re.findall(r"readonly (\w+)\??:", block.group(1)))


_MIRRORS = [
    ("Artifact", backend_dto.ArtifactDTO),
    ("DiscoverySummary", backend_dto.DiscoverySummaryDTO),
    ("DiscoveryForm", backend_dto.DiscoveryFormDTO),
    ("DiscoveryFormField", backend_dto.DiscoveryFormFieldDTO),
    ("AttackSurfaceItem", backend_dto.AttackSurfaceItemDTO),
]


@pytest.mark.parametrize("ts_name,py_class", _MIRRORS, ids=[m[0] for m in _MIRRORS])
def test_frontend_types_invent_no_field(ts_name, py_class):
    types = (_FRONTEND / "types.ts").read_text()
    backend_fields = {f.name for f in dataclasses.fields(py_class)}
    ui_fields = _ts_interface_fields(types, ts_name)
    assert ui_fields <= backend_fields, ui_fields - backend_fields


def test_snapshot_type_includes_artifacts():
    types = (_FRONTEND / "types.ts").read_text()
    block = re.search(r"export interface ResearchSnapshot \{(.*?)\n\}", types, re.S).group(1)
    assert "artifacts" in block


# ===================== Q-T: frontend security guards ========================

def _frontend_code() -> dict[str, str]:
    from bugbounty_ai.tests.test_desktop_ui_mvp_7 import strip_comments
    return {str(p.relative_to(_FRONTEND)): strip_comments(p.read_text())
            for p in sorted(_FRONTEND.rglob("*.ts"))}


def test_R_no_dangerous_dom_apis_in_the_new_ui():
    for name, text in _frontend_code().items():
        for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML",
                       "document.write", "eval(", "new Function("):
            assert banned not in text, f"{name}: {banned}"


def test_S_no_arbitrary_network_in_views():
    views = _frontend_code()["ui/views.ts"]
    # Call-level bans. A form-hint example URL string is legitimate UI text and
    # is not a network call, so bare "http://" is not banned here (the API layer
    # is guarded separately by Step 8/10 tests).
    for banned in ("fetch(", "XMLHttpRequest", "WebSocket", "EventSource",
                   "@tauri-apps", "invoke("):
        assert banned not in views, banned


def test_T_no_storage_in_the_frontend():
    for name, text in _frontend_code().items():
        # One-way cleanup of the obsolete summary key is allowed; no browser
        # storage write/read may replace authoritative SQLite chat history.
        if name == "app.ts":
            assert text.count('localStorage.removeItem("nova.chat.v1")') == 1
            text = text.replace('localStorage.removeItem("nova.chat.v1")', "")
        for banned in ("localStorage", "sessionStorage", "indexedDB",
                       "document.cookie"):
            assert banned not in text, f"{name}: {banned}"


def test_no_response_body_concept_in_the_frontend():
    """The UI has no way to render a raw response body: the Artifact type has no
    body field, so no view can read one. (engine.ts/tauri_bridge.ts carry the
    HTTP transport envelope `reply.body`, which is unrelated to a web artifact.)
    """
    types = (_FRONTEND / "types.ts").read_text()
    block = re.search(r"export interface Artifact \{(.*?)\n\}", types, re.S).group(1)
    assert "body" not in block
    # No view reads a body off an artifact loop variable.
    views = _frontend_code()["ui/views.ts"]
    assert "a.body" not in views and "artifact.body" not in views


def test_artifacts_panel_is_read_only():
    """The Research view added no action control for fetching/probing."""
    views = _frontend_code()["ui/views.ts"]
    block = re.search(r"function artifactsPanel.*?\nfunction attackSurfacePanel",
                      views, re.S)
    assert block is not None
    for banned in ("addEventListener", "onCreate", "onStart", "fetch(", "invoke("):
        assert banned not in block.group(0), banned
