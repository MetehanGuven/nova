"""Production HTTP/source/gates; only opt-in owned local Chrome touches target."""
import json
import os
import time
import pytest

from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.persistence import db
from bugbounty_ai.scope.program import ProgramStore
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


def history():
    return {"projects": [{"id": "p-local", "name": "Owned fixture"}], "activeId": "c-local", "conversations": [
        {"id": "c-local", "projectId": "p-local", "title": "Local program", "updatedAt": "2026-09-28T00:00:00Z",
         "taskState": {"messages": [{"id": "m-plan", "role": "nova", "text": "Approve source policy", "timestamp": "12:00:00"}]}}]}


@pytest.fixture
def server(tmp_path):
    path = str(tmp_path / "nova.db")
    config = BackendConfig(db_path=path, control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server.start()
    assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
    assert _http_call(server, "POST", "/api/lab/local")[0] == 200
    try:
        yield server, path, config
    finally:
        server.stop()


def interpret(server, cid="c-local"):
    text = f"{server._local_lab.program_url} programını oku ve yerel hedefte araştırma yap"
    status, proposal = _http_call(server, "POST", "/api/task/interpret", {"task_text": text, "conversation_id": cid})
    assert status == 200
    return text, proposal


def execute(server, text, proposal, **overrides):
    return _http_call(server, "POST", "/api/task/execute", {"task_text": text, "proposal_id": proposal["proposal_id"],
        "capability": "program.research_campaign", "approval_granted": True, "conversation_id": "c-local", "message_id": "m-plan", **overrides})


def test_real_source_provenance_and_missing_project(server):
    srv, path, _ = server
    text, p = interpret(srv)
    assert p["status"] == "PROPOSED", p.get("clarification_prompt")
    assert p["target"] == srv._local_lab.target_url
    source = p["candidate_policy"]
    assert source["source_url"] == srv._local_lab.program_url
    assert source["source_content_hash"]
    assert source["out_of_scope"] == [srv._local_lab.target_url + "excluded"]
    assert all(a["provenance"]["source_id"] == srv._local_lab.program_url for a in source["candidate_assets"])
    assert interpret(srv, None)[1]["status"] == "CLARIFICATION_REQUIRED"
    conn = db.connect(path)
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
    conn.close()


@pytest.mark.parametrize("change", ["missing", "conflict"])
def test_source_ambiguity_requires_clarification(server, change):
    srv, _, _ = server
    lab = srv._local_lab
    lab.document_override = lab.document().replace("observe.response", "") if change == "missing" else lab.document() + f"\nOut of scope\n{lab.target_url}\n"
    p = interpret(srv)[1]
    assert p["status"] == "CLARIFICATION_REQUIRED"
    assert p["clarification_prompt"]
    assert lab.hits == []


def test_source_change_binding_approval_and_global_emergency(server):
    srv, path, config = server
    text, p = interpret(srv)
    assert p["status"] == "PROPOSED", p.get("clarification_prompt")
    status, body = execute(srv, text, p, conversation_id="c-other")
    assert status == 400 and body["error"]["code"] == "VALIDATION_ERROR"
    status, body = execute(srv, text, p, approval_granted=False)
    assert status == 400 and body["error"]["code"] == "APPROVAL_REQUIRED"
    srv._local_lab.document_override = srv._local_lab.document() + "\nChanged source\n"
    status, body = execute(srv, text, p)
    assert status == 400 and "changed" in body["error"]["message"]
    srv._local_lab.document_override = None
    text, p = interpret(srv)
    from pathlib import Path
    flag = Path(config.control_dir) / "EMERGENCY_GLOBAL"
    flag.parent.mkdir(exist_ok=True)
    flag.write_text("owned disposable test flag")
    status, body = execute(srv, text, p)
    assert status == 400 and body["error"]["code"] == "OPERATIONAL_ERROR"
    conn = db.connect(path)
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
    conn.close()
    assert srv._local_lab.hits == []


@pytest.mark.skipif(os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1", reason="Explicit opt-in owned local Chrome/fixture only")
def test_real_browser_production_http_report_and_history(server):
    srv, path, _ = server
    text, proposal = interpret(srv)
    assert proposal["status"] == "PROPOSED", proposal.get("clarification_prompt")
    status, result = execute(srv, text, proposal)
    assert status == 200, result
    assert result["status"] == "RUNNING"
    deadline = time.monotonic() + 45
    while result["status"] == "RUNNING" and time.monotonic() < deadline:
        time.sleep(.1)
        status, result = _http_call(srv, "POST", "/api/task/status", {"task_id": result["task_id"]})
        assert status == 200
    assert result["status"] == "COMPLETED", result.get("report", result)
    assert "Doğrulanmış bulgu: 0" in result["report"]
    assert srv._local_lab.program_url in result["report"]
    assert {"/", "/public", "/protected"}.issubset(srv._local_lab.hits)
    assert "/excluded" not in srv._local_lab.hits
    conn = db.connect(path)
    rows = conn.execute("SELECT detail FROM observations WHERE session_id=?", (result["session_id"],)).fetchall()
    assert {json.loads(r[0])["status"] for r in rows} == {200, 403}
    assert conn.execute("SELECT count(*) FROM gate_clearances WHERE session_id=?", (result["session_id"],)).fetchone()[0] == 3
    program = conn.execute("SELECT program,policy_version FROM chat_projects WHERE project_id='p-local'").fetchone()
    policy = ProgramStore(conn).load(*program)
    assert policy.allowed_actions == frozenset({"observe.response"})
    conn.close()
    # Stale UI snapshots must never erase canonical completed report.
    snapshot = history()
    snapshot["conversations"][0]["taskState"]["messages"][0]["result"] = {**result, "status": "RUNNING", "report": ""}
    assert _http_call(srv, "POST", "/api/chat/archive", {"archive": snapshot})[0] == 200
    loaded = _http_call(srv, "GET", "/api/chat/archive")[1]["archive"]
    msg = loaded["conversations"][0]["taskState"]["messages"][0]
    assert msg["result"]["status"] == "COMPLETED" and msg["result"]["report"]
    assert not msg["proposalActionable"]


def test_natural_permission_and_acquisition_trace(server):
    srv, _, _ = server
    lab = srv._local_lab
    lab.document_override = lab.document().replace("observe.response", "Read-only HTTP observation is permitted.")
    p = interpret(srv)[1]
    assert p["status"] == "PROPOSED"
    assert p["source_acquisition"]["status"] == "SUCCESS"
    assert p["source_acquisition"]["fetched_at"] == p["candidate_policy"]["fetch_timestamp"]
    permission = next(r for r in p["candidate_policy"]["testing_rules"] if r["allowed"])
    assert permission["action_or_condition"] == "observe.response"
    assert permission["provenance"]["bounded_supporting_excerpt"] == "Read-only HTTP observation is permitted."
    assert lab.hits == []


def test_unreadable_source_trace_without_url_scope_inference(server):
    srv, _, _ = server
    status, p = _http_call(srv, "POST", "/api/task/interpret", {
        "task_text": "https://127.0.0.1:8080/program?ip=yes&scope=all", "conversation_id": "c-local"})
    assert status == 200
    assert p["status"] == "CLARIFICATION_REQUIRED"
    assert p["source_acquisition"]["status"] == "SSRF_BLOCKED"
    assert p["source_acquisition"]["fetched_at"]
    assert "candidate_policy" not in p
    assert p["target"] is None
    assert srv._local_lab.hits == []
