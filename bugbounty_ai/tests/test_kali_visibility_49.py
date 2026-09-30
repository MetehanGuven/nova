"""Isolated Kali Viewer lease and campaign preparation boundaries."""
import pytest

from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.app.local_lab import LocalResearchLab
from bugbounty_ai.app.viewer_visibility import active, close, heartbeat, painted, register
from bugbounty_ai.persistence import db
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from bugbounty_ai.tools.network_request_guard import NetworkRequestDenied, NetworkRequestGuard
from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner


@pytest.mark.parametrize("task_id,session_id", [
    ("bad'; touch /tmp/unwanted; #", "safe-session"),
    ("safe-task", "bad$(touch /tmp/unwanted)"),
])
def test_terminal_rejects_unsafe_identifiers_before_vm_dispatch(task_id, session_id):
    runner = TerminalTaskRunner(supervisor_client=object())
    with pytest.raises(ValueError, match="Invalid"):
        runner.execute_network_summary(session_id=session_id, task_id=task_id)


def test_viewer_lease_is_scoped_fresh_and_fail_closed(tmp_path, monkeypatch):
    from bugbounty_ai.app import viewer_visibility as visibility
    db_a, db_b, sid = str(tmp_path / "a.db"), str(tmp_path / "b.db"), "s-visible"
    now = [100.0]
    monkeypatch.setattr(visibility.time, "monotonic", lambda: now[0])
    register(db_a, sid)
    assert not active(db_a, sid)
    heartbeat(db_a, sid)  # A connected page cannot skip the first painted frame.
    assert not active(db_a, sid)
    assert not visibility.required_and_inactive(db_b, sid)
    painted(db_a, sid)
    assert active(db_a, sid)
    now[0] += 4.0
    heartbeat(db_a, sid)
    assert active(db_a, sid)
    now[0] += 5.1
    assert visibility.required_and_inactive(db_a, sid)
    painted(db_a, sid)
    close(db_a, sid)
    assert visibility.required_and_inactive(db_a, sid)


def test_painted_viewer_post_heartbeat_refreshes_lease(tmp_path, monkeypatch):
    from bugbounty_ai.app import viewer_visibility as visibility
    from bugbounty_ai.tests.test_step34c_viewer_controls import _make_server, _req
    now = [100.0]
    monkeypatch.setattr(visibility.time, "monotonic", lambda: now[0])
    server, machine, conn, _ = _make_server(tmp_path, "s-post-heartbeat")
    try:
        register(machine.settings.db_path, machine.session_id)
        assert _req(server, "POST", "/api/viewer/heartbeat")[0] == 401
        assert not active(machine.settings.db_path, machine.session_id)
        assert _req(server, "POST", "/api/stage", token=server.token,
                    body={"stage": "viewer.live_frame_visible"})[0] == 200
        now[0] += 4.0
        assert _req(server, "POST", "/api/viewer/heartbeat", token=server.token)[0] == 200
        now[0] += 4.0
        assert active(machine.settings.db_path, machine.session_id)
        assert _req(server, "GET", "/api/viewer/heartbeat", token=server.token)[0] == 404
    finally:
        server.stop()
        conn.close()


def test_owned_terminal_uses_real_x11_click_and_keys_without_killing_burp(monkeypatch):
    from subprocess import CompletedProcess
    from bugbounty_ai.guest import terminal_exec
    calls = []
    def xdotool(*args):
        calls.append(args)
        if args[:2] == ("search", "--onlyvisible"):
            return CompletedProcess(args, 0, "42\n" if "Nova Task" in args[-1] else "84\n", "")
        if args[0] == "getwindowname":
            return CompletedProcess(args, 0, "Nova Task exp-test\n" if args[1] == "42" else "Burp Suite Community Edition\n", "")
        if args[0] == "getwindowpid":
            return CompletedProcess(args, 0, "123\n", "")
        if args[0] == "getactivewindow":
            return CompletedProcess(args, 0, "42\n", "")
        return CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(terminal_exec, "_xdotool", xdotool)
    monkeypatch.setattr(terminal_exec.Path, "read_bytes", lambda _: b"qterminal\0Nova Task exp-test\0")
    monkeypatch.setattr(terminal_exec.time, "sleep", lambda _: None)
    window, error = terminal_exec._prepare_owned_terminal("exp-test")
    assert (window, error) == ("42", "")
    assert terminal_exec._enter_fixed_network_command(window)
    assert ("windowminimize", "84") in calls
    assert ("mousemove", "--window", "42", "300", "180") in calls
    assert ("click", "1") in calls
    assert any(args[0] == "type" and args[-1] == "/bin/ip -brief address" for args in calls)
    assert ("key", "--clearmodifiers", "--window", "42", "Return") in calls
    assert not any(args[0] in {"windowclose", "kill", "exec"} for args in calls)


def test_owned_burp_source_remains_available_through_final_report(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from bugbounty_ai.config.settings import Settings
    from bugbounty_ai.app.worker import ResearchWorker
    from bugbounty_ai.app import research_report
    settings = Settings(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    conn = db.connect(settings.db_path)
    from bugbounty_ai.control.state_machine import SessionMachine
    SessionMachine.create(conn, settings, "s-fixture-order")
    conn.execute("INSERT INTO research_sessions(session_id,substate,target,stale,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                 ("s-fixture-order", "DISCOVERY", "http://127.0.0.1:9000/", 0, "now", "now"))
    conn.commit()
    conn.close()
    events = []
    lab = SimpleNamespace(target_url="http://127.0.0.1:9000/", stop=lambda: events.append("stop"))
    worker = ResearchWorker(settings, policy=None, resource_governor=None)
    worker._burp_lab = lab
    report = SimpleNamespace(stop_reason=SimpleNamespace(value="MAX_ITERATIONS"),
                             substate=SimpleNamespace(value="REPORTING"), executed=1, findings=[])
    monkeypatch.setattr(worker, "_run_loop", lambda *_: report)
    monkeypatch.setattr(research_report, "finish_campaign", lambda *_: events.append("report"))
    worker._run("s-fixture-order", None)
    assert events == ["report", "stop"]


def test_wire_guard_rejects_closed_viewer_before_database_or_socket(tmp_path):
    from bugbounty_ai.config.settings import Settings
    settings = Settings(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    db.connect(settings.db_path).close()
    sid = "s-closed-viewer"
    register(settings.db_path, sid)
    guard = NetworkRequestGuard(settings, sid)
    with pytest.raises(NetworkRequestDenied, match="viewer_unavailable"):
        guard.validate_current(None, "http://127.0.0.1:9000/", "GET", "exp-test")
    close(settings.db_path, sid)


def test_kali_campaign_prepare_creates_no_worker_job_or_target_hit(tmp_path):
    doc = LocalResearchLab().start()
    doc.document_override = ("In scope\n" + doc.target_url + "\nOut of scope\n" + doc.target_url
        + "excluded\nAllowed actions\nobserve.response\nRules of engagement\nNo automated scanning\nNo data modification\n")
    doc.tool = "burp"
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    srv = build_server(config).start()
    srv._local_burp_lab = doc
    try:
        assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        text = "Kali'de programı incele ve yerel araştırma raporu hazırla: " + doc.program_url
        code, proposal = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text, "conversation_id": "c-local"})
        assert code == 200 and proposal["status"] == "PROPOSED", proposal
        body = {"task_text": text, "proposal_id": proposal["proposal_id"], "capability": "program.research_campaign",
                "approval_granted": True, "conversation_id": "c-local", "message_id": "m-plan"}
        code, prepared = _http_call(srv, "POST", "/api/task/execute", {**body, "prepare_only": True})
        assert code == 200 and prepared["status"] == "VIEWER_PREPARING", prepared
        conn = db.connect(config.db_path)
        assert conn.execute("SELECT state FROM sessions WHERE session_id=?", (prepared["session_id"],)).fetchone()[0] == "CREATED"
        assert conn.execute("SELECT count(*) FROM remote_execution_jobs").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM chat_tasks").fetchone()[0] == 0
        conn.close()
        assert doc.hits == []
        register(config.db_path, prepared["session_id"])
        code, denied = _http_call(srv, "POST", "/api/task/execute", {**body, "session_id": prepared["session_id"]})
        assert code != 200 and "Viewer" in str(denied)
        assert doc.hits == []
    finally:
        srv.stop()
