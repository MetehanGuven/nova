"""SQLite/history production HTTP tests. No Kali, user database or model calls."""
import copy
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import uuid

import pytest

from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.chat import ChatStore
from bugbounty_ai.persistence.chat_migration import restore_pre_v16


# Ephemeral redaction input, never provisioned as a service credential.
_SYNTHETIC_CREDENTIAL = uuid.uuid4().hex

def archive():
    return {"projects": [{"id": "p-test", "name": "Local research"}], "activeId": "c-test",
            "conversations": [{"id": "c-test", "projectId": "p-test", "title": "Network task", "updatedAt": "2026-09-28T00:00:00Z",
                "taskState": {"messages": [
                    {"id": "m-user", "role": "operator", "text": ('Kali IP göster password=' + _SYNTHETIC_CREDENTIAL), "timestamp": "12:00:00"},
                    {"id": "m-nova", "role": "nova", "text": "Completed", "timestamp": "12:00:01",
                     "proposalActionable": True, "proposal": {"status": "PROPOSED", "proposal_id": (_SYNTHETIC_CREDENTIAL + '-proposal'), "capability": "system.network_summary", "args": ["-brief", "address"]},
                     "result": {"task_id": "t-test", "session_id": "s-test", "capability": "system.network_summary", "status": "COMPLETED",
                        "stdout": "eth0 UP 192.0.2.8/24", "summary": "IP summary", "interfaces": [], "approval_id": (_SYNTHETIC_CREDENTIAL + '-approval'), "viewer_token": (_SYNTHETIC_CREDENTIAL + '-viewer')}}
                ]}}]}


def seed_v15(path):
    conn = sqlite3.connect(path)
    conn.executescript(db._SCHEMA)
    conn.execute("INSERT INTO schema_meta VALUES ('schema_version','15')")
    conn.execute("PRAGMA user_version=15")
    conn.execute("INSERT INTO sessions VALUES ('s-test','LIVE','STOPPED','now','now','kali:system','v1')")
    conn.commit()
    conn.close()


def test_v15_upgrade_backup_and_relationships(tmp_path):
    path = tmp_path / "test.db"
    seed_v15(path)
    conn = db.connect(str(path))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    assert conn.execute("SELECT state FROM sessions WHERE session_id='s-test'").fetchone()[0] == "STOPPED"
    backup = sqlite3.connect(str(path) + ".pre-v16.bak")
    assert backup.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == "15"
    backup.close()
    store = ChatStore(conn)
    store.save(archive())
    loaded = store.load()
    message = loaded["conversations"][0]["taskState"]["messages"][-1]
    assert message["result"]["stdout"] == "eth0 UP 192.0.2.8/24"
    assert not message["proposalActionable"]
    assert "proposal_id" not in message["proposal"]
    assert _SYNTHETIC_CREDENTIAL not in json.dumps(loaded)
    assert conn.execute("SELECT session_id FROM chat_tasks").fetchone()[0] == "s-test"
    moved = copy.deepcopy(archive())
    moved["projects"].append({"id": "p-other", "name": "Other"})
    moved["conversations"][0]["projectId"] = "p-other"
    with pytest.raises(ValueError, match="binding"):
        store.save(moved)
    assert store.load()["conversations"][0]["projectId"] == "p-test"
    conn.close()


def test_failed_migration_is_atomic(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    seed_v15(path)
    monkeypatch.setattr(db, "_CHAT_SCHEMA", "CREATE TABLE partial(x); INVALID SQL;")
    with pytest.raises(sqlite3.Error):
        db.connect(str(path))
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == "15"
    assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='partial'").fetchone()
    conn.close()


def test_offline_rollback_retains_v16_snapshot(tmp_path):
    path = tmp_path / "test.db"
    seed_v15(path)
    conn = db.connect(str(path))
    ChatStore(conn).save(archive())
    conn.close()
    restore_pre_v16(path)
    old = sqlite3.connect(path)
    assert old.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0] == "15"
    old.close()
    snapshot = sqlite3.connect(str(path) + ".v16-rollback.bak")
    assert snapshot.execute("SELECT text FROM chat_messages WHERE message_id='m-nova'").fetchone()[0] == "Completed"
    snapshot.close()


def launch(path, control):
    env = {**os.environ, "NOVA_DB_PATH": str(path), "NOVA_CONTROL_DIR": str(control)}
    child = subprocess.Popen([sys.executable, "-u", "-m", "bugbounty_ai.app.desktop_backend"],
                             env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = child.stdout.readline()
    if not line:
        child.wait(timeout=10)
        raise RuntimeError("Backend startup failed: " + child.stderr.read())
    handshake = json.loads(line)
    return child, handshake


def request(handshake, method, path, payload=None):
    port = handshake["port"]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, json.dumps(payload) if payload else None,
                 {"Authorization": "Bearer " + handshake["token"], "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
    response = conn.getresponse()
    status, data = response.status, json.loads(response.read())
    conn.close()
    return status, data


def stop(child):
    child.stdin.close()
    child.wait(timeout=15)
    assert child.returncode == 0
    child.stdout.close()
    child.stderr.close()


def test_backend_process_restart_restores_sqlite_and_refuses_old_proposal(tmp_path):
    path, control = tmp_path / "nova.db", tmp_path / "control"
    seed_v15(path)
    first, handshake = launch(path, control)
    try:
        assert request(handshake, "POST", "/api/chat/archive", {"archive": archive()}) == (200, {"saved": True})
    finally:
        stop(first)
    second, handshake = launch(path, control)
    try:
        status, body = request(handshake, "GET", "/api/chat/archive")
        assert status == 200
        history = body["archive"]
        assert history["projects"][0]["name"] == "Local research"
        state = history["conversations"][0]["taskState"]
        assert state["result"]["stdout"] == "eth0 UP 192.0.2.8/24"
        assert not state["messages"][-1]["proposalActionable"]
        status, body = request(handshake, "POST", "/api/task/execute", {
            "task_text": "Kali IP göster", "capability": "system.network_summary", "approval_granted": True,
            "proposal_id": (_SYNTHETIC_CREDENTIAL + '-proposal')})
        assert status in (400, 409)
        assert body["error"]["code"] in ("VALIDATION_ERROR", "OPERATIONAL_ERROR")
    finally:
        stop(second)


def test_old_proposal_cannot_execute_with_valid_running_session(tmp_path):
    from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _make_test_server, _create_running_session, _http_call
    class NeverRun:
        def execute_network_summary(self, *args, **kwargs):
            raise AssertionError("Historical proposal reached guest executor")
    server, path, settings, policy = _make_test_server(tmp_path, task_runner=NeverRun())
    try:
        sid = _create_running_session(path, settings, policy)
        status, body = _http_call(server, "POST", "/api/task/execute", {
            "session_id": sid, "task_text": "Kali IP göster", "capability": "system.network_summary",
            "approval_granted": True, "proposal_id": "historical-proposal"})
        assert status == 400 and body["error"]["code"] == "VALIDATION_ERROR"
    finally:
        server.stop()


def test_upgrade_reopen_is_idempotent_and_retains_backup(tmp_path):
    path = tmp_path / "repeat.db"
    seed_v15(path)
    conn = db.connect(str(path))
    ChatStore(conn).save(archive())
    baseline = ChatStore(conn).load()
    conn.close()
    backup = path.with_name(path.name + ".pre-v16.bak")
    original = backup.read_bytes()
    for _ in range(3):
        conn = db.connect(str(path))
        assert ChatStore(conn).load() == baseline
        assert conn.execute("SELECT count(*) FROM chat_conversations").fetchone()[0] == 1
        assert conn.execute("SELECT state FROM sessions WHERE session_id='s-test'").fetchone()[0] == "STOPPED"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
        conn.close()
        assert backup.read_bytes() == original


def test_incremental_archive_preserves_order_and_historical_authority(tmp_path):
    conn=db.connect(str(tmp_path/'nova.db'))
    store=ChatStore(conn)
    original=archive()
    for m in original['conversations'][0]['taskState']['messages']:
        m.pop('result',None)
    for position,message in enumerate(original['conversations'][0]['taskState']['messages']):
        batch=copy.deepcopy(original)
        batch['conversations'][0]['taskState']={'messageOffset':position,'messages':[message]}
        store.save(batch)
    restored=store.load()['conversations'][0]['taskState']['messages']
    assert [m['id'] for m in restored]==['m-user','m-nova']
    assert all(m['proposalActionable'] is False for m in restored)
    assert 'proposal_id' not in restored[1]['proposal']
    for offset in (-1, True, 5001):
        batch['conversations'][0]['taskState']['messageOffset']=offset
        with pytest.raises(ValueError):store.save(batch)
    assert len(store.load()['conversations'][0]['taskState']['messages'])==2
    conn.close()
