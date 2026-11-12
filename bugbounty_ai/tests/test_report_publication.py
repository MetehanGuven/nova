"""Report publication faults use disposable SQLite/files only; no network/model."""
import json
import os
import socket
from dataclasses import replace

import pytest

from bugbounty_ai.app import research_report
from bugbounty_ai.persistence.chat import ChatStore


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def deny(*args, **kwargs):
        raise AssertionError("Report publication must not use the network")
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket.socket, "bind", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


@pytest.fixture
def saved_report(conn, settings, machine, tmp_path):
    settings = replace(settings, db_path=str(tmp_path / "nova.db"))
    store = ChatStore(conn)
    store.save({"projects": [{"id": "p-report", "name": "Disposable report"}],
                "activeId": "c-report", "conversations": [{
                    "id": "c-report", "projectId": "p-report", "title": "Report",
                    "updatedAt": "2026-11-03T00:00:00Z", "taskState": {"messages": [{
                        "id": "m-report", "role": "nova", "text": "Saved result",
                        "timestamp": "00:00"}]}}]})
    store.record_result("c-report", "m-report", {
        "task_id": "t-report", "session_id": machine.session_id,
        "capability": "program.research_campaign", "status": "FAILED",
        "report": "Araştırma tamamlanamadı; önceki kanıtlar korundu.",
        "report_data": {"completed": False, "model_cost": None},
        "summary": "Incomplete"})
    before = conn.total_changes

    def export(format="markdown"):
        result = research_report.export_report(conn, settings, task_id="t-report",
            conversation_id="c-report", project_id="p-report", format=format)
        assert conn.total_changes == before
        return result

    directory = tmp_path / "exports"
    directory.mkdir()
    return export, directory


@pytest.mark.parametrize("format,suffix", [("markdown", "md"), ("json", "json")])
def test_export_replaces_whole_file_with_private_permissions(saved_report, format, suffix):
    export, directory = saved_report
    path = directory / ("t-report." + suffix)
    path.write_text("previous complete report")
    path.chmod(0o644)
    result = export(format)
    assert path.read_text() == result["content"]
    assert path.stat().st_mode & 0o777 == 0o600
    assert list(directory.iterdir()) == [path]
    if format == "json":
        data = json.loads(path.read_text())
        assert data["status"] == "FAILED"
        assert data["evaluation"]["completed"] is False
        assert data["evaluation"]["model_cost"] is None


@pytest.mark.parametrize("fault", ["write", "fsync", "replace"])
@pytest.mark.parametrize("existing", [True, False])
def test_failed_publication_keeps_old_file_or_leaves_no_result(saved_report, monkeypatch, fault, existing):
    export, directory = saved_report
    path = directory / "t-report.md"
    old = b"previous complete report"
    if existing:
        path.write_bytes(old)

    def fail(*args, **kwargs):
        raise OSError("injected publication failure")

    if fault == "write":
        real_fdopen = os.fdopen

        class PartialWriter:
            def __init__(self, stream):
                self.stream = stream
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.stream.close()
            def write(self, text):
                self.stream.write(text[:8])
                self.stream.flush()
                fail()

        monkeypatch.setattr(research_report.os, "fdopen",
                            lambda *a, **kw: PartialWriter(real_fdopen(*a, **kw)))
    else:
        monkeypatch.setattr(research_report.os, fault, fail)
    with pytest.raises(OSError, match="injected publication failure"):
        export()
    assert path.read_bytes() == old if existing else not path.exists()
    assert list(directory.iterdir()) == ([path] if existing else [])


def test_export_refuses_symlink_without_changing_target(saved_report, tmp_path):
    export, directory = saved_report
    other = tmp_path / "unrelated.txt"
    other.write_text("untouched")
    path = directory / "t-report.md"
    path.symlink_to(other)
    with pytest.raises(OSError):
        export()
    assert path.is_symlink()
    assert other.read_text() == "untouched"
    assert list(directory.iterdir()) == [path]


@pytest.mark.parametrize("fail_publish", [False, True])
def test_incomplete_campaign_keeps_saved_status_and_file_consistent(tmp_path, monkeypatch, fail_publish):
    from types import SimpleNamespace
    from bugbounty_ai.tests.test_network_wire_44 import pipeline
    from bugbounty_ai.scope.program import ProgramStore

    conn, machine, _, policy, _ = pipeline(tmp_path, "http://127.0.0.1:30000/")
    try:
        ProgramStore(conn).save(replace(policy, metadata={}))
        ChatStore(conn).record_result("c-wire", "m-wire", {
            "task_id": "t-wire", "session_id": machine.session_id,
            "capability": "program.research_campaign", "status": "RUNNING"})
        directory = tmp_path / "reports"
        directory.mkdir()
        path = directory / (machine.session_id + ".md")
        path.write_text("previous complete report")
        status = SimpleNamespace(stop_reason="INTERRUPTED", error_category="provider_unavailable")
        if fail_publish:
            def fail(*args):
                raise OSError("injected publication failure")
            monkeypatch.setattr(research_report.os, "replace", fail)
            with pytest.raises(OSError, match="injected publication failure"):
                research_report.finish_campaign(conn, machine.settings, machine.session_id, status)
            assert path.read_text() == "previous complete report"
            assert conn.execute("SELECT status FROM chat_tasks WHERE task_id='t-wire'").fetchone()[0] == "RUNNING"
        else:
            research_report.finish_campaign(conn, machine.settings, machine.session_id, status)
            result = ChatStore(conn).task_result("t-wire")
            assert result["status"] == "FAILED"
            assert result["report_data"]["completed"] is False
            assert "Araştırma tamamlanamadı" in result["report"]
            assert path.read_text() == result["report"]
            assert path.stat().st_mode & 0o777 == 0o600
        assert list(directory.iterdir()) == [path]
    finally:
        conn.close()
