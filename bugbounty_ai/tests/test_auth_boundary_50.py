"""Owned vulnerable/fixed fixture through production task HTTP and Browser gates."""
import json
import os
import time
from pathlib import Path

import pytest

from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.persistence import db
from bugbounty_ai.research.finding import FindingGateError, FindingStore
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from bugbounty_ai.tools.adapter import ToolAdapter


@pytest.mark.skipif(os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1", reason="owned local Chrome opt-in")
@pytest.mark.parametrize("variant,expected", [("vulnerable", "MACHINE_REPRODUCED"), ("fixed", "NO_FINDING")])
def test_owned_auth_boundary_repeated_without_false_positive(tmp_path, variant, expected):
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server.start()
    try:
        assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        status, urls = _http_call(server, "POST", "/api/lab/local", {"auth_boundary": variant})
        assert status == 200
        task_text = f"{urls['program_url']} programını oku ve yerel hedefte araştırma yap"
        status, proposal = _http_call(server, "POST", "/api/task/interpret",
            {"task_text": task_text, "conversation_id": "c-local"})
        assert status == 200 and proposal["status"] == "PROPOSED", proposal
        status, result = _http_call(server, "POST", "/api/task/execute", {
            "task_text": task_text, "proposal_id": proposal["proposal_id"],
            "capability": "program.research_campaign", "approval_granted": True,
            "conversation_id": "c-local", "message_id": "m-plan"})
        assert status == 200, result
        deadline = time.monotonic() + 50
        while result["status"] == "RUNNING" and time.monotonic() < deadline:
            time.sleep(.1)
            status, result = _http_call(server, "POST", "/api/task/status", {"task_id": result["task_id"]})
            assert status == 200
        assert result["status"] == "COMPLETED", result.get("report", result)
        assert result["outcome_assessment"]["machine_assessment"] == expected
        assert "Kural belgesi:" in result["report"] and "private synthetic record" in result["report"]
        assert f"Doğrulanmış bulgu: {1 if variant == 'vulnerable' else 0}" in result["report"]
        assert server._local_lab.hits.count("/protected") == 2
        assert "/excluded" not in server._local_lab.hits
        conn = db.connect(config.db_path)
        try:
            row = conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='fixture.auth_boundary_assessment'", (result["session_id"],)).fetchone()
            assert json.loads(row[0])["status"] == expected
            findings = conn.execute("SELECT status,evidence_refs FROM findings WHERE session_id=? AND vuln_class='UNAUTHORIZED_DATA_EXPOSURE'", (result["session_id"],)).fetchall()
            if variant == "vulnerable":
                assert len(findings) == 1 and findings[0][0] == "CONFIRMED"
                assert len(json.loads(findings[0][1])) == 2
                store = FindingStore(conn, result["session_id"])
                finding = next(f for f in store.all() if f.vuln_class == "UNAUTHORIZED_DATA_EXPOSURE")
                forged = finding.gate
                forged.automated_fixture_proof = {"scheme": "forged"}
                with pytest.raises(FindingGateError):
                    store.set_gate(finding.finding_id, forged)
                real_finding = store.get(finding.finding_id)
                assert store._verify_owned_fixture_proof(real_finding, real_finding.gate.automated_fixture_proof)
                first_artifact = json.loads(row[0])["artifact_ids"][0]
                conn.execute("UPDATE web_artifacts SET body='tampered' WHERE artifact_id=?", (first_artifact,))
                conn.commit()
                assert not store._verify_owned_fixture_proof(real_finding, real_finding.gate.automated_fixture_proof)
            else:
                assert findings == []
        finally:
            conn.close()
    finally:
        server.stop()


@pytest.mark.skipif(os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1", reason="owned local Chrome opt-in")
@pytest.mark.parametrize("interruption", ["stop", "emergency"])
def test_stop_before_independent_send_reaches_no_second_request(tmp_path, monkeypatch, interruption):
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server.start()
    original = ToolAdapter.prepare_experiment
    def stop_at_recheck(adapter, binding, **kwargs):
        if kwargs["hypothesis"].statement.startswith("Independently repeat"):
            if interruption == "stop":
                server._worker.stop(adapter._sid)
            else:
                Path(config.control_dir, "EMERGENCY_GLOBAL").write_text("owned disposable test flag")
        return original(adapter, binding, **kwargs)
    monkeypatch.setattr(ToolAdapter, "prepare_experiment", stop_at_recheck)
    try:
        assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        urls = _http_call(server, "POST", "/api/lab/local", {"auth_boundary": "vulnerable"})[1]
        task_text = f"{urls['program_url']} programını oku ve yerel hedefte araştırma yap"
        proposal = _http_call(server, "POST", "/api/task/interpret", {"task_text": task_text, "conversation_id": "c-local"})[1]
        assert proposal["status"] == "PROPOSED"
        status, result = _http_call(server, "POST", "/api/task/execute", {
            "task_text": task_text, "proposal_id": proposal["proposal_id"],
            "capability": "program.research_campaign", "approval_granted": True,
            "conversation_id": "c-local", "message_id": "m-plan"})
        assert status == 200
        deadline = time.monotonic() + 50
        while result["status"] == "RUNNING" and time.monotonic() < deadline:
            time.sleep(.1)
            result = _http_call(server, "POST", "/api/task/status", {"task_id": result["task_id"]})[1]
        assert result["status"] == "FAILED"
        assert server._local_lab.hits.count("/protected") == 1
        assert "/excluded" not in server._local_lab.hits
        conn = db.connect(config.db_path)
        try:
            assert conn.execute("SELECT count(*) FROM findings WHERE session_id=? AND vuln_class='UNAUTHORIZED_DATA_EXPOSURE'", (result["session_id"],)).fetchone()[0] == 0
            clearances = conn.execute("SELECT count(*) FROM gate_clearances WHERE session_id=?", (result["session_id"],)).fetchone()[0]
            assert clearances == (3 if interruption == "stop" else 4)
            if interruption == "emergency":
                decisions = [json.loads(r[0]) for r in conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='network.send_decision'", (result["session_id"],))]
                assert any(d["control"] == "emergency" and not d["allowed"] for d in decisions)
        finally:
            conn.close()
    finally:
        server.stop()
