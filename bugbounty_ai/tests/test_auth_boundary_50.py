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
@pytest.mark.parametrize("layout", ["classic", "portal", "vault"])
@pytest.mark.parametrize("variant,expected", [("vulnerable", "MACHINE_REPRODUCED"), ("fixed", "NO_FINDING")])
def test_owned_auth_boundary_repeated_without_false_positive(tmp_path, variant, expected, layout):
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server.start()
    try:
        assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        status, urls = _http_call(server, "POST", "/api/lab/local", {"auth_boundary": variant, "layout": layout})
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
        assert server._local_lab.hits.count(server._local_lab.private_path) == 2
        assert server._local_lab.hits.count(server._local_lab.public_path) == 1
        assert server._local_lab.credentialed_requests == []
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
                receipt = conn.execute("SELECT seq,details FROM audit_events WHERE session_id=? AND action='fixture.anonymous_receipt'",
                                       (result["session_id"],)).fetchone()
                receipt_details = json.loads(receipt[1])
                conn.execute("UPDATE audit_events SET details=? WHERE seq=?",
                             (json.dumps({**receipt_details, "credentialed_hits": 1}), receipt[0]))
                conn.commit()
                assert not store._verify_owned_fixture_proof(real_finding, real_finding.gate.automated_fixture_proof)
                conn.execute("UPDATE audit_events SET details=? WHERE seq=?", (receipt[1], receipt[0]))
                policy_row = conn.execute("SELECT p.program,p.policy_version,p.raw_policy FROM program_policies p JOIN research_sessions s ON s.program=p.program AND s.policy_version=p.policy_version WHERE s.session_id=?",
                                          (result["session_id"],)).fetchone()
                raw_policy = json.loads(policy_row[2])
                raw_policy["metadata"]["source_rules"]["testing_rules"] = [
                    r for r in raw_policy["metadata"]["source_rules"]["testing_rules"]
                    if r["category"] != "private_resource_expectation"]
                conn.execute("UPDATE program_policies SET raw_policy=? WHERE program=? AND policy_version=?",
                             (json.dumps(raw_policy), policy_row[0], policy_row[1]))
                conn.commit()
                assert not store._verify_owned_fixture_proof(real_finding, real_finding.gate.automated_fixture_proof)
                conn.execute("UPDATE program_policies SET raw_policy=? WHERE program=? AND policy_version=?",
                             (policy_row[2], policy_row[0], policy_row[1]))
                conn.commit()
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
@pytest.mark.parametrize("fault", ["public_contains_private", "independent_response_changed", "independent_redirect"])
def test_ambiguous_private_record_does_not_confirm(tmp_path, monkeypatch, fault):
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server.start()
    try:
        assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        urls = _http_call(server, "POST", "/api/lab/local",
                          {"auth_boundary": "vulnerable", "layout": "portal"})[1]
        lab = server._local_lab
        if fault == "public_contains_private":
            lab.public_body = f"<html><body>Public {lab.private_record}</body></html>"
        else:
            original = ToolAdapter.prepare_experiment
            def change_at_recheck(adapter, binding, **kwargs):
                if kwargs["hypothesis"].statement.startswith("Independently repeat"):
                    if fault == "independent_redirect":
                        lab.private_redirect = lab.public_path
                    else:
                        lab.private_body = '<html><body>Anonymous generic page</body></html>'
                return original(adapter, binding, **kwargs)
            monkeypatch.setattr(ToolAdapter, "prepare_experiment", change_at_recheck)
        task_text = f"{urls['program_url']} programını oku ve yerel hedefte araştırma yap"
        proposal = _http_call(server, "POST", "/api/task/interpret",
                              {"task_text": task_text, "conversation_id": "c-local"})[1]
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
        assert result["outcome_assessment"]["machine_assessment"] == "INCONCLUSIVE"
        assert "Doğrulanmış bulgu: 0" in result["report"]
        assert lab.hits.count(lab.private_path) == 2
        assert lab.hits.count(lab.public_path) >= 1
        assert lab.credentialed_requests == []
        conn = db.connect(config.db_path)
        try:
            assert conn.execute("SELECT count(*) FROM findings WHERE session_id=? AND status='CONFIRMED'",
                                (result["session_id"],)).fetchone()[0] == 0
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
        assert server._local_lab.hits.count(server._local_lab.private_path) == 1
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
