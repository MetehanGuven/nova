"""Linked official-rule revision and zero-target-hit denial tests on owned loopback."""
import os
import time
from dataclasses import replace
import pytest
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.app.local_lab import LocalResearchLab
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from bugbounty_ai.tests.test_production_burp_campaign_47 import owned_program
from bugbounty_ai.persistence import db


def linked_pages(doc):
    return {
        "/program": '<html><a href="/scope-link">Scope</a><a href="/rules">Testing rules</a></html>',
        "/scope-link": ("redirect", "/scope"),
        "/scope": f"In scope\n{doc.target_url}\nOut of scope\n{doc.target_url}excluded\n",
        "/rules": "Allowed actions\nobserve.response\nRules of engagement\nNo automated scanning\nNo data modification\n",
    }


def _interpret(srv, url):
    text = "Kali'de programı incele ve yerel araştırma raporu hazırla: " + url
    code, proposal = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text, "conversation_id": "c-local"})
    assert code == 200, proposal
    return text, proposal


def test_linked_scope_rule_provenance_redirect_and_change_before_approval(tmp_path):
    doc = LocalResearchLab().start()
    doc.document_pages = linked_pages(doc)
    srv = build_server(BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))).start()
    try:
        assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        text, proposal = _interpret(srv, doc.program_url)
        assert proposal["status"] == "PROPOSED", proposal
        documents = proposal["source_acquisition"]["documents"]
        assert [d["url"].rsplit("/", 1)[-1] for d in documents] == ["program", "scope-link", "rules"]
        assert documents[1]["final_url"].endswith("/scope")
        assert documents[1]["redirect_history"]
        assert all(d["content_hash"] and d["fetched_at"] for d in documents)
        assert {a["provenance"]["source_id"] for a in proposal["candidate_policy"]["candidate_assets"]} == {doc.program_url.replace("/program", "/scope-link")}
        assert proposal["candidate_policy"]["testing_rules"][0]["provenance"]["source_id"].endswith("/rules")
        doc.document_pages["/scope"] = "In scope\nhttp://127.0.0.1:65001/\n"
        code, result = _http_call(srv, "POST", "/api/task/execute", {
            "task_text": text, "proposal_id": proposal["proposal_id"], "capability": "program.research_campaign",
            "approval_granted": True, "conversation_id": "c-local", "message_id": "m-plan"})
        assert code != 200 and "changed" in str(result).lower(), result
        assert doc.hits == []
    finally:
        srv.stop(); doc.stop()


def test_linked_conflict_and_unavailable_source_stop_before_target(tmp_path):
    doc = LocalResearchLab().start()
    doc.document_pages = linked_pages(doc)
    srv = build_server(BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))).start()
    try:
        assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        doc.document_pages["/rules"] += "Out of scope\n" + doc.target_url + "\n"
        _, proposal = _interpret(srv, doc.program_url)
        assert proposal["status"] == "CLARIFICATION_REQUIRED"
        assert proposal["candidate_policy"]["conflicts"]
        doc.document_pages["/rules"] = "Allowed actions\nobserve.response\n"
        doc.document_pages.pop("/scope")
        _, proposal = _interpret(srv, doc.program_url)
        assert proposal["status"] == "CLARIFICATION_REQUIRED"
        assert doc.hits == []
        doc.document_pages["/scope-link"] = ("redirect", doc.target_url + "excluded")
        _, proposal = _interpret(srv, doc.program_url)
        assert proposal["status"] == "CLARIFICATION_REQUIRED"
        assert doc.hits == []  # Cross-origin rule redirect never reaches the target.
        doc.document_pages["/scope-link"] = ("redirect", "/scope")
        doc.document_pages["/scope"] = linked_pages(doc)["/scope"]
        for restriction in ("No GET requests", "Maximum 2 rps"):
            doc.document_pages["/rules"] = linked_pages(doc)["/rules"] + restriction + "\n"
            _, proposal = _interpret(srv, doc.program_url)
            assert proposal["status"] == "CLARIFICATION_REQUIRED"
            assert any(r["status"] == "UNSUPPORTED" for r in proposal["candidate_policy"]["testing_rules"])
            assert doc.hits == []
        doc.document_pages["/rules"] = linked_pages(doc)["/rules"]
        doc.document_pages["/program"] = linked_pages(doc)["/program"] + "<p>Testing only after a separate agreement.</p>"
        _, proposal = _interpret(srv, doc.program_url)
        assert proposal["status"] == "CLARIFICATION_REQUIRED"
        assert any(r["status"] == "UNSUPPORTED" for r in proposal["candidate_policy"]["testing_rules"])
        assert doc.hits == []
    finally:
        srv.stop(); doc.stop()


@pytest.mark.skipif(os.environ.get("NOVA_TEST_REAL_GUEST_BURP") != "1", reason="Explicit actual Kali/Burp opt-in")
@pytest.mark.parametrize("scenario", ["allowed", "source_narrowed", "out_of_scope"])
def test_linked_sources_actual_kali_burp_wire_counts(tmp_path, monkeypatch, scenario):
    with owned_program(tmp_path / "owned-target") as (doc, receipt):
        doc.document_pages = linked_pages(doc)
        config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
        srv = build_server(config).start()
        try:
            assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
            text, proposal = _interpret(srv, doc.program_url)
            assert proposal["status"] == "PROPOSED", proposal
            from bugbounty_ai.tools.burp_executor import KaliGuestBurpTransport
            original = KaliGuestBurpTransport._dispatch_leg
            def dispatch(self, envelope):
                if scenario == "source_narrowed":
                    doc.document_pages["/scope"] = "In scope\nhttp://127.0.0.1:65001/\n"
                elif scenario == "out_of_scope":
                    envelope = replace(envelope, target_url=envelope.target_url + "excluded").with_computed_hash()
                return original(self, envelope)
            monkeypatch.setattr(KaliGuestBurpTransport, "_dispatch_leg", dispatch)
            code, result = _http_call(srv, "POST", "/api/task/execute", {
                "task_text": text, "proposal_id": proposal["proposal_id"], "capability": "program.research_campaign",
                "approval_granted": True, "conversation_id": "c-local", "message_id": "m-plan"})
            assert code == 200, result
            deadline = time.monotonic() + 80
            while result["status"] == "RUNNING" and time.monotonic() < deadline:
                time.sleep(.5)
                _, result = _http_call(srv, "POST", "/api/task/status", {"task_id": result["task_id"]})
            if result["status"] == "RUNNING":
                import sys
                import traceback
                thread = srv._worker._active_thread
                frame = sys._current_frames().get(thread.ident) if thread else None
                print("worker_stack", [(part.name, part.filename.rsplit("/", 1)[-1], part.lineno)
                    for part in traceback.extract_stack(frame)] if frame else "thread unavailable")
            assert result["status"] == ("COMPLETED" if scenario == "allowed" else "FAILED"), result
            assert receipt()["request_count"] == (1 if scenario == "allowed" else 0), receipt()
            conn = db.connect(config.db_path)
            try:
                from bugbounty_ai.persistence.audit import AuditLog
                assert AuditLog(conn).verify_chain()[0]
                if scenario == "source_narrowed":
                    assert conn.execute("SELECT raw_policy LIKE '%STALE%' FROM program_policies WHERE program=? AND policy_version=?",
                        (doc.program_url, proposal["candidate_policy"]["policy_version"])).fetchone()[0]
                    assert tuple(conn.execute("SELECT state,result_state FROM network_send_permits").fetchone()) == ("DENIED", "NOT_SENT")
            finally:
                conn.close()
            print({"medium": "ACTUAL KALI/BURP linked documents", "scenario": scenario,
                   "target_hits": receipt()["request_count"]})
        finally:
            srv.stop()
