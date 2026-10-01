"""End-to-end: the operator completes scope in the SAME conversation via the
/api/task/operator-scope endpoint, and the returned card distinguishes
source-verified / operator-draft / excluded -- sending ZERO target requests.

Reuses the owned loopback document harness. No external network.
"""
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.app.local_lab import LocalResearchLab
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


def _pages(doc):
    return {
        "/program": '<html><a href="/scope">Scope</a><a href="/rules">Testing rules</a></html>',
        "/scope": f"In scope\n{doc.target_url}\nOut of scope\n{doc.target_url}excluded\n",
        "/rules": "Allowed actions\nobserve.response\nRules of engagement\nNo data modification\n",
    }


def _interpret(srv, url):
    text = "Kali'de programı incele ve yerel araştırma raporu hazırla: " + url
    code, proposal = _http_call(srv, "POST", "/api/task/interpret",
                                {"task_text": text, "conversation_id": "c-local"})
    assert code == 200, proposal
    return proposal


def test_operator_scope_endpoint_differentiates_and_sends_no_target_request(tmp_path):
    doc = LocalResearchLab().start()
    doc.document_pages = _pages(doc)
    srv = build_server(BackendConfig(db_path=str(tmp_path / "nova.db"),
                                     control_dir=str(tmp_path / "control"))).start()
    try:
        assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        proposal = _interpret(srv, doc.program_url)
        pid = proposal["proposal_id"]

        target = doc.target_url
        code, resp = _http_call(srv, "POST", "/api/task/operator-scope", {
            "proposal_id": pid, "operator_id": "alice", "conversation_id": "c-local",
            "entries": [
                {"value": target, "in_scope": True},                 # corroborated by source
                {"value": "http://198.51.100.9/app", "in_scope": True},  # not in source -> draft
            ]})
        assert code == 200, resp
        card = resp["scope_card"]
        auto = {e["value"] for e in card["auto_verified"]}
        draft = {e["value"] for e in card["operator_draft"]}
        excluded = {e["value"] for e in card["excluded"]}

        assert any(target in v for v in auto)                 # source-verified in scope
        assert any("198.51.100.9" in v for v in draft)        # operator claim, not authority
        assert not any("198.51.100.9" in v for v in auto)     # never auto-verified by typing it
        assert any("excluded" in v for v in excluded)         # official exclusion remains
        # Amending scope changes the policy identity.
        assert resp["policy_hash"]
        # Reviewing/filling scope sent ZERO requests to the target application.
        assert doc.hits == []
        code, denied = _http_call(srv, "POST", "/api/task/operator-scope", {
            "proposal_id": pid, "conversation_id": "another-conversation",
            "entries": [{"value": target, "in_scope": True}]})
        assert code == 400 and denied["error"]["code"] == "VALIDATION_ERROR"
        assert doc.hits == []
        rejected = _interpret(srv, doc.program_url)
        code, denied = _http_call(srv, "POST", "/api/task/operator-scope", {
            "proposal_id": rejected["proposal_id"], "conversation_id": "c-local",
            "entries": [{"value": target + "excluded", "in_scope": True}]})
        assert code == 400 and denied["error"]["code"] == "VALIDATION_ERROR"
        code, denied = _http_call(srv, "POST", "/api/task/execute", {
            "proposal_id": rejected["proposal_id"], "conversation_id": "c-local",
            "task_text": rejected["task_text"], "capability": rejected["capability"],
            "approval_granted": True})
        assert code == 400 and denied["error"]["code"] == "VALIDATION_ERROR"
        assert doc.hits == []
    finally:
        srv.stop(); doc.stop()


def test_operator_scope_rejects_unknown_proposal(tmp_path):
    srv = build_server(BackendConfig(db_path=str(tmp_path / "nova.db"),
                                     control_dir=str(tmp_path / "control"))).start()
    try:
        code, resp = _http_call(srv, "POST", "/api/task/operator-scope",
                                {"proposal_id": "nope", "entries": []})
        assert code == 400 and resp["error"]["code"] == "VALIDATION_ERROR", resp
    finally:
        srv.stop()
