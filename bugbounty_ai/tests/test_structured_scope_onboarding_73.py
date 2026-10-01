"""End-to-end: a real-shaped HTML scope TABLE onboarded through the production
rules pipeline (acquire -> bundle -> extract -> proposal/card), proving the
structured-scope format works and that reviewing sources sends 0 active requests
to the target application.

Reuses the owned loopback document harness from test_linked_program_sources_48.
No external network, no active target traffic.
"""
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.app.local_lab import LocalResearchLab
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


def _table_pages(doc, *, labelled=True):
    rows = (f'<tr><td>{doc.target_url}</td><td>In scope</td></tr>'
            f'<tr><td>{doc.target_url}excluded</td><td>Out of scope</td></tr>') if labelled else \
           f'<tr><td>{doc.target_url}</td><td>Team A</td></tr>'
    head = '<tr><th>Asset</th><th>Scope</th></tr>' if labelled else '<tr><th>Name</th><th>Owner</th></tr>'
    return {
        "/program": '<html><a href="/scope">Scope</a><a href="/rules">Testing rules</a></html>',
        "/scope": f"<html><body><h2>Targets</h2><table>{head}{rows}</table></body></html>",
        "/rules": "Allowed actions\nobserve.response\nRules of engagement\nNo automated scanning\nNo data modification\n",
    }


def _interpret(srv, url):
    text = "Kali'de programı incele ve yerel araştırma raporu hazırla: " + url
    code, proposal = _http_call(srv, "POST", "/api/task/interpret",
                                {"task_text": text, "conversation_id": "c-local"})
    assert code == 200, proposal
    return text, proposal


def test_html_table_scope_is_onboarded_with_provenance_zero_target_hits(tmp_path):
    doc = LocalResearchLab().start()
    doc.document_pages = _table_pages(doc, labelled=True)
    srv = build_server(BackendConfig(db_path=str(tmp_path / "nova.db"),
                                     control_dir=str(tmp_path / "control"))).start()
    try:
        assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        _, proposal = _interpret(srv, doc.program_url)
        assert proposal["status"] == "PROPOSED", proposal
        assets = proposal["candidate_policy"]["candidate_assets"]
        in_scope = [a for a in assets if a["in_scope"]]
        out_scope = [a for a in assets if not a["in_scope"]]
        assert any("127.0.0.1" in a["normalized_value"] for a in in_scope)
        assert any("excluded" in a["normalized_value"] for a in out_scope)
        # Scope came from the table, with a row-level locator and a source hash.
        assert any(a["provenance"]["source_location"].startswith("table:") for a in in_scope)
        docs = proposal["source_acquisition"]["documents"]
        assert all(d["content_hash"] and d["fetched_at"] for d in docs)
        # Reviewing the program sources sent ZERO requests to the target app.
        assert doc.hits == []
    finally:
        srv.stop(); doc.stop()


def test_unlabelled_scope_table_does_not_open_active_research(tmp_path):
    doc = LocalResearchLab().start()
    doc.document_pages = _table_pages(doc, labelled=False)
    srv = build_server(BackendConfig(db_path=str(tmp_path / "nova.db"),
                                     control_dir=str(tmp_path / "control"))).start()
    try:
        assert _http_call(srv, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        _, proposal = _interpret(srv, doc.program_url)
        # An unlabelled table yields no scope and an ambiguity -> no active option.
        assert proposal["status"] == "CLARIFICATION_REQUIRED", proposal
        assert proposal["candidate_policy"]["ambiguities"]
        assert [a for a in proposal["candidate_policy"]["candidate_assets"] if a["in_scope"]] == []
        assert doc.hits == []
    finally:
        srv.stop(); doc.stop()
