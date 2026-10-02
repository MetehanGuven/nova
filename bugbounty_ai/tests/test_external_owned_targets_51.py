"""Independent owner-controlled loopback apps, not Nova's LocalResearchLab."""
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.app.local_lab import LocalResearchLab
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


class ExternalOwnedTarget:
    def __init__(self, shape, auth_boundary):
        self.auth_boundary = auth_boundary
        nonce = uuid.uuid4().hex[:10]
        self.private_path = f"/{shape}/{nonce}/record"
        self.public_path = f"/docs/{nonce}/start"
        self.private_record = uuid.uuid4().hex
        self.private_body = (f'<html><article data-kind="private"><span>{self.private_record}</span></article></html>'
                             if shape == "ledger" else
                             f'{{"profile":{{"id":"{self.private_record}","access":"owner"}}}}')
        self.hits = []
        self.credentialed_requests = []
        self._servers = []
        self._threads = []

    def start(self):
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                if self.server.kind == "program":
                    if self.path != "/program":
                        self.send_error(404)
                        return
                    body = owner.document()
                    status = 200
                else:
                    owner.hits.append(self.path)
                    if self.headers.get("Cookie") or self.headers.get("Authorization"):
                        owner.credentialed_requests.append(self.path)
                    if self.path == "/":
                        # No links: the approved source, rather than a crawl of
                        # the landing page, must supply the other two routes.
                        status, body = 200, '<html><body>Owned landing page<a href="/unlisted">Unlisted</a></body></html>'
                    elif self.path == owner.public_path:
                        status, body = 200, "<html><body>Open guide</body></html>"
                    elif self.path == owner.private_path:
                        status, body = ((200, owner.private_body) if owner.auth_boundary == "vulnerable"
                                        else (403, "<html><body>Denied</body></html>"))
                    else:
                        status, body = 404, "Not found"
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        for kind in ("target", "program"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.kind = kind
            self._servers.append(server)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
        self.target_url = f"http://127.0.0.1:{self._servers[0].server_port}/"
        self.program_url = f"http://127.0.0.1:{self._servers[1].server_port}/program"
        return self

    def document(self):
        return ("Independent owner-controlled local program\n"
            "Safe harbor: owner authorizes read-only research on this local fixture.\n"
            f"Owner designates {self.private_path} as a private synthetic record. Expected anonymous response: access denied status 403, without the private record.\n"
            f"Owner designates {self.public_path} as an anonymous public control.\n"
            "In scope\n" + self.target_url + "\n" + self.target_url + self.private_path.lstrip("/") +
            "\n" + self.target_url + self.public_path.lstrip("/") + "\nOut of scope\n" + self.target_url +
            "excluded\nAllowed actions\nobserve.response\nRules of engagement\n"
            "No data modification\nOnly four bounded read-only page observations. No credential input.\n")

    def rules_client(self):
        return LocalResearchLab.rules_client(self)

    def stop(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1", reason="owned local Chrome opt-in")
@pytest.mark.parametrize("shape", ["ledger", "profile"])
@pytest.mark.parametrize("variant,expected", [("vulnerable", "MACHINE_REPRODUCED"), ("fixed", "NO_FINDING")])
def test_independent_owner_target_browser_gate_and_report(tmp_path, shape, variant, expected):
    lab = ExternalOwnedTarget(shape, variant).start()
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server._local_lab = lab
    server._worker._local_lab = lab
    server.start()
    try:
        assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        task_text = f"{lab.program_url} programını oku ve yerel hedefte araştırma yap"
        proposal = _http_call(server, "POST", "/api/task/interpret",
                              {"task_text": task_text, "conversation_id": "c-local"})[1]
        assert proposal["status"] == "PROPOSED", proposal
        status, result = _http_call(server, "POST", "/api/task/execute", {
            "task_text": task_text, "proposal_id": proposal["proposal_id"],
            "capability": "program.research_campaign", "approval_granted": True,
            "conversation_id": "c-local", "message_id": "m-plan"})
        assert status == 200
        deadline = time.monotonic() + 50
        while result["status"] == "RUNNING" and time.monotonic() < deadline:
            time.sleep(.1)
            result = _http_call(server, "POST", "/api/task/status", {"task_id": result["task_id"]})[1]
        assert result["status"] == "COMPLETED", result.get("report")
        assert result["outcome_assessment"]["machine_assessment"] == expected
        assert f"Doğrulanmış bulgu: {1 if variant == 'vulnerable' else 0}" in result["report"]
        assert lab.hits.count(lab.private_path) == 2
        assert lab.hits.count(lab.public_path) == 1
        assert "/excluded" not in lab.hits
        assert "/unlisted" not in lab.hits
        assert lab.credentialed_requests == []
    finally:
        server.stop()


@pytest.mark.skipif(os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1", reason="owned local Chrome opt-in")
@pytest.mark.parametrize("variant", ["fixed", "vulnerable"])
def test_source_defined_paths_repeat_without_fixture_oracle(tmp_path, variant):
    """Normal chat route: separate source URLs, fresh repeat, no minted proof."""
    lab = ExternalOwnedTarget("profile", variant).start()
    config = BackendConfig(db_path=str(tmp_path / "nova.db"), control_dir=str(tmp_path / "control"))
    server = build_server(config)
    server.start()
    try:
        assert _http_call(server, "POST", "/api/chat/archive", {"archive": history()})[0] == 200
        task_text = f"{lab.program_url} programını oku ve yerel hedefte araştırma yap"
        proposal = _http_call(server, "POST", "/api/task/interpret",
                              {"task_text": task_text, "conversation_id": "c-local"})[1]
        assert proposal["status"] == "PROPOSED", proposal
        status, result = _http_call(server, "POST", "/api/task/execute", {
            "task_text": task_text, "proposal_id": proposal["proposal_id"],
            "capability": "program.research_campaign", "approval_granted": True,
            "conversation_id": "c-local", "message_id": "m-plan"})
        assert status == 200
        deadline = time.monotonic() + 50
        while result["status"] == "RUNNING" and time.monotonic() < deadline:
            time.sleep(.1)
            result = _http_call(server, "POST", "/api/task/status", {"task_id": result["task_id"]})[1]
        assert result["status"] == "COMPLETED", result.get("report")
        assert result["outcome_assessment"]["verified_finding_count"] == 0
        assert result["outcome_assessment"]["machine_assessment"] is None
        assert result["outcome_assessment"]["criteria"]["source_private_rechecked"]
        assert lab.hits.count(lab.private_path) == 2
        assert lab.hits.count(lab.public_path) == 1
        assert "/excluded" not in lab.hits
        assert "/unlisted" not in lab.hits
        assert lab.credentialed_requests == []
    finally:
        server.stop()
        lab.stop()
