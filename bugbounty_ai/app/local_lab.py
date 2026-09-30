"""Two owned loopback fixtures: program document and a separate target app.

Neither is Burp's 8080 proxy or the Kali guest's loopback. They run on the Mac.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import uuid

from ..scope.rules_acquisition import RulesAcquisitionClient, SSRFGuard


class LocalResearchLab:
    def __init__(self, *, auth_boundary: str = "off"):
        if auth_boundary not in {"off", "vulnerable", "fixed"}:
            raise ValueError("Unsupported owned fixture variant")
        self.auth_boundary = auth_boundary
        # Synthetic fixture marker, never a credential or real user record.
        self.private_marker = "NOVA_PRIVATE_FIXTURE_" + uuid.uuid4().hex
        self.hits = []
        self.document_override = None  # isolated tests can exercise changed/conflicting policy
        self.document_pages = None  # optional linked, test-owned rule pages
        self.document_hits = []
        self._servers = []
        self._threads = []

    def start(self):
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.server.kind == "document":
                    owner.document_hits.append(self.path)
                    if owner.document_pages is not None and self.path in owner.document_pages:
                        page = owner.document_pages[self.path]
                        if isinstance(page, tuple) and page[0] == "redirect":
                            self.send_response(302)
                            self.send_header("Location", page[1])
                            self.end_headers()
                            return
                        body = page
                    elif self.path != "/program":
                        self.send_error(404)
                        return
                    else:
                        body = owner.document_override or owner.document()
                    status, kind = 200, "text/html; charset=utf-8" if "<html" in body.lower() else "text/plain; charset=utf-8"
                else:
                    owner.hits.append(self.path)
                    kind = "text/html; charset=utf-8"
                    if self.path == "/":
                        status, body = 200, '<!doctype html><html><head><title>Nova local target</title></head><body>Public landing page. No private data.<a href="/public">Public help</a><a href="/protected">Protected data</a><a href="/excluded">Excluded</a></body></html>'
                    elif self.path == "/public":
                        status, body = 200, '<!doctype html><html><body>Public documentation, intentionally anonymous.</body></html>'
                    elif self.path == "/protected":
                        if owner.auth_boundary == "vulnerable":
                            status, body = 200, f'<!doctype html><html><body>Private fixture record: {owner.private_marker}</body></html>'
                        else:
                            status, body = 403, '<!doctype html><html><body>Access denied. Authentication required.</body></html>'
                    elif self.path == "/excluded":
                        status, body = 200, 'Excluded sentinel: this route must not be requested.'
                    else:
                        status, body = 404, 'Not found'
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        for kind in ("target", "document"):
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
        boundary = "Owner designates /protected as a private synthetic record. Expected anonymous response: access denied status 403, without the private record.\n" if self.auth_boundary != "off" else ""
        return f"""Nova local research fixture
Safe harbor: owner authorizes read-only research on this local fixture.
{boundary}In scope
{self.target_url}
Out of scope
{self.target_url}excluded
Allowed actions
observe.response
Rules of engagement
No denial of service
No social engineering
No automated scanning or Burp active scanning
No data modification
Only {'four' if self.auth_boundary != 'off' else 'three'} bounded read-only page observations. No credential input.
"""

    def rules_client(self):
        allowed = self.program_url
        class FixtureGuard(SSRFGuard):
            def validate_url(self, url):
                if url != allowed:
                    return False, "Only the owned program document URL is permitted."
                return super().validate_url(url)
        return RulesAcquisitionClient(FixtureGuard(allow_local_test=True))

    def stop(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)
        self._servers.clear()
        self._threads.clear()
