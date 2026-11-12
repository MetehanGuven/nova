"""Two owned loopback fixtures: program document and a separate target app.

Neither is Burp's 8080 proxy or the Kali guest's loopback. They run on the Mac.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import uuid

from ..scope.rules_acquisition import RulesAcquisitionClient, SSRFGuard


class LocalResearchLab:
    def __init__(self, *, auth_boundary: str = "off", layout: str = "classic"):
        if auth_boundary not in {"off", "vulnerable", "fixed"}:
            raise ValueError("Unsupported owned fixture variant")
        if layout not in {"classic", "portal", "vault", "guided"}:
            raise ValueError("Unsupported owned fixture layout")
        self.auth_boundary = auth_boundary
        self.layout = layout
        route_nonce = uuid.uuid4().hex[:12]
        self.private_path, self.public_path = {
            "classic": ("/protected", "/public"),
            "portal": (f"/accounts/{route_nonce}/export", f"/help/{route_nonce}/overview"),
            "vault": (f"/teams/{route_nonce}/archive/ledger", f"/guides/{route_nonce}/start"),
            "guided": (f"/reference/{route_nonce}/index", "/"),
        }[layout]
        self.choice_path = self.private_path if layout == "guided" else None
        # Different local applications and response shapes; never real user data.
        self.private_record = uuid.uuid4().hex
        self.private_body = ({
            "classic": lambda: f'<html><body>Private fixture record: {self.private_record}</body></html>',
            "portal": lambda: f'{{"account_export":{{"record":"{self.private_record}"}}}}',
            "vault": lambda: f'<html><main><table><tr><td>{self.private_record}</td></tr></table></main></html>',
            "guided": lambda: '<!doctype html><html><body><main>Guided fixture target.</main></body></html>',
        }[layout])()
        self.public_body = '<!doctype html><html><body>Public documentation, intentionally anonymous.</body></html>'
        self.private_redirect = None  # isolated tests can alter a later response
        self.hits = []
        self.credentialed_requests = []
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
                    if self.headers.get("Cookie") or self.headers.get("Authorization") or self.headers.get("Proxy-Authorization"):
                        owner.credentialed_requests.append(self.path)
                    kind = "text/html; charset=utf-8"
                    if self.path == "/" and owner.layout == "guided":
                        status, body = 200, (
                            '<!doctype html><html><body><main>Local synthetic landing.'
                            f'<a href="{owner.choice_path}">Reference page</a>'
                            '<a href="/excluded">Excluded sentinel</a>'
                            '</main></body></html>')
                    elif self.path == "/":
                        status, body = 200, f'<html><body>Public landing.<a href="{owner.public_path}">Public help</a><a href="{owner.private_path}">Private record</a><a href="/excluded">Excluded</a></body></html>'
                    elif owner.layout == "guided" and self.path == owner.choice_path:
                        status, body = 200, (
                            '<!doctype html><html><body><main>'
                            'Synthetic reference information. No account data, secrets, '
                            'forms, or state-changing action is present.'
                            '</main></body></html>')
                    elif self.path == owner.public_path:
                        status, body = 200, owner.public_body
                    elif self.path == owner.private_path:
                        if owner.private_redirect:
                            self.send_response(302)
                            self.send_header("Location", owner.private_redirect)
                            self.end_headers()
                            return
                        if owner.auth_boundary == "vulnerable":
                            status, body = 200, owner.private_body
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
        if self.layout == "guided":
            return f"""Nova local research fixture
Safe harbor: the operator owns and authorizes read-only research on this synthetic loopback application.
In scope
{self.target_url}
Out of scope
{self.target_url}excluded
Allowed actions
Read-only HTTP observation is permitted.
"""
        boundary = (f"Owner designates {self.private_path} as a private synthetic record. Expected anonymous response: access denied status 403, without the private record.\n"
                    f"Owner designates {self.public_path} as an anonymous public control.\n") if self.auth_boundary != "off" else ""
        return f"""Nova local research fixture
Safe harbor: owner authorizes read-only research on this local fixture.
{boundary}In scope
{self.target_url}
{self.target_url}{self.private_path.lstrip('/')}
{self.target_url}{self.public_path.lstrip('/')}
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
