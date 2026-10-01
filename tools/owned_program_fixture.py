"""Disposable two-origin owned program and target for packaged GUI acceptance.

No external network. Writes only a bounded request ledger in its chosen root.
Change root/revision from v1 to v2 to simulate a program rule update.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import signal
import threading


def serve(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    revision = root / "revision"
    revision.write_text("v1")
    ledger = root / "target-requests.json"
    ledger.write_text("[]")
    lock = threading.Lock()
    stop = threading.Event()
    target_url = ""

    class TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            with lock:
                rows = json.loads(ledger.read_text())
                rows.append({"method": self.command, "path": self.path})
                ledger.write_text(json.dumps(rows))
            status = 403 if self.path == "/protected" else 200
            body = b"Access denied" if status == 403 else b"Owned local public page"
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_url = f"http://127.0.0.1:{target.server_port}/"

    class ProgramHandler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == "/program":
                body = b'<html><a href="/scope">Scope</a><a href="/rules">Testing rules</a></html>'
            elif self.path == "/scope":
                body = (f"In scope\n{target_url}\nOut of scope\n{target_url}excluded\n"
                        f"Document revision: {revision.read_text().strip()}\n").encode()
            elif self.path == "/rules":
                body = b"Allowed actions\nobserve.response\nRules of engagement\nNo data modification\n"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if self.path == "/program" else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    program = ThreadingHTTPServer(("127.0.0.1", 0), ProgramHandler)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (target, program)]
    for thread in threads:
        thread.start()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    print(json.dumps({"program_url": f"http://127.0.0.1:{program.server_port}/program",
                      "target_url": target_url, "root": str(root)}), flush=True)
    stop.wait()
    for server in (program, target):
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    serve(parser.parse_args().root)
