#!/usr/bin/env python3
"""In-Guest Isolated Loopback HTTP Fixture (Step 35A-R).

Runs inside Kali Linux as an isolated, transient test fixture.
Enforces:
- Binds strictly to 127.0.0.1 on a random high port (ephemeral).
- Accepts ONLY the exact authorized acceptance path.
- Rejects all unexpected paths with 404 Not Found.
- Automatic self-termination after 1 request or safety timeout (default: 20s).
- Records PID identity triple and assigned port to an ephemeral state file.
- Clean exit ensuring zero leaked background processes or sockets.
- Optional redirect mode for testing redirect escape protection.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import sys
import threading
import time


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        # Suppress noisy default logging
        pass

    def do_GET(self) -> None:
        server: FixtureServer = self.server  # type: ignore

        path_only = self.path.split("?")[0]

        # Check if path is expected
        matched = (path_only in server.expected_paths) or ("*" in server.expected_paths)
        if not matched:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"404 Not Found\n")
            server.request_count += 1
            server.record_hit(self.command, self.path)
            if server.request_count >= server.max_requests:
                threading.Thread(target=server.trigger_shutdown, daemon=True).start()
            return

        server.request_count += 1
        server.record_hit(self.command, self.path)
        server.last_headers = dict(self.headers.items())

        # If redirect mode is enabled or path is /redirect, return 302 with Location
        if server.redirect_target or path_only == "/redirect":
            loc = server.redirect_target or "/nova-kali-burp-live-acceptance"
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"Redirecting\n")
        elif path_only in ("/status/403", "/denied"):
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Connection", "close")
            msg = b"403 Forbidden\n"
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
        elif path_only in ("/status/401", "/unauthorized"):
            self.send_response(401)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Connection", "close")
            msg = b"401 Unauthorized\n"
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
        elif path_only == "/large":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Connection", "close")
            # 1 MiB + 1024 bytes
            msg = b"A" * (1048576 + 1024)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-Nova-Fixture", "live-acceptance-fixture")
            self.send_header("Connection", "close")
            if "?" in self.path:
                if "no_reflect" in self.path:
                    msg = b"NOVA_PROBE_NO_REFLECT\n"
                else:
                    msg = f"NOVA_PROBE_RESPONSE: {self.path}\n".encode("utf-8")
            elif path_only.startswith("/resource/"):
                msg = f"NOVA_RESOURCE_CONTENT: {path_only}\n".encode("utf-8")
            elif path_only.startswith("/probe"):
                msg = b"NOVA_PROBE_BASELINE\n"
            else:
                msg = b"NOVA_BURP_ACCEPTANCE_OK\n"
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)

        # Trigger clean server shutdown after processing the required requests
        if server.request_count >= server.max_requests:
            threading.Thread(target=server.trigger_shutdown, daemon=True).start()


class FixtureServer(HTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        expected_paths: list[str],
        redirect_target: str | None = None,
        max_requests: int = 1,
    ) -> None:
        super().__init__(server_address, FixtureHandler)
        self.expected_paths = set(expected_paths)
        self.expected_path = expected_paths[0] if expected_paths else "/nova-kali-burp-live-acceptance"
        self.redirect_target = redirect_target
        self.max_requests = max_requests
        self.request_count = 0
        self.hits = []
        self.counts_file = None
        self.last_headers: dict[str, str] = {}
        self._shutdown_event = threading.Event()

    def record_hit(self, method, path):
        if method is not None:
            self.hits.append({"method": method, "path": path[:2048]})
        if self.counts_file:
            temporary = self.counts_file + ".tmp"
            if os.path.islink(temporary) or os.path.islink(self.counts_file):
                raise ValueError("Counter path is a symlink")
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"request_count": self.request_count, "requests": self.hits}, f)
            os.replace(temporary, self.counts_file)

    def trigger_shutdown(self) -> None:
        time.sleep(0.1)
        self._shutdown_event.set()


def get_boot_id() -> str:
    path = "/proc/sys/kernel/random/boot_id"
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    return ""


def get_process_start_time(pid: int) -> int:
    stat_path = f"/proc/{pid}/stat"
    if os.path.exists(stat_path):
        try:
            with open(stat_path, "r", encoding="utf-8") as f:
                parts = f.read().split()
                if len(parts) > 21:
                    return int(parts[21])
        except (OSError, ValueError):
            pass
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Nova in-guest loopback fixture server")
    parser.add_argument("--path", default="/nova-kali-burp-live-acceptance", help="Authorized test path(s), comma-separated")
    parser.add_argument("--ready-file", required=True, help="Path to write readiness JSON metadata")
    parser.add_argument("--timeout", type=int, default=20, help="Safety timeout in seconds (default: 20)")
    parser.add_argument("--redirect-to", default=None, help="Optional redirect destination URL")
    parser.add_argument("--max-requests", type=int, default=1, help="Maximum requests before shutdown (default: 1)")
    parser.add_argument("--foreground", action="store_true", help="Stay in supervisor process group")
    parser.add_argument("--counts-file", default=None, help="Owned acceptance hit counter")
    args = parser.parse_args()

    raw_paths = [p.strip() for p in args.path.split(",") if p.strip()]
    if not raw_paths:
        raw_paths = ["/nova-kali-burp-live-acceptance"]

    # Bind strictly to loopback 127.0.0.1 on ephemeral port (0)
    server = FixtureServer(
        ("127.0.0.1", 0),
        expected_paths=raw_paths,
        redirect_target=args.redirect_to,
        max_requests=args.max_requests,
    )
    server.counts_file = args.counts_file
    if args.counts_file:
        server.record_hit(None, None)
    actual_port = server.server_port
    # Fork into background so vmrun runProgramInGuest returns immediately
    # while the fixture server continues running detached in the guest.
    if not args.foreground:
        child_pid = os.fork()
        if child_pid > 0:
            # Parent exits immediately with 0
            os._exit(0)

        # In child process: detach session and redirect stdio
        os.setsid()
        try:
            devnull = os.open(os.devnull, os.O_RDWR)
            os.dup2(devnull, 0)
            os.dup2(devnull, 1)
            os.dup2(devnull, 2)
            os.close(devnull)
        except OSError:
            pass

    pid = os.getpid()
    boot_id = get_boot_id()
    start_time = get_process_start_time(pid)

    # Write readiness metadata
    ready_data = {
        "status": "READY",
        "port": actual_port,
        "host": "127.0.0.1",
        "expected_path": raw_paths[0],
        "expected_paths": raw_paths,
        "pid": pid,
        "boot_id": boot_id,
        "process_start_time": start_time,
        "started_at": time.time(),
        "redirect_to": args.redirect_to,
        "max_requests": args.max_requests,
    }

    ready_path = args.ready_file
    if os.path.islink(ready_path):
        sys.exit(f"Error: ready-file {ready_path!r} is a symlink")
    ready_tmp = f"{ready_path}.tmp"
    fd = os.open(ready_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(ready_data, f, indent=2)
    os.replace(ready_tmp, ready_path)

    # Watchdog timer to auto-terminate if timeout expires
    def watchdog() -> None:
        time.sleep(args.timeout)
        server._shutdown_event.set()

    t_watch = threading.Thread(target=watchdog, daemon=True)
    t_watch.start()

    server.timeout = 0.5

    # Serve requests until max requests received or timeout
    while server.request_count < server.max_requests and not server._shutdown_event.is_set():
        server.handle_request()

    server.server_close()

    # Update ready file with completion metadata
    ready_data["status"] = "SHUTDOWN"
    ready_data["request_count"] = server.request_count
    ready_data["last_headers"] = server.last_headers
    try:
        with open(ready_path, "w", encoding="utf-8") as f:
            json.dump(ready_data, f, indent=2)
    except OSError:
        pass

    sys.exit(0)


if __name__ == "__main__":
    main()
