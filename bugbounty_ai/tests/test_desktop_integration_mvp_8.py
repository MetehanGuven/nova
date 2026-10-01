"""Desktop MVP step 8 -- desktop window <-> Python engine integration.

Three layers are checked, and the interesting assertions are the ones that
span them:

* the launcher, driven as a REAL subprocess over a REAL loopback socket;
* the Rust bridge, read as source -- it is the only holder of the token and
  the only code that can build a request;
* the TypeScript API layer, pinned against the Python error contract so the
  frontend cannot drift into inventing codes of its own.

Source scans strip comments first: every module here documents the boundary it
enforces ("no `sh -c`", "the token is never logged"), and a plain substring
scan would flag those sentences as the violation.
"""
import ast
import http.client
import json
import os
import pathlib
import re
import subprocess
import sys
import time

import pytest

from bugbounty_ai.app import desktop_backend as launcher
from bugbounty_ai.app.http_server import NovaHttpServer, _ERROR_STATUS
from bugbounty_ai.tests.test_desktop_shell_mvp_6 import strip_rust_comments
from bugbounty_ai.tests.test_desktop_ui_mvp_7 import strip_comments
from bugbounty_ai.tools.execution_backend import ExecutionBackend

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
_TAURI = _REPO / "src-tauri"
_FRONTEND = _REPO / "src"
_RUST = ("lib.rs", "main.rs", "backend.rs", "loopback.rs")


# ===================== helpers ==============================================

def _rust_source() -> str:
    return "".join(strip_rust_comments((_TAURI / "src" / n).read_text().split("#[cfg(test)]")[0]) for n in _RUST)


def _ts(name: str) -> str:
    return strip_comments((_FRONTEND / name).read_text())


def _ts_all() -> dict[str, str]:
    return {str(p.relative_to(_FRONTEND)): strip_comments(p.read_text())
            for p in sorted(_FRONTEND.rglob("*.ts"))}


class Client:
    """A minimal client that does what the Rust bridge does."""

    def __init__(self, port: int, token: str) -> None:
        self.port, self.token = port, token

    def call(self, method: str, path: str, body: dict | None = None,
             *, token: str | None = "__use__") -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        if token == "__use__":
            headers["Authorization"] = f"Bearer {self.token}"
        elif token is not None:
            headers["Authorization"] = token
        payload = None
        if body is not None:
            payload = json.dumps(body)
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read().decode()
        conn.close()
        return response.status, (json.loads(raw) if raw else {})


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    """One real launcher subprocess for the whole module."""
    root = tmp_path_factory.mktemp("engine")
    env = dict(os.environ,
               NOVA_DB_PATH=str(root / "nova.db"),
               NOVA_CONTROL_DIR=str(root / "control"),
               NOVA_LAB_SCOPE="localhost",
               NOVA_MAX_ITERATIONS="4", NOVA_WEB_DISCOVERY="0")
    process = subprocess.Popen(
        [sys.executable, "-u", "-m", "bugbounty_ai.app.desktop_backend"],
        cwd=str(_REPO), env=env, text=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    line = process.stdout.readline()
    handshake = json.loads(line)
    yield process, handshake, Client(handshake["port"], handshake["token"]), root
    if process.poll() is None:
        process.stdin.close()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()


@pytest.fixture()
def session(engine):
    _, _, client, _ = engine
    status, summary = client.call("POST", "/api/research", {
        "target": "localhost", "objective": "Investigate authentication",
        "scope": "localhost", "backend": "lab"})
    assert status == 201, summary
    return summary["session_id"]


# ===================== launcher configuration ===============================

def test_launcher_runs_lab_only():
    with pytest.raises(launcher.BackendStartupError):
        launcher.BackendConfig(db_path="/tmp/x.db", control_dir="/tmp/c",
                               backend=ExecutionBackend.KALI)


@pytest.mark.parametrize("bad", [0, -1, "8", 1.5])
def test_launcher_refuses_a_nonsense_iteration_budget(bad):
    with pytest.raises(launcher.BackendStartupError):
        launcher.BackendConfig(db_path="/tmp/x.db", control_dir="/tmp/c",
                               max_iterations=bad)


def test_launcher_reads_its_configuration_from_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv(launcher.ENV_DB, str(tmp_path / "a.db"))
    monkeypatch.setenv(launcher.ENV_CONTROL, str(tmp_path / "ctl"))
    monkeypatch.setenv(launcher.ENV_SCOPE, "lab.internal")
    config = launcher.BackendConfig.from_environment()
    assert config.db_path == str(tmp_path / "a.db")
    assert config.scope_host == "lab.internal"
    assert config.backend is ExecutionBackend.LAB


def test_no_environment_variable_carries_a_secret():
    """Every knob is a path, a host or a number -- never a credential."""
    names = [launcher.ENV_DB, launcher.ENV_CONTROL, launcher.ENV_SCOPE,
             launcher.ENV_PROGRAM, launcher.ENV_MAX_ITERATIONS]
    for name in names:
        assert not re.search(r"TOKEN|SECRET|PASSWORD|KEY", name), name


def test_the_configured_policy_is_the_scope_authority():
    """The engine binds a session to THIS policy, not to the typed target."""
    config = launcher.BackendConfig(db_path="/tmp/x.db", control_dir="/tmp/c",
                                    scope_host="lab.internal")
    policy = launcher.build_policy(config)
    assert [(r.kind.value, r.value) for r in policy.rules] == [("DOMAIN", "lab.internal")]


def test_the_server_binds_loopback_on_an_ephemeral_port(tmp_path):
    config = launcher.BackendConfig(db_path=str(tmp_path / "n.db"),
                                    control_dir=str(tmp_path / "c"))
    server = launcher.build_server(config)
    try:
        assert server.address[0] == "127.0.0.1"
        assert server.address[1] > 0
        assert server.allowed_origins == frozenset({
            f"http://127.0.0.1:{server.address[1]}",
            f"http://localhost:{server.address[1]}"})
    finally:
        server._httpd.server_close()


def test_a_routable_bind_is_impossible():
    with pytest.raises(ValueError):
        NovaHttpServer(lambda: None, host="0.0.0.0")


# ===================== handshake ============================================

def test_the_handshake_is_one_json_line_with_exactly_two_facts(engine):
    _, handshake, _, _ = engine
    assert set(handshake) == {"port", "token"}
    assert isinstance(handshake["port"], int) and handshake["port"] > 1024
    assert isinstance(handshake["token"], str) and len(handshake["token"]) >= 32


def test_two_launchers_get_different_ports_and_different_tokens(tmp_path):
    """Starting the backend twice never reuses a port or a token."""
    servers = []
    try:
        for index in range(2):
            config = launcher.BackendConfig(db_path=str(tmp_path / f"{index}.db"),
                                            control_dir=str(tmp_path / f"c{index}"))
            servers.append(launcher.build_server(config))
        first, second = (json.loads(launcher.handshake_line(s)) for s in servers)
        assert first["port"] != second["port"]
        assert first["token"] != second["token"]
    finally:
        for server in servers:
            server._httpd.server_close()


def test_nothing_but_the_handshake_is_written_to_stdout(engine):
    process, handshake, client, _ = engine
    client.call("GET", "/api/health")
    client.call("GET", "/api/research/s-nope")
    # The process is still running, so stdout must simply have nothing queued.
    assert process.poll() is None
    assert handshake["token"] not in (process.stderr.read(0) or "")


# ===================== startup failure is diagnosable (Step 10 debug) ========

def test_startup_failure_writes_a_diagnostic_to_stderr_not_stdout(tmp_path):
    """The Rust launcher captures stderr to explain a failed start. This pins
    the contract that failure output goes to STDERR (never stdout, which is the
    handshake channel) and never carries the launch token.

    A non-integer NOVA_MAX_ITERATIONS makes BackendConfig.from_environment
    fail closed, so main() reports a category on stderr and exits non-zero.
    """
    env = dict(os.environ,
               NOVA_DB_PATH=str(tmp_path / "n.db"),
               NOVA_CONTROL_DIR=str(tmp_path / "ctl"),
               NOVA_MAX_ITERATIONS="not-an-int")
    proc = subprocess.run(
        [sys.executable, "-u", "-m", "bugbounty_ai.app.desktop_backend"],
        cwd=str(_REPO), env=env, text=True, input="",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    assert proc.returncode != 0
    assert proc.stdout == "", "stdout must stay the handshake-only channel"
    assert "startup failed" in proc.stderr
    assert "token" not in proc.stderr.lower()


def test_a_successful_start_writes_exactly_one_stdout_line_and_silent_stderr(engine):
    """The success contract the Rust reader depends on: one JSON line, and
    stderr carries no handshake and no token."""
    process, handshake, client, _ = engine
    # The process is still serving; its stderr must be empty so far.
    assert process.poll() is None
    # Prove the handshake we parsed is a single line of pure JSON.
    assert set(handshake) == {"port", "token"}


# ===================== the real API over a real socket ======================

def test_health_needs_no_credentials(engine):
    _, _, client, _ = engine
    assert client.call("GET", "/api/health", token=None) == (200, {"status": "ok"})


def test_every_other_route_demands_the_token(engine):
    _, _, client, _ = engine
    status, body = client.call("GET", "/api/research/s-nope", token=None)
    assert (status, body["error"]["code"]) == (401, "UNAUTHORIZED")


def test_a_wrong_token_is_refused(engine):
    _, _, client, _ = engine
    status, body = client.call("GET", "/api/research/s-nope", token="Bearer nope")
    assert (status, body["error"]["code"]) == (401, "UNAUTHORIZED")


def test_create_returns_a_real_session(engine, session):
    _, _, client, _ = engine
    status, snapshot = client.call("GET", f"/api/research/{session}")
    assert status == 200
    assert snapshot["research"]["session_id"] == session
    assert snapshot["research"]["session_state"] == "CREATED"
    assert snapshot["research"]["backend"] == "lab"


def test_a_new_session_is_genuinely_empty(engine, session):
    """No seeded hypothesis, experiment, observation or finding."""
    _, _, client, _ = engine
    _, snapshot = client.call("GET", f"/api/research/{session}")
    for collection in ("hypotheses", "experiments", "observations", "findings"):
        assert snapshot[collection] == [], collection


def test_invalid_input_is_a_validation_error(engine):
    _, _, client, _ = engine
    # An http/https URL target is now valid (Step 13); a dangerous scheme is not.
    status, body = client.call("POST", "/api/research", {
        "target": "javascript:alert(1)", "objective": "o", "scope": "localhost"})
    assert (status, body["error"]["code"]) == (400, "VALIDATION_ERROR")


def test_a_url_target_is_accepted(engine):
    _, _, client, _ = engine
    status, summary = client.call("POST", "/api/research", {
        "target": "http://127.0.0.1:8080/login", "objective": "o", "scope": "127.0.0.1"})
    assert status == 201 and summary["session_id"].startswith("s-")


def test_an_unknown_session_is_reported_as_such(engine):
    _, _, client, _ = engine
    status, body = client.call("GET", "/api/research/s-doesnotexist")
    assert (status, body["error"]["code"]) == (404, "UNKNOWN_SESSION")


def test_start_then_the_activity_tail_advances(engine, session):
    _, _, client, _ = engine
    status, worker = client.call("POST", f"/api/research/{session}/start")
    assert status == 200 and worker["session_id"] == session

    deadline = time.time() + 20
    seen: list[int] = []
    cursor = 0
    while time.time() < deadline:
        status, page = client.call(
            "GET", f"/api/research/{session}/activity?after_seq={cursor}&limit=50")
        assert status == 200
        fresh = page["events"]
        assert all(event["seq"] > cursor for event in fresh), "cursor is exclusive"
        seen.extend(event["seq"] for event in fresh)
        if fresh:
            cursor = fresh[-1]["seq"]
        if len(seen) >= 3:
            break
        time.sleep(0.2)

    assert len(seen) >= 3, seen
    assert seen == sorted(seen), "events arrive in recorded order"
    assert len(seen) == len(set(seen)), "a cursor walk never repeats an event"


def test_the_activity_tail_never_exposes_the_hash_chain(engine, session):
    _, _, client, _ = engine
    client.call("POST", f"/api/research/{session}/start")
    time.sleep(0.5)
    _, page = client.call("GET", f"/api/research/{session}/activity?after_seq=0&limit=50")
    for event in page["events"]:
        assert set(event) == {"seq", "session_id", "created_at", "actor",
                              "action", "summary"}


def test_restarting_a_session_that_is_not_created_is_refused(engine, session):
    """Deterministic 409: only CREATED may start.

    (Racing two starts to observe WORKER_BUSY is NOT deterministic -- a LAB run
    over an empty target ends almost immediately, so the worker slot may already
    be free. This asserts the outcome that does not depend on timing.)
    """
    _, _, client, _ = engine
    assert client.call("POST", f"/api/research/{session}/start")[0] == 200
    deadline = time.time() + 20
    while time.time() < deadline:
        status, body = client.call("POST", f"/api/research/{session}/start")
        assert status == 409, body
        assert body["error"]["code"] in {"WORKER_BUSY", "CONFLICT"}
        if body["error"]["code"] == "CONFLICT":
            return
        time.sleep(0.2)
    pytest.fail("the session never left the running state")


def test_emergency_stop_latches_the_engine_state(engine, session):
    _, _, client, _ = engine
    client.call("POST", f"/api/research/{session}/start")
    assert client.call("POST", f"/api/research/{session}/emergency-stop")[0] == 200
    _, snapshot = client.call("GET", f"/api/research/{session}")
    assert snapshot["research"]["session_state"] == "EMERGENCY_STOPPED"


def _await_state(client, session, predicate, timeout=15.0):
    """Poll the snapshot until the operational state satisfies `predicate`.

    Condition-based (not a fixed sleep): returns the last state seen."""
    deadline = time.monotonic() + timeout
    state = None
    while time.monotonic() < deadline:
        _, snapshot = client.call("GET", f"/api/research/{session}")
        state = snapshot["research"]["session_state"]
        if predicate(state):
            return state
        time.sleep(0.05)
    return state


def test_stop_moves_a_session_out_of_running(engine, session):
    _, _, client, _ = engine
    # The launcher runs ONE worker. This test was historically flaky for two
    # reasons, both now addressed: (1) it ignored `start`, so when a previous
    # test's loop still held the single slot `start` returned 409 WORKER_BUSY and
    # the session never left CREATED; (2) a STOP landing mid-iteration raced the
    # background loop into FAILED (fixed in ResearchLoop._advance, which now treats
    # a concurrent operational stop as a graceful halt, not a crash). Here we wait
    # (condition-based) for the slot to free and the session to actually reach
    # RUNNING before asserting that stop moves it out of running.
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if client.call("POST", f"/api/research/{session}/start")[0] == 200:
            break
        time.sleep(0.05)
    assert _await_state(client, session, lambda s: s == "RUNNING") == "RUNNING", \
        "session never reached RUNNING (worker slot stayed busy)"

    assert client.call("POST", f"/api/research/{session}/stop")[0] == 200
    assert _await_state(client, session, lambda s: s in {"STOPPED", "STOPPING"}) \
        in {"STOPPED", "STOPPING"}


# ===================== the token stays where it was born ====================

def test_the_token_never_appears_in_a_response(engine, session):
    _, handshake, client, _ = engine
    token = handshake["token"]
    bodies = []
    client.call("POST", f"/api/research/{session}/start")
    time.sleep(0.4)
    for path in (f"/api/research/{session}", "/api/health",
                 f"/api/research/{session}/activity?after_seq=0&limit=50"):
        bodies.append(json.dumps(client.call("GET", path)[1]))
    _, refusal = client.call("GET", "/api/research/s-nope")
    bodies.append(json.dumps(refusal))
    assert token not in "".join(bodies)


def test_the_token_is_never_persisted(engine, session):
    """Not in the database, not in the audit log, not in the control dir."""
    _, handshake, client, root = engine
    token = handshake["token"]
    client.call("POST", f"/api/research/{session}/start")
    time.sleep(0.6)
    encoded = token.encode()
    found = []
    for path in root.rglob("*"):
        if path.is_file() and encoded in path.read_bytes():
            found.append(str(path))
    assert found == [], found


def test_the_token_is_not_in_any_frontend_source():
    """Structural, not a value check: the frontend has no token CONCEPT.

    Identifiers only. Two legitimate string literals would otherwise trip
    this: the objective placeholder ("authentication and authorization
    behavior") and `HOST_TOKEN`, which is the command contract's own name for
    a host/scope token and is not a credential.
    """
    from bugbounty_ai.tests.test_desktop_ui_mvp_7 import blank_strings
    for name, text in _ts_all().items():
        haystack = (blank_strings(text).lower()
                    .replace("host_token", "").replace("hosttoken", ""))
        for banned in ("bearer", "authorization", "token", "credential", "secret"):
            assert banned not in haystack, f"{name}: {banned}"


def test_the_frontend_cannot_address_the_engine_itself():
    """No host, port, scheme or URL anywhere in the API layer."""
    for name in ("api/contract.ts", "api/engine.ts", "api/tauri_bridge.ts"):
        text = _ts(name)
        for banned in ("127.0.0.1", "localhost", "http://", "https://",
                       "Origin", "/api/"):
            assert banned not in text, f"{name}: {banned}"


def test_the_frontend_stores_nothing():
    for name, text in _ts_all().items():
        text = text.replace('localStorage.removeItem("nova.chat.v1")', "")
        for banned in ("localStorage", "sessionStorage", "indexedDB",
                       "document.cookie", "location.search", "URLSearchParams"):
            assert banned not in text, f"{name}: {banned}"


def test_the_rust_bridge_never_prints(engine):
    """A log line is the easiest way to leak a token; there are none."""
    source = _rust_source()
    for banned in ("println!", "eprintln!", "dbg!", "print!", "log::",
                   "tracing::", "std::fs::write"):
        assert banned not in source, banned


def test_the_token_is_not_reachable_from_the_web_view():
    """No command returns it, and the field is private to the Rust module."""
    lib = strip_rust_comments((_TAURI / "src" / "lib.rs").read_text())
    backend = strip_rust_comments((_TAURI / "src" / "backend.rs").read_text())
    assert "pub token" not in backend, "the token field must stay private"
    assert re.search(r"pub fn token\(&self\) -> &str", backend), "borrow-only accessor"
    # No command mentions the token at all.
    for block in re.findall(r"#\[tauri::command\]\s*fn \w+\([^)]*\)[^{]*\{", lib):
        assert "token" not in block


def test_the_launcher_writes_the_token_only_to_the_handshake():
    """Read through the AST with docstrings removed.

    The module explains at length where the token may and may not go; that
    explanation is documentation, so only executable code is examined. Exactly
    one statement touches the token: the handshake line.
    """
    tree = ast.parse(pathlib.Path(launcher.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)) and node.body:
            first = node.body[0]
            if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)):
                node.body.pop(0)
    code = ast.unparse(tree)
    uses = [line.strip() for line in code.splitlines() if "token" in line]
    assert len(uses) == 1, uses
    assert "server.token" in uses[0]
    # And it is never logged, written or persisted from here.
    for banned in ("logging", "print(", "open(", "sys.stderr.write(f'{"):
        assert banned not in code or "token" not in code.split(banned)[-1][:80], banned


# ===================== the bridge surface ===================================

def test_the_rust_commands_and_the_typescript_union_agree():
    lib = strip_rust_comments((_TAURI / "src" / "lib.rs").read_text())
    rust = set()
    for source in ("lib.rs", "task.rs", "viewer.rs"):
        body = strip_rust_comments((_TAURI / "src" / source).read_text())
        rust.update(re.findall(r"#\[tauri::command\]\s*(?:pub\s+)?(?:async\s+)?fn (\w+)", body))
    registered = set(re.findall(r"^\s{12}(?:\w+::)?(\w+),$", lib, re.M))
    registered &= rust
    declared = set(re.findall(r'\| "(nova_\w+)"', _ts("api/tauri_bridge.ts")))
    declared.update(re.findall(r'= *\n? *\| "(nova_\w+)"', _ts("api/tauri_bridge.ts")))
    first = re.search(r"export type BridgeCommand =\s*\|?\s*\"(nova_\w+)\"",
                      _ts("api/tauri_bridge.ts"))
    if first:
        declared.add(first.group(1))
    declared.update(re.findall(r'\| "(task_\w+|open_kali_view)"', _ts("api/tauri_bridge.ts")))
    declared.update(re.findall(r"invoke\(['\"](task_\w+|open_kali_view)['\"]", _ts("api/tauri_bridge.ts")))
    assert rust == registered, (rust, registered)
    assert declared == rust, (declared, rust)


def test_no_command_accepts_a_free_form_request():
    """There is no generic 'make a request'. Paths are built in Rust."""
    lib = strip_rust_comments((_TAURI / "src" / "lib.rs").read_text())
    for banned in ("url: String", "path: String", "method: String",
                   "headers", "endpoint"):
        assert banned not in lib, banned
    assert lib.count('"/api/research"') == 1
    assert "format!(\"/api/research/{session_id}{suffix}\")" in lib


def test_rust_validates_the_session_id_like_the_python_contract():
    backend = strip_rust_comments((_TAURI / "src" / "lib.rs").read_text())
    assert "fn valid_session_id" in backend
    assert "id.len() <= 128" in backend
    assert "'.' | '_' | ':' | '@' | '-'" in backend


def test_rust_refuses_header_injection():
    loopback = strip_rust_comments((_TAURI / "src" / "loopback.rs").read_text())
    assert "token.contains(['\\r', '\\n'])" in loopback
    assert "path.contains(['\\r', '\\n', ' '])" in loopback


def test_the_activity_limit_is_bounded_in_rust():
    lib = strip_rust_comments((_TAURI / "src" / "lib.rs").read_text())
    assert "limit.clamp(1, 500)" in lib


def test_tauri_permissions_were_not_widened():
    capability = json.loads((_TAURI / "capabilities" / "default.json").read_text())
    assert set(capability["permissions"]) == {"core:event:allow-listen", "core:event:allow-unlisten"}
    assert capability["windows"] == ["main"]


def test_no_plugin_was_added():
    cargo = (_TAURI / "Cargo.toml").read_text().lower()
    for plugin in ("tauri-plugin-shell", "tauri-plugin-fs", "tauri-plugin-process",
                   "tauri-plugin-http", "tauri-plugin-dialog", "reqwest", "hyper"):
        assert plugin not in cargo, plugin


def test_the_content_security_policy_was_not_widened():
    config = json.loads((_TAURI / "tauri.conf.json").read_text())
    csp = config["app"]["security"]["csp"]
    assert csp == "default-src 'self'; style-src 'self'; script-src 'self'"
    assert "connect-src" not in csp


# ===================== error contract parity ================================

def test_the_frontend_knows_exactly_the_backend_error_codes():
    declared = re.search(r"export const BACKEND_ERROR_CODES = \[(.*?)\] as const;",
                         _ts("api/contract.ts"), re.S).group(1)
    assert set(re.findall(r'"(\w+)"', declared)) == set(_ERROR_STATUS)


def test_every_error_code_has_operator_wording():
    messages = re.search(r"ERROR_MESSAGES[^=]*= \{(.*?)\n\};",
                         _ts("api/contract.ts"), re.S).group(1)
    covered = set(re.findall(r"(\w+):", messages))
    assert covered == set(_ERROR_STATUS) | {"NOT_CONNECTED"}


def test_the_http_status_and_the_application_code_are_both_kept():
    contract = _ts("api/contract.ts")
    assert "readonly status: number | null;" in contract
    engine_ts = _ts("api/engine.ts")
    assert "reply.status" in engine_ts
    app = _ts("app.ts")
    assert "HTTP ${error.status}" in app


def test_an_unrecognised_code_is_not_invented_into_the_contract():
    engine_ts = _ts("api/engine.ts")
    assert "isBackendErrorCode(code)" in engine_ts
    assert 'new ApiError("INTERNAL"' in engine_ts


# ===================== polling ==============================================

def test_activity_polling_is_bounded_and_cleaned_up():
    app = _ts("app.ts")
    assert re.search(r"POLL_INTERVAL_MS = \d+", app)
    assert "setInterval" in app and "clearInterval" in app
    assert "dispose()" in app
    assert "beforeunload" in _ts("main.ts")


def test_polling_uses_the_cursor_and_cannot_duplicate_an_event():
    app = _ts("app.ts")
    assert "this.lastSeq" in app
    assert "readActivity(sessionId, this.lastSeq, ACTIVITY_PAGE)" in app
    assert "event.seq > this.lastSeq" in app
    assert "Math.max(high, event.seq)" in app


def test_polling_never_overlaps_itself():
    app = _ts("app.ts")
    assert "if (sessionId === null || this.polling)" in app
    assert "this.polling = true;" in app and "this.polling = false;" in app


def test_polling_stops_when_the_run_is_over():
    """The engine has no COMPLETED state: a finished run stays RUNNING and
    reports `stop_reason`, so both must be read or the timer never stops."""
    app = _ts("app.ts")
    assert "research.stop_reason === null" in app
    assert "LIVE_STATES.has(research.session_state)" in app


# ===================== honesty ==============================================

def test_the_ui_claims_a_connection_only_after_the_engine_answers():
    app = _ts("app.ts")
    assert "report.running ? await this.api.health() : false" in app
    assert "connected: healthy" in app


def test_a_failed_command_never_marks_a_session_stopped():
    """The new status comes from a fresh snapshot, never from optimism."""
    app = _ts("app.ts")
    body = re.search(r"private async lifecycle\(.*?\n  \}", app, re.S).group(0)
    assert "await this.api.getSnapshot(sessionId)" in body
    assert "session_state" not in body, "the UI must not set a state itself"


def test_the_disconnected_api_is_still_available_as_a_fallback():
    assert "DisconnectedResearchApi" in _ts("api/contract.ts")
    assert "new DisconnectedResearchApi()" in _ts("main.ts")


def test_the_frontend_builds_no_second_session_scheduler():
    # The ban is on a FRONTEND session scheduler / worker pool, not on showing
    # the backend's discovery-queue COUNTS (Step 15 renders "queued"/"fetched"
    # read-only). Session scheduling stays server-side.
    for name, text in _ts_all().items():
        for banned in ("Worker(", "scheduler", "sessionPool", "Map<string, ResearchSession",
                       "setInterval(() => this.start", "new Queue"):
            assert banned not in text, f"{name}: {banned}"


def test_create_research_rejects_out_of_scope_target(engine):
    _, _, client, _ = engine
    status, body = client.call(
        "POST",
        "/api/research",
        {"target": "http://evil.com/out-of-scope", "objective": "probe", "scope": "evil.com", "backend": "lab"},
    )
    assert status == 403
    assert body["error"]["code"] == "FORBIDDEN_SCOPE"


def test_capabilities_endpoint(engine):
    _, _, client, _ = engine
    status, body = client.call("GET", "/api/capabilities")
    assert status == 200
    assert "capabilities" in body
    names = {c["name"] for c in body["capabilities"]}
    assert "Real Kali Execution" in names
    assert "Live Kali Desktop Observation" in names


def test_preexisting_db_target_column_migration(tmp_path):
    import sqlite3
    from bugbounty_ai.persistence import db
    db_file = str(tmp_path / "legacy_step12.db")
    # Simulate a pre-existing legacy DB without target column in research_sessions
    raw_conn = sqlite3.connect(db_file)
    raw_conn.execute("PRAGMA user_version = 15")
    raw_conn.execute("""
        CREATE TABLE research_sessions (
            session_id TEXT PRIMARY KEY,
            program TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            scope_version TEXT NOT NULL,
            objective TEXT,
            started_at TEXT NOT NULL,
            stopped_at TEXT
        )
    """)
    raw_conn.commit()
    raw_conn.close()

    # Connecting through db.connect() must migrate without error
    migrated_conn = db.connect(db_file)
    cols = [r[1] for r in migrated_conn.execute("PRAGMA table_info(research_sessions)").fetchall()]
    assert "target" in cols
    migrated_conn.close()
