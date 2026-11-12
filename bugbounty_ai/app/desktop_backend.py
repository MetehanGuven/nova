"""Launcher for the desktop backend (MVP step 8).

    Nova.app -> Tauri (Rust) -> spawns THIS module
                                   |
                                   +-- one stdout handshake line
                                   +-- NovaHttpServer on 127.0.0.1:<ephemeral>

This module OWNS no behaviour. It wires the pieces that already exist --
Settings, ProgramPolicy, ResourceGovernor, ResearchWorker,
NovaApplicationService, NovaActivityReader, NovaHttpServer -- and hands the
parent process the two facts it needs to talk to the server: the port the OS
chose, and the launch token the server generated.

The handshake
-------------
Exactly ONE line is written to stdout, ever:

    {"port": 51234, "token": "..."}

The parent reads that line from a pipe and keeps both values in memory. The
token is not written to a file, a log, the database, the audit log or an
exception message, and the server itself never echoes it back. Anything this
process wants to say afterwards goes to stderr, which never carries the token.

Shutdown
--------
stdin is the lifeline. The parent holds the write end; when the parent exits --
cleanly or by crashing -- the pipe closes, `stdin.read()` returns, and the
server is stopped. SIGTERM and SIGINT do the same thing. There is no orphaned
server after the desktop app goes away.

Scope authority (read this before trusting the UI's Target field)
-----------------------------------------------------------------
`NovaApplicationService.create_research` binds every new session to the
ProgramPolicy configured HERE, not to the target the operator typed: the
service's own docstring records that per-request scope is not yet an authority.
So this launcher's policy is the real scope, it is stated explicitly rather
than guessed, and `/api/health` reports it so the UI can show the operator what
is actually authorised.
"""
from __future__ import annotations

import json
import os
import signal
import sys
import threading
from dataclasses import dataclass

from ..config.settings import Settings
from ..persistence import db
from ..research.loop import LoopConfig
from ..resource.governor import ResourceGovernor
from ..resource.metrics import FakeMetricProvider, HostSnapshot
from ..scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from ..tools.execution_backend import ExecutionBackend
from .activity import NovaActivityReader
from .http_server import NovaHttpServer, RequestApp
from .service import NovaApplicationService
from .worker import ResearchWorker

# Environment overrides. Every one of them is optional and none carries a
# secret: a path, a host and an integer.
ENV_DB = "NOVA_DB_PATH"
ENV_CONTROL = "NOVA_CONTROL_DIR"
ENV_SCOPE = "NOVA_LAB_SCOPE"
ENV_PROGRAM = "NOVA_LAB_PROGRAM"
ENV_MAX_ITERATIONS = "NOVA_MAX_ITERATIONS"
ENV_WEB_DISCOVERY = "NOVA_WEB_DISCOVERY"

DEFAULT_SCOPE_HOST = "localhost"
DEFAULT_PROGRAM = "lab:local"


class BackendStartupError(RuntimeError):
    """The backend could not be wired. Carries no secret and no traceback."""


@dataclass(frozen=True)
class BackendConfig:
    """Everything the launcher needs, resolved once and then frozen."""
    db_path: str
    control_dir: str
    scope_host: str = DEFAULT_SCOPE_HOST
    program: str = DEFAULT_PROGRAM
    max_iterations: int = 8
    backend: ExecutionBackend = ExecutionBackend.LAB
    # Step 12: read-only web discovery for observe.response. On by default in
    # the desktop launcher; a scope-approved local target is still required by
    # the gates before any GET happens.
    web_discovery: bool = True

    def __post_init__(self) -> None:
        if self.backend is not ExecutionBackend.LAB:
            # KALI requires a validated KaliExecutionConfig and an explicit
            # operator decision. The desktop launcher does not select it.
            raise BackendStartupError("the desktop launcher runs LAB only")
        if not self.db_path or not self.control_dir:
            raise BackendStartupError("db_path and control_dir are required")
        if type(self.max_iterations) is not int or self.max_iterations <= 0:
            raise BackendStartupError("max_iterations must be a positive int")

    @classmethod
    def from_environment(cls, home: str | None = None) -> "BackendConfig":
        """Resolve from the environment, defaulting under the user's home."""
        root = home if home is not None else os.path.expanduser("~/.nova")
        raw_iterations = os.environ.get(ENV_MAX_ITERATIONS, "8")
        try:
            iterations = int(raw_iterations)
        except ValueError:
            raise BackendStartupError(f"{ENV_MAX_ITERATIONS} must be an integer") from None
        web = (os.environ.get(ENV_WEB_DISCOVERY, "1").strip().lower()
               not in ("0", "false", "no", ""))
        return cls(
            db_path=os.environ.get(ENV_DB) or os.path.join(root, "nova.db"),
            control_dir=os.environ.get(ENV_CONTROL) or os.path.join(root, "control"),
            scope_host=os.environ.get(ENV_SCOPE) or DEFAULT_SCOPE_HOST,
            program=os.environ.get(ENV_PROGRAM) or DEFAULT_PROGRAM,
            max_iterations=iterations,
            web_discovery=web,
        )


def build_policy(config: BackendConfig) -> ProgramPolicy:
    """The ONE authorised scope for every session this backend creates."""
    rules = [ScopeRule(ScopeRuleKind.DOMAIN, config.scope_host, True)]
    if config.scope_host in ("localhost", "127.0.0.1"):
        other = "127.0.0.1" if config.scope_host == "localhost" else "localhost"
        rules.append(ScopeRule(ScopeRuleKind.DOMAIN, other, True))
        rules.append(ScopeRule(ScopeRuleKind.IP, "127.0.0.1", True))
    return ProgramPolicy(
        program=config.program,
        policy_version="desktop-1",
        scope_version="desktop-1",
        authorization_source=config.program,
        rules=tuple(rules),
    )


def _build_ai_brain(config=None, *, transport=None):
    """Construct the configured advisor, with OpenAI restricted to lab:local.

    OpenAI remains disabled unless both provider selection and the explicit LAB
    flag are set. Even then the boot-time policy must be the stock local scope;
    LocalAIBrain repeats authorization, loopback, scope, session-state and
    emergency checks immediately before routing a request.
    """
    from ..research.ai.brain import LocalAIBrain
    from ..research.ai.config import AIBrainConfig, AIBrainConfigError
    try:
        cfg = AIBrainConfig.from_environment()
    except AIBrainConfigError:
        return None
    openai_lab_allowed = bool(
        config is not None
        and config.program == DEFAULT_PROGRAM
        and config.scope_host in ("localhost", "127.0.0.1")
        and config.backend is ExecutionBackend.LAB
        and config.web_discovery
    )
    if not cfg.enabled:
        # No model configured: run the deterministic core alone. Still return a
        # brain so the UI can honestly show "disabled (no model)".
        return LocalAIBrain(cfg)
    budget_store = None
    if cfg.provider == "openai_lab" and config is not None:
        from ..budget.store import BudgetStore
        budget_store = BudgetStore(config.db_path)
    return LocalAIBrain(cfg, transport=transport, openai_lab_allowed=openai_lab_allowed,
                        budget_store=budget_store)


def build_server(config: BackendConfig, *, ai_transport=None) -> NovaHttpServer:
    """Wire the existing stack behind a loopback server. Nothing is started."""
    os.makedirs(os.path.dirname(config.db_path) or ".", exist_ok=True)
    os.makedirs(config.control_dir, exist_ok=True)
    db.connect(config.db_path).close()        # create/migrate the schema once

    settings = Settings(db_path=config.db_path, control_dir=config.control_dir)
    policy = build_policy(config)
    # There is no production MetricProvider in the engine yet. Rather than
    # invent telemetry, every host metric is reported UNKNOWN: the governor
    # then reads DEGRADED and scales work down, which is the conservative
    # reading of "we cannot see the host".
    governor = ResourceGovernor(FakeMetricProvider(HostSnapshot()))
    # With web discovery on, the loop must plan observe.response (the read-only
    # HTTP observer's action), which comes from the PUBLIC_RESOURCE class. Without
    # it the loop would plan comparison actions the single-URL discovery flow does
    # not use. Off: keep the existing default classes untouched.
    if config.web_discovery:
        vuln_classes = ("PUBLIC_RESOURCE",)
        loop_config = LoopConfig(vuln_classes=vuln_classes)   # crawl-sized defaults
        # Give the loop enough iterations to visit the page budget.
        loop_config = LoopConfig(vuln_classes=vuln_classes,
                                 max_iterations=max(config.max_iterations,
                                                    loop_config.max_pages + 5))
    else:
        loop_config = LoopConfig(max_iterations=config.max_iterations)

    # Step 17: local-first advisor. Ollama remains the default. OpenAI is only
    # selectable through an explicit opt-in and a second LAB/loopback gate.
    # Invalid/unavailable configuration leaves the deterministic core running.
    # The optional transport is a narrow injection seam for offline acceptance
    # tests. The terminal/live launcher never supplies one, so production
    # selection still constructs the fixed OpenAI HTTPS transport.
    ai_brain = _build_ai_brain(config, transport=ai_transport)

    worker = ResearchWorker(settings, policy=policy, resource_governor=governor,
                            backend=config.backend, loop_config=loop_config,
                            web_discovery=config.web_discovery, ai_brain=ai_brain)

    def app_factory() -> RequestApp:
        # One connection per request: sqlite3 connections are thread-bound and
        # the server threads each request.
        conn = db.connect(config.db_path)
        service = NovaApplicationService(conn, settings, backend=config.backend,
                                         worker=worker, policy=policy, ai_brain=ai_brain)
        return RequestApp(service=service, activity=NovaActivityReader(conn),
                          _closer=conn.close)

    server = NovaHttpServer(app_factory, port=0)
    server._worker = worker
    return server


def handshake_line(server: NovaHttpServer) -> str:
    """The single line the parent process reads. Exactly one JSON object."""
    return json.dumps({"port": server.address[1], "token": server.token},
                      separators=(",", ":"))


def serve_until_parent_exits(server: NovaHttpServer, *,
                             stdin=None, stdout=None) -> None:
    """Announce the handshake, then run until the parent goes away.

    Reading stdin to EOF is the lifeline: the parent owns the write end, so a
    parent that exits -- or dies -- closes it and this returns. SIGTERM/SIGINT
    take the same path, so there is exactly one shutdown route.
    """
    out = stdout if stdout is not None else sys.stdout
    source = stdin if stdin is not None else sys.stdin

    server.start()
    out.write(handshake_line(server) + "\n")
    out.flush()

    done = threading.Event()

    def _signal(_signum, _frame) -> None:
        done.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _signal)
        except ValueError:
            pass            # not on the main thread (tests); the lifeline stands

    def _watch_parent() -> None:
        try:
            source.read()   # returns at EOF, i.e. when the parent closes the pipe
        except Exception:   # noqa: BLE001 - a broken pipe means the same thing
            pass
        done.set()

    watcher = threading.Thread(target=_watch_parent, name="nova-parent-watch",
                               daemon=True)
    watcher.start()
    try:
        done.wait()
    finally:
        server.stop()


def main(argv: list[str] | None = None) -> int:
    del argv
    try:
        config = BackendConfig.from_environment()
        server = build_server(config)
    except Exception as exc:  # noqa: BLE001 - report a category, never a trace
        # stderr only: stdout carries the handshake and nothing else.
        sys.stderr.write(f"nova-backend: startup failed ({type(exc).__name__})\n")
        return 2
    serve_until_parent_exits(server)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
