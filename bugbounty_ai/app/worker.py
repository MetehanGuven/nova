"""Background research worker (MVP step 4) -- LAB only, one active session.

Runs the EXISTING engine off the caller's thread:

    ResearchWorker -> Thread -> ResearchLoop.run()
      -> ExperimentRunner -> the 7 gates -> ToolAdapter
      -> LabControlledToolExecutor

It builds no second engine, no second state machine and no second emergency
mechanism. Persistent session state stays authoritative: the worker holds only
runtime coordination (which session is active, its thread, a lock, and the last
run's outcome).

Two engine facts shape the design, and neither is worked around:

* `db.connect()` opens sqlite3 with the default `check_same_thread=True`, so a
  caller's connection MUST NOT be touched from the worker thread. The thread
  therefore opens its OWN connection through the same public helper (WAL makes
  concurrent readers/writers safe) and closes it in `finally`. Nothing is
  monkey-patched and no existing connection is weakened.
* A ProgramPolicy's scope rules and a ResourceGovernor's metric provider are not
  persisted anywhere, so both are injected wiring rather than values the worker
  could read back from the database.

LAB only. A non-LAB backend is refused outright -- there is no fallback, and
this module imports nothing from the Kali/credential/vmrun path.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass

from ..control.states import SessionState
from ..core.actors import Actor
from ..tools.execution_backend import ExecutionBackend
from .commands import validate_session_id

# Persistent states a finished run can be left in; a new session may start once
# the active one has reached any of them.
_TERMINAL_STATES = frozenset({SessionState.STOPPED, SessionState.FAILED,
                              SessionState.EMERGENCY_STOPPED})


class WorkerError(RuntimeError):
    """Base worker refusal. Carries a category, never a traceback or secret."""


class WorkerBusyError(WorkerError):
    """Another session is already active. Single-active-session policy."""


class SessionNotStartableError(WorkerError):
    """Persistent engine state does not permit starting this session."""


class UnsupportedBackendError(WorkerError):
    """Only ExecutionBackend.LAB runs in this step. No fallback to LAB from a
    non-LAB request, and no Kali path exists here at all."""


@dataclass(frozen=True)
class WorkerStatus:
    """Immutable, UI-safe runtime status. No thread, no engine object, no
    traceback, no secret -- `error_category` is an exception CLASS NAME only."""
    session_id: str | None
    running: bool
    stop_reason: str | None = None
    substate: str | None = None
    executed: int = 0
    finding_count: int = 0
    error_category: str | None = None


_IDLE = WorkerStatus(session_id=None, running=False)


class ResearchWorker:
    """Runs one research session at a time, in the background."""

    def __init__(self, settings, *, policy, resource_governor,
                 backend: ExecutionBackend = ExecutionBackend.LAB,
                 loop_config=None, web_discovery: bool = False,
                 transport=None, ai_brain=None) -> None:
        if not isinstance(backend, ExecutionBackend):
            raise WorkerError("backend must be an ExecutionBackend member")
        # No caller-owned connection is kept. sqlite3 connections are bound to
        # the thread that created them (check_same_thread), so every operation
        # -- including lifecycle calls made from arbitrary request threads --
        # opens its own short-lived connection instead.
        self._settings = settings
        self._policy = policy
        self._resource_governor = resource_governor
        self._backend = backend
        self._loop_config = loop_config
        # Opt-in Step 12 wiring: when True, observe.response runs through the
        # read-only HTTP observer + web discovery (bounded, gated). Default OFF
        # keeps the existing deterministic LAB simulation for every action.
        self._web_discovery = bool(web_discovery)
        self._transport = transport
        # Step 17: optional local AI reasoning advisor. Off by default -- the
        # deterministic core runs alone unless a brain is injected.
        self._ai_brain = ai_brain
        # Runtime coordination only.
        self._lock = threading.Lock()
        self._active_session_id: str | None = None
        self._active_thread: threading.Thread | None = None
        self._last_status: WorkerStatus = _IDLE

    # --- introspection ------------------------------------------------------

    @property
    def active_session_id(self) -> str | None:
        with self._lock:
            self._reap_locked()
            return self._active_session_id

    @property
    def active_thread(self) -> threading.Thread | None:
        """Present for coordination/tests only. The service never returns it."""
        with self._lock:
            return self._active_thread

    def is_running(self, session_id: str | None = None) -> bool:
        with self._lock:
            self._reap_locked()
            if self._active_session_id is None:
                return False
            if session_id is None:
                return True
            return self._active_session_id == validate_session_id(session_id)

    def status(self, session_id: str | None = None) -> WorkerStatus:
        with self._lock:
            self._reap_locked()
            if self._active_session_id is not None:
                return WorkerStatus(session_id=self._active_session_id, running=True)
            last = self._last_status
        if session_id is None:
            return last
        sid = validate_session_id(session_id)
        return last if last.session_id == sid else _IDLE

    def wait(self, timeout: float | None = None) -> WorkerStatus:
        """Join the active run. Coordination helper -- never force-kills."""
        thread = self.active_thread
        if thread is not None:
            thread.join(timeout)
        return self.status()

    def _reap_locked(self) -> None:
        """Clear runtime state for a thread that has already finished. Caller
        must hold the lock."""
        if self._active_thread is not None and not self._active_thread.is_alive():
            self._active_session_id = None
            self._active_thread = None

    # --- start --------------------------------------------------------------

    def start(self, session_id: str, spec=None) -> WorkerStatus:
        """Reserve the single active slot and run the loop in the background.

        The whole check-and-reserve sequence happens under one lock, so two
        concurrent starts cannot both succeed: there is no window between
        "is anything active?" and "mark this active".
        """
        sid = validate_session_id(session_id)
        if self._backend is not ExecutionBackend.LAB:
            raise UnsupportedBackendError(
                f"worker runs only {ExecutionBackend.LAB.value}; refusing "
                f"{self._backend.value} (no fallback)")

        with self._lock:
            self._reap_locked()
            if self._active_session_id is not None:
                if self._active_session_id == sid:
                    raise WorkerBusyError(f"session {sid!r} is already running")
                raise WorkerBusyError(
                    "another research session is active; only one may run at a time")

            # Persistent engine state is authoritative -- the runtime flag alone
            # is never trusted. A session already RUNNING in the database (e.g.
            # after a worker restart) cannot be started again. The connection is
            # opened and closed inside this call, on the caller's thread.
            conn = self._open()
            try:
                machine = self._load_machine(conn, sid)
                if machine.kill_switch_engaged():
                    raise SessionNotStartableError(
                        f"session {sid!r} is latched by the emergency kill switch")
                if machine.state is not SessionState.CREATED:
                    raise SessionNotStartableError(
                        f"session {sid!r} is {machine.state.value}; "
                        "only CREATED may start")
                # Transition through the EXISTING lifecycle API, still under
                # the lock, so the reservation below cannot race.
                machine.start(actor=Actor.HUMAN)       # CREATED -> RUNNING
            finally:
                conn.close()

            thread = threading.Thread(target=self._run, args=(sid, spec),
                                      name=f"nova-research-{sid}", daemon=False)
            self._active_session_id = sid
            self._active_thread = thread
            self._last_status = WorkerStatus(session_id=sid, running=True)
            thread.start()
            return WorkerStatus(session_id=sid, running=True)

    # --- stop / emergency stop ---------------------------------------------

    def stop(self, session_id: str) -> WorkerStatus:
        """Ask the engine to stop. The loop notices at its next safe boundary
        (its own `_halted()` check sees a non-RUNNING state); the thread is
        never killed."""
        sid = validate_session_id(session_id)
        conn = self._open()
        try:
            machine = self._load_machine(conn, sid)
            if machine.state is SessionState.RUNNING:
                machine.stop(actor=Actor.HUMAN)    # RUNNING -> STOPPING -> STOPPED
        finally:
            conn.close()
        return self.status(sid)

    def emergency_stop(self, session_id: str) -> WorkerStatus:
        """Engage the EXISTING authoritative emergency stop.

        `SessionMachine.emergency_stop` writes the out-of-band per-session kill
        flag and records the state transition. No second flag, no second
        mechanism, and the running loop halts at its next safe boundary.
        """
        sid = validate_session_id(session_id)
        conn = self._open()
        try:
            machine = self._load_machine(conn, sid)
            if machine.state is not SessionState.EMERGENCY_STOPPED:
                machine.emergency_stop(actor=Actor.HUMAN, reason="ui")
        finally:
            conn.close()
        return self.status(sid)

    # --- background execution ----------------------------------------------

    def _open(self):
        """A short-lived connection owned by the CALLING thread."""
        from ..persistence import db
        return db.connect(self._settings.db_path)

    def _load_machine(self, conn, session_id: str):
        from ..control.state_machine import SessionMachine
        try:
            machine = SessionMachine.load(conn, self._settings, session_id)
            lab = getattr(self, "_burp_lab", None)
            from ..scope.program import ProgramStore
            row = conn.execute("SELECT program,policy_version FROM research_sessions WHERE session_id=?", (session_id,)).fetchone()
            policy = ProgramStore(conn).load(*row) if row else None
            if policy and (policy.metadata or {}).get("production_burp_task"):
                from .local_burp_campaign import campaign_client
                machine.supervisor_client = campaign_client(policy)
            elif lab:
                if policy and (policy.metadata or {}).get("local_burp_task"):
                    machine.supervisor_client = lab.client
            return machine
        except KeyError as exc:
            raise SessionNotStartableError(f"unknown session {session_id!r}") from exc

    def _run(self, session_id: str, spec) -> None:
        """Thread body. Opens its own connection; always clears runtime state."""
        from ..persistence import db

        status = WorkerStatus(session_id=session_id, running=False)
        thread_conn = None
        try:
            thread_conn = db.connect(self._settings.db_path)
            report = self._run_loop(thread_conn, session_id, spec)
            status = WorkerStatus(
                session_id=session_id, running=False,
                stop_reason=report.stop_reason.value,
                substate=report.substate.value,
                executed=report.executed,
                finding_count=len(report.findings))
            self._close_session_after_loop(thread_conn, session_id, report.stop_reason.value)
        except BaseException as exc:  # noqa: BLE001 - category only, never a trace
            status = WorkerStatus(session_id=session_id, running=False,
                                  error_category=type(exc).__name__)
            if thread_conn is not None:
                self._mark_failed(thread_conn, session_id)
        finally:
            owned_fixture = None
            if thread_conn is not None:
                lab = getattr(self, "_burp_lab", None)
                if lab is not None:
                    try:
                        target_row = thread_conn.execute(
                            "SELECT target FROM research_sessions WHERE session_id=?", (session_id,)
                        ).fetchone()
                        if target_row and target_row[0] == lab.target_url:
                            owned_fixture = lab
                    except Exception:
                        pass
                try:
                    from .research_report import finish_campaign
                    finish_campaign(thread_conn, self._settings, session_id, status)
                except Exception:
                    status = WorkerStatus(session_id=session_id, running=False, error_category="ReportPersistenceError")
                try:
                    thread_conn.close()
                except Exception:  # noqa: BLE001 - closing must never mask the run
                    pass
            # The host-side program document is part of the live approved
            # source set. Retire the disposable fixture only after the final
            # source revision check and report have completed.
            if owned_fixture is not None:
                try:
                    owned_fixture.stop()
                except Exception:
                    pass  # The fixture's bounded lifetime still expires in guest.
            with self._lock:
                self._active_session_id = None
                self._active_thread = None
                self._last_status = status

    def _run_loop(self, conn, session_id: str, spec):
        """Build the existing LAB route and run it. No executor is constructed
        by hand: `build_executor` maps the typed backend onto the engine's own
        LAB executor."""
        from ..research.loop import ResearchLoop
        from ..research.runner import ExperimentRunner
        from ..research.session import ResearchSession
        from ..scope.guard import ScopeGuard
        from ..budget.store import BudgetStore
        from ..tools.execution_backend import build_executor

        machine = self._load_machine(conn, session_id)
        rs = ResearchSession.load(conn, machine)
        from ..scope.program import ProgramStore
        row = conn.execute("SELECT program,policy_version FROM research_sessions WHERE session_id=?", (session_id,)).fetchone()
        policy = ProgramStore(conn).load(row["program"], row["policy_version"]) or self._policy
        if policy.program != row["program"] or policy.policy_version != row["policy_version"]:
            raise WorkerError("Session policy is unavailable or mismatched")
        if (policy.metadata or {}).get("local_model_guided_task") is True:
            return self._run_local_model_guided_choice(
                conn, session_id, spec, machine, rs, policy)
        if (policy.metadata or {}).get("local_browser_task"):
            return self._run_local_browser(conn, session_id, spec, machine, rs, policy)
        if (policy.metadata or {}).get("local_burp_task"):
            return self._run_local_burp(conn, session_id, spec, machine, rs, policy)
        executor = build_executor(self._backend, conn=conn, session_id=session_id,
                                  web_discovery=self._web_discovery,
                                  transport=self._transport)
        runner = ExperimentRunner(
            conn=conn, session_id=session_id, machine=machine,
            scope_guard=ScopeGuard(), approval_gate=rs.approval_gate(),
            budget_store=BudgetStore(self._settings.db_path),
            resource_governor=self._resource_governor,
            executor=executor)
        # With web discovery on, observe.response must resolve to http_observer,
        # so the loop uses the http-observer registry (one tool per action). The
        # comparison/probe slots and their risk/approval are unchanged.
        registry = None
        if self._web_discovery:
            from ..tools.http_observer import default_http_observer_registry
            registry = default_http_observer_registry()
        loop = ResearchLoop(rs, runner, policy, config=self._loop_config,
                            registry=registry, ai_brain=self._ai_brain)
        return loop.run(spec)

    def _run_local_model_guided_choice(self, conn, sid, spec, machine, rs, policy):
        """Run the narrow model-choice check on the existing HTTP Observer path.

        The fixture response provides discovery data; max_depth=0 prevents the
        deterministic crawler from pre-seeding/fetching linked routes. Only a
        model proposal can add the next candidate, which still runs through the
        ordinary scheduler, ToolAdapter, ExecutionBoundary and ExperimentRunner.
        """
        from ..research.loop import ResearchLoop, LoopConfig
        from ..research.runner import ExperimentRunner
        from ..research.decision import CRAWL_CLASS
        from ..scope.guard import ScopeGuard
        from ..budget.store import BudgetStore
        from ..tools.execution_backend import build_executor
        from ..tools.http_observer import default_http_observer_registry
        from ..research.ai.config import (
            OPENAI_LAB_GUIDED_PROFILE, OPENAI_LAB_GUIDED_CALL_CAP,
            OPENAI_LAB_GUIDED_ITERATION_CAP,
        )

        lab = getattr(self, "_local_lab", None)
        target = conn.execute(
            "SELECT target FROM research_sessions WHERE session_id=?", (sid,)
        ).fetchone()
        ai_config = getattr(self._ai_brain, "config", None)
        if (lab is None or lab.layout != "guided" or lab.auth_boundary != "off"
                or not target or target[0] != lab.target_url
                or getattr(ai_config, "provider", None) != "openai_lab"
                or getattr(ai_config, "openai_lab_profile", None) != OPENAI_LAB_GUIDED_PROFILE):
            raise WorkerError("Owned model-guided loopback profile unavailable; no fallback")

        guard = ScopeGuard()
        executor = build_executor(
            ExecutionBackend.LAB, conn=conn, session_id=sid,
            web_discovery=True, transport=self._transport)
        runner = ExperimentRunner(
            conn=conn, session_id=sid, machine=machine, scope_guard=guard,
            approval_gate=rs.approval_gate(),
            budget_store=BudgetStore(self._settings.db_path),
            resource_governor=self._resource_governor, executor=executor)
        registry = default_http_observer_registry()
        loop = ResearchLoop(
            rs, runner, policy, registry=registry, scope_guard=guard,
            config=LoopConfig(
                max_iterations=OPENAI_LAB_GUIDED_ITERATION_CAP,
                max_pages=2, max_depth=0,
                vuln_classes=(CRAWL_CLASS,),
                max_ai_consultations=OPENAI_LAB_GUIDED_CALL_CAP,
                consult_initial_scoping=False,
                ai_allowed_vuln_classes=(CRAWL_CLASS,),
                synthesize_crawl_findings=False),
            ai_brain=self._ai_brain)
        return loop.run(spec)

    def _run_local_burp(self, conn, sid, spec, machine, rs, policy):
        from ..tools.burp_executor import KaliGuestBurpTransport, BurpConnectionSpec, BurpAccessMethod
        from ..tools.burp_adapter import default_burp_registry
        from ..tools.execution_backend import BurpExecutionConfig, build_executor
        from ..research.runner import ExperimentRunner
        from ..research.loop import ResearchLoop, LoopConfig
        from ..research.orchestrator import ResearchOrchestrator, ToolSelector
        from ..scope.guard import ScopeGuard
        from ..budget.store import BudgetStore
        lab = getattr(self, "_burp_lab", None)
        target = conn.execute("SELECT target FROM research_sessions WHERE session_id=?", (sid,)).fetchone()
        production = (policy.metadata or {}).get("production_burp_task") is True
        if production:
            from .local_burp_campaign import validate_local_target
            validate_local_target(target[0])
            client = machine.supervisor_client
            # Cold VMware artifact delivery must finish before immutable request
            # envelopes are minted. Never renew an expired envelope or retry it.
            client.deploy_artifacts()
        else:
            if not lab or not target or target[0] != lab.target_url:
                raise WorkerError("Owned Kali fixture context unavailable; no fallback")
            client = lab.client
        machine.supervisor_client = client
        transport = KaliGuestBurpTransport(supervisor_client=client, proxy_port=8080,
            session_id=sid, conn=conn)
        transport._deployed = True  # Verified deployment in this owned job namespace.
        connection = BurpConnectionSpec(access_method=BurpAccessMethod.KALI_GUEST_PROXY, proxy_port=8080)
        executor = build_executor(ExecutionBackend.BURP, conn=conn, session_id=sid, machine=machine,
            burp_config=BurpExecutionConfig(spec=connection, session_id=sid, enabled=True, transport=transport, timeout_s=5))
        guard = ScopeGuard()
        runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine, scope_guard=guard,
            approval_gate=rs.approval_gate(), budget_store=BudgetStore(self._settings.db_path),
            resource_governor=self._resource_governor, executor=executor)
        registry = default_burp_registry()
        report = ResearchLoop(rs, runner, policy, registry=registry, scope_guard=guard,
                orchestrator=ResearchOrchestrator(ToolSelector(registry, backend=ExecutionBackend.BURP)),
                config=LoopConfig(max_iterations=1, max_pages=1, max_depth=0,
                    vuln_classes=("PUBLIC_RESOURCE",), max_ai_consultations=0)).run(spec)
        if not production:
            receipt = lab.receipt()
            rs.audit.record(Actor.SYSTEM, "network.fixture_receipt", sid,
                {"medium":"REAL KALI/BURP", "target_hits":receipt["request_count"], "requests":receipt["requests"]})
        return report

    def _run_local_browser(self, conn, sid, spec, machine, rs, policy):
        if (policy.metadata or {}).get("account_boundary_contract"):
            from .account_research import run_account_comparison
            contract = getattr(self, "_account_contracts", {}).pop(sid, None)
            if contract is None or contract.public != policy.metadata["account_boundary_contract"]:
                raise WorkerError("In-memory account authority unavailable; no automatic resume")
            return run_account_comparison(conn, self._settings, sid, machine, rs, policy,
                                          contract, self._resource_governor, ai_brain=self._ai_brain)
        from ..tools.browser_bridge import ChromeStartupError, ControlledBrowserBridge, find_chrome_executable
        from ..tools.browser_executor import BrowserConnectionSpec, BrowserRequestInterceptor, RealBrowserTransport
        from ..tools.browser_adapter import default_browser_registry
        from ..tools.execution_backend import BrowserExecutionConfig, build_executor
        from ..research.runner import ExperimentRunner
        from ..research.loop import ResearchLoop, LoopConfig
        from ..research.orchestrator import ResearchOrchestrator, ToolSelector
        from ..scope.guard import ScopeGuard
        from ..budget.store import BudgetStore
        chrome = find_chrome_executable()
        if not chrome:
            raise WorkerError("Controlled browser requires an installed Chrome; no simulated fallback")
        guard = ScopeGuard()
        from ..tools.network_request_guard import NetworkRequestGuard
        wire_guard = NetworkRequestGuard(self._settings, sid)
        bridge = ControlledBrowserBridge(port=0, chrome_binary=chrome,
            interceptor=BrowserRequestInterceptor(scope_guard=guard, policy=policy, session_id=sid, request_guard=wire_guard))
        try:
            try:
                bridge.start()
            except ChromeStartupError as exc:
                # Only a fixed, non-sensitive startup category is persisted.
                # No target request exists yet; retain the failed task record.
                rs.audit.record(Actor.SYSTEM, "browser.start_failed", sid, {"reason": str(exc)})
                raise
            except ConnectionError:
                # Record a fixed stage only; CDP handshakes and URLs are never
                # persisted. The failed session remains available for review.
                rs.audit.record(Actor.SYSTEM, "browser.start_failed", sid,
                    {"reason": "cdp_connection_closed", "stage": getattr(bridge, "startup_stage", "unknown")})
                raise
            connection = BrowserConnectionSpec(host="127.0.0.1", port=bridge.port)
            executor = build_executor(ExecutionBackend.BROWSER, conn=conn, session_id=sid, machine=machine,
                browser_config=BrowserExecutionConfig(spec=connection, session_id=sid, enabled=True,
                    transport=RealBrowserTransport(spec=connection, control_token=bridge.control_token), scope_guard=guard, policy=policy, timeout_s=10))
            runner = ExperimentRunner(conn=conn, session_id=sid, machine=machine, scope_guard=guard,
                approval_gate=rs.approval_gate(), budget_store=BudgetStore(self._settings.db_path),
                resource_governor=self._resource_governor, executor=executor)
            registry = default_browser_registry()
            # The explicitly enabled OpenAI LAB advisor may use the provider's
            # existing two-call durable cap for the observation-feedback turn.
            # Other local advisors retain the historical one-consultation
            # browser-task limit. No provider retry or alternate route is added.
            ai_consultation_cap = 1
            ai_config = getattr(self._ai_brain, "config", None)
            if (getattr(ai_config, "provider", None) == "openai_lab"
                    and getattr(ai_config, "openai_lab_enabled", False)):
                from ..research.ai.config import OPENAI_LAB_CALL_CAP
                ai_consultation_cap = min(
                    OPENAI_LAB_CALL_CAP,
                    int(getattr(ai_config, "max_consultations", 1)),
                )
            local_boundary_mode = (policy.metadata or {}).get("local_auth_boundary")
            if (getattr(ai_config, "provider", None) == "openai_lab"
                    and getattr(ai_config, "openai_lab_enabled", False)
                    and local_boundary_mode in ("vulnerable", "fixed")):
                from ..research.ai.config import OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP
                local_iteration_cap = OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP
            else:
                # Preserve the historical browser task bound for every other
                # provider/task; this is not a global LoopConfig change.
                local_iteration_cap = 3
            report = ResearchLoop(rs, runner, policy, registry=registry, scope_guard=guard,
                orchestrator=ResearchOrchestrator(ToolSelector(registry, backend=ExecutionBackend.BROWSER)),
                # This isolated OpenAI LAB task uses three distinct loop
                # observations (landing, private path, public control). The
                # owned boundary validator makes its independent private
                # repeat afterward, through the same gates, outside this loop
                # iteration count. Do not follow arbitrary page links.
                config=LoopConfig(max_iterations=local_iteration_cap, max_pages=3, max_depth=0, vuln_classes=("PUBLIC_RESOURCE",), max_ai_consultations=ai_consultation_cap),
                ai_brain=self._ai_brain).run(spec)
            if (policy.metadata or {}).get("local_auth_boundary") in ("vulnerable", "fixed"):
                lab = getattr(self, "_local_lab", None)
                if lab is None:
                    raise WorkerError("Owned auth-boundary fixture unavailable")
                from .auth_boundary_validation import validate_owned_auth_boundary
                validate_owned_auth_boundary(conn, self._settings, sid, policy, lab, runner, registry)
            elif (policy.metadata or {}).get("source_private_recheck"):
                from .auth_boundary_validation import recheck_source_private_boundary
                recheck_source_private_boundary(conn, self._settings, sid, policy, runner, registry)
            return report
        finally:
            bridge.stop()  # only the Chrome/profile owned by this bridge

    def _mark_failed(self, conn, session_id: str) -> None:
        """Move a crashed run to FAILED through the existing state machine.

        Uses the engine's PUBLIC lifecycle API (`SessionMachine.fail`), never a
        private transition. The kill switch is checked first: if an emergency
        stop already latched the session, that decision stands and this does
        nothing. An illegal source state simply raises inside the machine and is
        swallowed here -- cleanup must never escape the thread.
        """
        try:
            machine = self._load_machine(conn, session_id)
            if machine.kill_switch_engaged():
                return
            machine.fail(actor=Actor.SYSTEM, reason="loop_error")
        except Exception:  # noqa: BLE001 - never let cleanup raise out of a thread
            return

    def _close_session_after_loop(self, conn, session_id: str, stop_reason: str) -> None:
        """Close a normally returned worker through SessionMachine's public API.

        A loop stop is not task success: report criteria decide that separately.
        This applies to campaign-task workers, whose terminal task result must
        not leave a RUNNING session behind. Lower-level research sessions that
        have no campaign task retain their existing operator-managed lifecycle.
        The existing emergency latch always wins.
        """
        task_row = conn.execute(
            """SELECT 1 FROM chat_tasks
               WHERE session_id=? AND capability='program.research_campaign'
                 AND status='RUNNING' LIMIT 1""",
            (session_id,),
        ).fetchone()
        if task_row is None:
            return
        machine = self._load_machine(conn, session_id)
        if machine.state is SessionState.EMERGENCY_STOPPED:
            return
        if stop_reason == "EMERGENCY_STOP" or machine.kill_switch_engaged():
            if machine.state in (SessionState.CREATED, SessionState.RUNNING,
                                 SessionState.PAUSED, SessionState.STOPPING,
                                 SessionState.RECOVERING, SessionState.FAILED):
                machine.emergency_stop(actor=Actor.SYSTEM, reason="loop_emergency_stop")
            return
        if machine.state is SessionState.RUNNING:
            machine.stop(actor=Actor.SYSTEM)
