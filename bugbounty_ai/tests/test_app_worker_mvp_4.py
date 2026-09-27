"""Desktop MVP step 4 -- background research worker (LAB only, one session).

Uses the REAL engine: real SessionMachine, real ResearchLoop, real 7-gate
runner, real LAB executor. No VM, no credential, no Kali, no HTTP.
"""
import ast
import dataclasses
import pathlib
import threading
import uuid

import pytest

from bugbounty_ai.app.commands import (
    CommandValidationError, EmergencyStop, StartResearch, StopResearch)
from bugbounty_ai.app.service import ApplicationServiceError, NovaApplicationService
from bugbounty_ai.app.worker import (
    ResearchWorker, SessionNotStartableError, UnsupportedBackendError,
    WorkerBusyError, WorkerError, WorkerStatus)
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend

_ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = "app.example.com"
JOIN_TIMEOUT = 30


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0),
                      total_memory_gb=M(16.0), swap_used_gb=M(0.0),
                      cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))


def _policy(host=HOST):
    return ProgramPolicy(program="lab:juice-shop", policy_version="p1",
                         scope_version="s1", authorization_source="lab:juice-shop",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec(host=HOST):
    return TargetSpec(program="lab:juice-shop", host=host, application="web",
                      endpoints=(EndpointSpec(path="/api/account", method="GET",
                                              parameters=(ParameterSpec(name="user_id"),),
                                              behaviors=("authorization",)),))


def _governor():
    return ResourceGovernor(FakeMetricProvider(NORMAL))


@pytest.fixture()
def lab(tmp_path):
    """One database, one Settings, many sessions."""
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    budget = BudgetStore(path)

    def new_session(objective="find BOLA", target=HOST):
        # Step 13: a real session carries the user's target, so start_research
        # can build a spec from it. Defaults to the in-scope host.
        sid = f"s-{uuid.uuid4().hex[:8]}"
        machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
        ResearchSession.create(conn, machine, _policy().authorization(),
                               objective=objective, target=target)
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
        return sid

    def worker(backend=ExecutionBackend.LAB, max_iterations=2):
        return ResearchWorker(settings, policy=_policy(),
                              resource_governor=_governor(), backend=backend,
                              loop_config=LoopConfig(max_iterations=max_iterations))

    yield conn, settings, new_session, worker
    conn.close()


def _state(conn, settings, sid):
    return SessionMachine.load(conn, settings, sid).state


# ===================== basic start / run ====================================

def test_start_runs_the_loop_in_the_background(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    status = w.start(sid, _spec())
    assert isinstance(status, WorkerStatus) and status.running is True
    assert status.session_id == sid
    assert isinstance(w.active_thread, threading.Thread)     # really a thread
    assert w.active_thread.name == f"nova-research-{sid}"

    final = w.wait(JOIN_TIMEOUT)
    assert final.running is False
    assert final.stop_reason is not None                      # the loop ran
    assert final.executed > 0                                 # experiments executed
    assert final.error_category is None


def test_started_session_reaches_running_then_work_is_recorded(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    assert _state(conn, settings, sid) is SessionState.CREATED
    w = worker()
    w.start(sid, _spec())
    w.wait(JOIN_TIMEOUT)
    # the engine, not the worker, owns the record of what happened
    rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
    assert rs.experiments().all()
    assert rs.observations().all()


def test_worker_is_running_reports_accurately(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    assert w.is_running() is False and w.active_session_id is None
    w.start(sid, _spec())
    w.wait(JOIN_TIMEOUT)
    assert w.is_running() is False
    assert w.is_running(sid) is False


def test_runtime_state_is_cleaned_after_normal_completion(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    w.start(sid, _spec())
    w.wait(JOIN_TIMEOUT)
    assert w.active_session_id is None and w.active_thread is None


# ===================== rejection paths ======================================

def test_unknown_session_rejected(lab):
    conn, settings, new_session, worker = lab
    with pytest.raises(SessionNotStartableError):
        worker().start("s-doesnotexist", _spec())


@pytest.mark.parametrize("bad", ["", "  ", None, 42, "a b", "a;b", "s\n", "$(id)"])
def test_invalid_session_id_rejected(lab, bad):
    conn, settings, new_session, worker = lab
    with pytest.raises(CommandValidationError):
        worker().start(bad, _spec())


def test_non_lab_backend_fails_closed_with_no_fallback(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker(backend=ExecutionBackend.KALI)
    with pytest.raises(UnsupportedBackendError):
        w.start(sid, _spec())
    # nothing started, nothing transitioned, no silent downgrade to LAB
    assert w.active_session_id is None and w.active_thread is None
    assert _state(conn, settings, sid) is SessionState.CREATED


def test_backend_must_be_the_typed_enum(lab):
    conn, settings, new_session, worker = lab
    for bad in ("lab", "kali", None, 1):
        with pytest.raises(WorkerError):
            ResearchWorker(settings, policy=_policy(),
                           resource_governor=_governor(), backend=bad)


def test_session_already_running_in_persistence_cannot_restart(lab):
    """The worker does not trust its own runtime flag: a session already
    RUNNING in the database is refused even by a fresh worker."""
    conn, settings, new_session, worker = lab
    sid = new_session()
    SessionMachine.load(conn, settings, sid).start()          # RUNNING, no worker
    fresh = worker()
    assert fresh.active_session_id is None                    # clean runtime state
    with pytest.raises(SessionNotStartableError):
        fresh.start(sid, _spec())


def test_latched_kill_switch_blocks_start(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    SessionMachine.load(conn, settings, sid).emergency_stop(reason="test")
    with pytest.raises(SessionNotStartableError):
        worker().start(sid, _spec())


# ===================== single active session ================================

def test_second_session_rejected_while_first_is_active(lab):
    conn, settings, new_session, worker = lab
    a, b = new_session("A"), new_session("B")
    w = worker(max_iterations=6)
    w.start(a, _spec())
    try:
        with pytest.raises(WorkerBusyError):
            w.start(b, _spec())
    finally:
        w.wait(JOIN_TIMEOUT)
    assert _state(conn, settings, b) is SessionState.CREATED   # B untouched


def test_duplicate_start_of_the_same_session_rejected(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker(max_iterations=6)
    w.start(sid, _spec())
    try:
        with pytest.raises(WorkerBusyError):
            w.start(sid, _spec())
        assert w.active_thread is not None
    finally:
        w.wait(JOIN_TIMEOUT)


def test_only_one_thread_and_loop_per_session(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker(max_iterations=6)
    w.start(sid, _spec())
    first_thread = w.active_thread
    with pytest.raises(WorkerBusyError):
        w.start(sid, _spec())
    assert w.active_thread is first_thread                     # no second thread
    w.wait(JOIN_TIMEOUT)
    nova_threads = [t for t in threading.enumerate()
                    if t.name.startswith("nova-research-")]
    assert nova_threads == []


@pytest.mark.parametrize("terminal", ["stopped", "failed", "emergency"])
def test_new_session_may_start_after_the_active_one_terminates(lab, terminal):
    conn, settings, new_session, worker = lab
    a, b = new_session("A"), new_session("B")
    w = worker()

    if terminal == "stopped":
        w.start(a, _spec())
        w.wait(JOIN_TIMEOUT)
        SessionMachine.load(conn, settings, a).stop()
    elif terminal == "failed":
        w.start(a, _spec())
        w.wait(JOIN_TIMEOUT)
        m = SessionMachine.load(conn, settings, a)
        if m.state is SessionState.RUNNING:
            m.fail(reason="test")            # public lifecycle API (step 4.1)
    else:
        w.start(a, _spec())
        w.wait(JOIN_TIMEOUT)
        m = SessionMachine.load(conn, settings, a)
        if m.state in {SessionState.RUNNING, SessionState.CREATED}:
            m.emergency_stop(reason="test")

    assert _state(conn, settings, a) in {
        SessionState.RUNNING, SessionState.STOPPED, SessionState.FAILED,
        SessionState.EMERGENCY_STOPPED}
    # the runtime slot is free, so B may start
    assert w.active_session_id is None
    status = w.start(b, _spec())
    assert status.session_id == b and status.running is True
    w.wait(JOIN_TIMEOUT)


def test_concurrent_starts_exactly_one_wins(lab):
    conn, settings, new_session, worker = lab
    a, b = new_session("A"), new_session("B")
    w = worker(max_iterations=6)
    results: list[tuple[str, object]] = []
    barrier = threading.Barrier(2)
    lock = threading.Lock()

    def attempt(sid):
        barrier.wait(timeout=10)
        try:
            w.start(sid, _spec())
            with lock:
                results.append((sid, "ok"))
        except WorkerError as exc:
            with lock:
                results.append((sid, type(exc).__name__))

    threads = [threading.Thread(target=attempt, args=(s,)) for s in (a, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    w.wait(JOIN_TIMEOUT)

    ok = [r for r in results if r[1] == "ok"]
    rejected = [r for r in results if r[1] != "ok"]
    assert len(ok) == 1 and len(rejected) == 1
    assert rejected[0][1] == "WorkerBusyError"
    loser = rejected[0][0]
    assert _state(conn, settings, loser) is SessionState.CREATED   # never started


def test_active_session_id_matches_the_active_thread(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker(max_iterations=6)
    w.start(sid, _spec())
    assert w.active_session_id == sid
    assert w.active_thread is not None and sid in w.active_thread.name
    w.wait(JOIN_TIMEOUT)
    assert w.active_session_id is None and w.active_thread is None


# ===================== stop / emergency stop ================================

def test_stop_uses_the_existing_lifecycle(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    w.start(sid, _spec())
    w.wait(JOIN_TIMEOUT)
    if _state(conn, settings, sid) is SessionState.RUNNING:
        w.stop(sid)
    assert _state(conn, settings, sid) is SessionState.STOPPED


def test_emergency_stop_uses_the_authoritative_mechanism(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    w.start(sid, _spec())
    w.wait(JOIN_TIMEOUT)
    w.emergency_stop(sid)

    machine = SessionMachine.load(conn, settings, sid)
    assert machine.state is SessionState.EMERGENCY_STOPPED
    # the EXISTING out-of-band, per-session kill flag file was engaged
    flag = pathlib.Path(settings.control_dir) / f"EMERGENCY_{sid}"
    assert flag.exists()
    assert machine.kill_switch_engaged() is True


def test_duplicate_emergency_stop_is_safe(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    w.start(sid, _spec())
    w.wait(JOIN_TIMEOUT)
    first = w.emergency_stop(sid)
    second = w.emergency_stop(sid)                 # idempotent, no raise
    assert _state(conn, settings, sid) is SessionState.EMERGENCY_STOPPED
    assert isinstance(first, WorkerStatus) and isinstance(second, WorkerStatus)


def test_emergency_stop_halts_a_running_loop_and_clears_runtime_state(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker(max_iterations=200)                 # long enough to interrupt
    w.start(sid, _spec())
    w.emergency_stop(sid)
    final = w.wait(JOIN_TIMEOUT)
    assert final.running is False
    assert w.active_session_id is None and w.active_thread is None
    assert _state(conn, settings, sid) is SessionState.EMERGENCY_STOPPED


# ===================== loop failure handling ================================

class _BoomWorker(ResearchWorker):
    """Forces the loop-construction path to raise, exercising the error route."""
    def _run_loop(self, conn, session_id, spec):
        raise RuntimeError("secret-token-abc123 leaked into the message")


def test_loop_exception_is_contained_and_session_marked_failed(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = _BoomWorker(settings, policy=_policy(),
                    resource_governor=_governor(), backend=ExecutionBackend.LAB)
    w.start(sid, _spec())
    final = w.wait(JOIN_TIMEOUT)

    assert final.running is False
    assert final.error_category == "RuntimeError"          # class name only
    assert final.stop_reason is None
    assert _state(conn, settings, sid) is SessionState.FAILED
    assert w.active_session_id is None and w.active_thread is None


def test_exception_message_and_traceback_never_reach_the_result(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = _BoomWorker(settings, policy=_policy(),
                    resource_governor=_governor())
    w.start(sid, _spec())
    final = w.wait(JOIN_TIMEOUT)
    rendered = repr(final) + str(dataclasses.asdict(final))
    assert "secret-token-abc123" not in rendered
    assert "Traceback" not in rendered and "File \"" not in rendered


def test_worker_recovers_and_can_start_another_session_after_failure(lab):
    conn, settings, new_session, worker = lab
    a, b = new_session("A"), new_session("B")
    w = _BoomWorker(settings, policy=_policy(), resource_governor=_governor())
    w.start(a, _spec())
    w.wait(JOIN_TIMEOUT)
    assert _state(conn, settings, a) is SessionState.FAILED
    assert w.active_session_id is None
    w.start(b, _spec())                       # slot released
    w.wait(JOIN_TIMEOUT)


# ===================== persistence isolation ================================

def test_other_sessions_are_untouched_by_the_policy(lab):
    conn, settings, new_session, worker = lab
    a, b, c = new_session("A"), new_session("B"), new_session("C")
    w = worker()
    w.start(a, _spec())
    w.wait(JOIN_TIMEOUT)

    rows = conn.execute("SELECT session_id, state FROM sessions "
                        "ORDER BY created_at").fetchall()
    ids = {r["session_id"] for r in rows}
    assert {a, b, c} <= ids                                  # nothing deleted
    states = {r["session_id"]: r["state"] for r in rows}
    assert states[b] == SessionState.CREATED.value           # untouched
    assert states[c] == SessionState.CREATED.value
    # their research rows survive too
    for sid in (b, c):
        assert conn.execute("SELECT 1 FROM research_sessions WHERE session_id=?",
                            (sid,)).fetchone() is not None


# ===================== service wiring =======================================

def test_service_delegates_lifecycle_to_the_worker(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    svc = NovaApplicationService(conn, settings, worker=w)

    status = svc.start_research(StartResearch(session_id=sid))
    assert isinstance(status, WorkerStatus) and status.running is True
    w.wait(JOIN_TIMEOUT)

    if _state(conn, settings, sid) is SessionState.RUNNING:
        svc.stop_research(StopResearch(session_id=sid))
    assert _state(conn, settings, sid) is SessionState.STOPPED


def test_service_emergency_stop_routes_to_the_engine(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    svc = NovaApplicationService(conn, settings, worker=w)
    svc.start_research(StartResearch(session_id=sid))
    w.wait(JOIN_TIMEOUT)
    svc.emergency_stop(EmergencyStop(session_id=sid))
    assert _state(conn, settings, sid) is SessionState.EMERGENCY_STOPPED
    assert (pathlib.Path(settings.control_dir) / f"EMERGENCY_{sid}").exists()


def test_service_requires_typed_commands(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    svc = NovaApplicationService(conn, settings, worker=worker())
    for bad in (sid, {"session_id": sid}, None, 42):
        with pytest.raises(ApplicationServiceError):
            svc.start_research(bad)
        with pytest.raises(ApplicationServiceError):
            svc.stop_research(bad)
        with pytest.raises(ApplicationServiceError):
            svc.emergency_stop(bad)


def test_service_without_a_worker_refuses_lifecycle(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    svc = NovaApplicationService(conn, settings)          # read-only service
    with pytest.raises(ApplicationServiceError):
        svc.start_research(StartResearch(session_id=sid))


def test_service_rejects_a_non_worker(lab):
    conn, settings, new_session, worker = lab
    with pytest.raises(ApplicationServiceError):
        NovaApplicationService(conn, settings, worker=object())


def test_service_surfaces_stop_reason_from_the_worker(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    svc = NovaApplicationService(conn, settings, worker=w)
    svc.start_research(StartResearch(session_id=sid))
    final = w.wait(JOIN_TIMEOUT)
    summary = svc.get_research_summary(sid)
    assert summary.stop_reason == final.stop_reason is not None


def test_service_returns_no_thread_or_engine_object(lab):
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = worker()
    svc = NovaApplicationService(conn, settings, worker=w)
    status = svc.start_research(StartResearch(session_id=sid))
    w.wait(JOIN_TIMEOUT)
    assert dataclasses.is_dataclass(status)
    for value in dataclasses.asdict(status).values():
        assert value is None or isinstance(value, (str, int, bool))
    for banned in ("thread", "_thread", "loop", "runner", "executor", "conn"):
        assert not hasattr(status, banned)


# ===================== static security boundary =============================

def _scan(rel):
    src = (_ROOT / rel).read_text()
    tree = ast.parse(src)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and \
               isinstance(body[0].value, ast.Constant) and \
               isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
    modules, names, literals, identifiers = set(), set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.name.split(".")[0] for a in node.names)
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                modules.add(node.module.split(".")[0])
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings:
                literals.add(node.value)
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}
            identifiers.add(node.id)
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "environ"}
            identifiers.add(node.attr)
    return modules, names, literals, identifiers


def test_worker_imports_no_kali_credential_or_shell_machinery():
    modules, names, literals, identifiers = _scan("app/worker.py")
    assert modules & {"subprocess", "socket", "ssl", "requests", "urllib",
                      "keyring", "http", "asyncio", "multiprocessing"} == set()
    banned = {"KaliControlledExecutor", "VmrunProgramAdapter", "GuestCredential",
              "MacOSKeychainCredentialProvider", "VmrunCredentialBoundary",
              "GuestExecutionPreparer", "SecurityCommandKeychainAdapter",
              "KaliReadinessChecker", "GuestEnvironmentReader"}
    assert names & banned == set(), names & banned
    assert identifiers & banned == set(), identifiers & banned
    for text in literals:
        low = text.lower()
        for token in ("vmrun", "keychain", "runprograminguest", "-gu", "-gp",
                      "/bin/", "/usr/bin/", "password", "secret"):
            assert token not in low, (token, text)


def test_worker_uses_the_existing_lab_route_not_a_hand_built_executor():
    modules, names, _, identifiers = _scan("app/worker.py")
    assert "build_executor" in names            # typed backend -> engine executor
    assert "LabControlledToolExecutor" not in names
    assert "ResearchLoop" in names and "ExperimentRunner" in names
    # no second emergency mechanism / state machine of its own
    assert "ALLOWED" not in names and "SessionState" in names


def test_worker_has_no_daemon_threads():
    src = (_ROOT / "app" / "worker.py").read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "daemon":
                    assert isinstance(kw.value, ast.Constant) and kw.value.value is False


def test_worker_never_force_kills_a_thread():
    _, names, _, identifiers = _scan("app/worker.py")
    for banned in ("kill", "terminate", "_stop", "_delete", "ctypes",
                   "PyThreadState_SetAsyncExc", "signal"):
        assert banned not in identifiers and banned not in names, banned


def test_worker_runtime_state_is_minimal():
    """Only coordination state -- no duplicated persistence."""
    src = (_ROOT / "app" / "worker.py").read_text()
    tree = ast.parse(src)
    assigned = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store) \
                and isinstance(node.value, ast.Name) and node.value.id == "self":
            assigned.add(node.attr)
    # `_web_discovery` (bool) and `_transport` (injected wiring) are Step 12
    # CONFIGURATION -- the same category as `_backend`/`_loop_config`, decided at
    # construction and never a duplicated persistence store. `_ai_brain` (Step 17)
    # is the same category: an injected, optional reasoning advisor, not a store.
    # The anti-persistence guarantee below is unchanged.
    assert assigned == {"_settings", "_policy", "_resource_governor",
                        "_backend", "_loop_config", "_lock", "_active_session_id",
                        "_active_thread", "_last_status",
                        "_web_discovery", "_transport", "_ai_brain"}
    for banned in ("_experiments", "_findings", "_hypotheses", "_observations",
                   "_sessions", "_audit", "_registry", "_credentials"):
        assert banned not in assigned


def test_service_does_not_run_the_loop_itself():
    _, names, _, identifiers = _scan("app/service.py")
    assert "ResearchLoop" not in names and "ResearchLoop" not in identifiers
    assert "ExperimentRunner" not in names
    src = (_ROOT / "app" / "service.py").read_text()
    assert "loop.run(" not in src and "ResearchLoop(" not in src


def test_start_reserves_under_a_lock():
    """The reservation must not be a check-then-set outside the lock."""
    src = (_ROOT / "app" / "worker.py").read_text()
    tree = ast.parse(src)
    start = next(n for n in ast.walk(tree)
                 if isinstance(n, ast.FunctionDef) and n.name == "start")
    withs = [n for n in ast.walk(start) if isinstance(n, ast.With)]
    assert withs, "start() must take the lock"
    guarded = set()
    for w in withs:
        for node in ast.walk(w):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
                guarded.add(node.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                guarded.add(node.func.attr)
    # reservation AND thread launch both happen inside the critical section
    assert {"_active_session_id", "_active_thread"} <= guarded
    assert "start" in guarded


# ===================== step 4.1: public FAILED lifecycle API ================

def test_loop_exception_routes_through_the_public_fail_api(lab):
    """The worker reaches FAILED via SessionMachine.fail(), and the transition
    is audited by the engine's own lifecycle action."""
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = _BoomWorker(settings, policy=_policy(), resource_governor=_governor())
    w.start(sid, _spec())
    final = w.wait(JOIN_TIMEOUT)

    assert final.error_category == "RuntimeError"
    assert _state(conn, settings, sid) is SessionState.FAILED
    machine = SessionMachine.load(conn, settings, sid)
    failed = [e for e in machine.audit.events(sid) if e.action == "session.failed"]
    assert len(failed) == 1
    assert failed[0].actor == "SYSTEM"
    assert failed[0].details.get("reason") == "loop_error"


def test_worker_never_touches_the_private_transition_api():
    """Source-level: no private lifecycle access anywhere in the worker."""
    src = (_ROOT / "app" / "worker.py").read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr != "_transition", "worker must not call _transition"
            assert node.attr != "_set_state", "worker must not call _set_state"
    # ...and it does use the public entry point
    called = {n.func.attr for n in ast.walk(tree)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert "fail" in called


def test_emergency_stop_still_wins_over_fail(lab):
    """A latched session is not overwritten by the failure path."""
    conn, settings, new_session, worker = lab
    sid = new_session()
    w = _BoomWorker(settings, policy=_policy(), resource_governor=_governor())
    SessionMachine.load(conn, settings, sid).start()
    SessionMachine.load(conn, settings, sid).emergency_stop(reason="human")
    # drive the failure path directly against the latched session
    own = db.connect(settings.db_path)
    try:
        w._mark_failed(own, sid)
    finally:
        own.close()
    assert _state(conn, settings, sid) is SessionState.EMERGENCY_STOPPED
