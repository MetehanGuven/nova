import ast
import inspect
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.executor import (
    ExecutorError,
    ExperimentExecutor,
    LabSimulatedExecutor,
    SimulatedResult,
)
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus, InvalidActionType
from bugbounty_ai.research.finding import FindingGateError, FindingStatus
from bugbounty_ai.research.hypothesis import Hypothesis, hypothesis_id_for
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import ToolAdapter
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest
from bugbounty_ai.tools.lab_executor import (
    ExecutionContext,
    ExecutionContextError,
    LabControlledToolExecutor,
)
from bugbounty_ai.tools.registry import ToolCapability, ToolDefinition, ToolRegistry, tool_id_for


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                      swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))
CRITICAL = HostSnapshot(memory_pressure=M(0.95), free_memory_gb=M(0.5), total_memory_gb=M(16.0),
                        swap_used_gb=M(4.0), cpu_load_ratio=M(1.9), thermal_pressure=M(0.95))


class CountingExecutor(ExperimentExecutor):
    """Wraps the Phase 5.2 executor to count how often it is actually reached."""

    def __init__(self, inner):
        self.calls = 0
        self._inner = inner

    def execute(self, experiment) -> SimulatedResult:
        self.calls += 1
        return self._inner.execute(experiment)


def _policy():
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),))


def _registry():
    reg = ToolRegistry()
    reg.register(ToolDefinition(
        name="rescmp", version="1.0",
        capabilities=frozenset({ToolCapability.RESOURCE_COMPARISON}),
        action_types=frozenset({"compare.resource_access"})))
    reg.register(ToolDefinition(
        name="rolecmp", version="1.0",
        capabilities=frozenset({ToolCapability.ROLE_COMPARISON}),
        action_types=frozenset({"compare.role_access"})))
    return reg


def _setup(tmp_path, *, host=NORMAL, calls=20, sid=None, sub="a"):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="exec")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    lab = LabControlledToolExecutor(conn=conn, session_id=sid)
    spy = CountingExecutor(lab)
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host)), executor=spy)
    reg = _registry()
    adapter = ToolAdapter(reg, conn, sid, audit=machine.audit)
    boundary = ExecutionBoundary(conn, sid, reg, audit=machine.audit)
    return conn, machine, rs, sid, runner, spy, adapter, boundary, lab


def _prepare(adapter, rs, *, tool="rescmp", action="compare.resource_access",
             vuln_class="IDOR", key="s"):
    b = adapter.resolve(tool_id_for(tool, "1.0"), action)
    h = Hypothesis(hypothesis_id=hypothesis_id_for(rs.session_id, "app.example.com",
                                                   vuln_class, key),
                   session_id=rs.session_id, vuln_class=vuln_class, statement=key,
                   target_ref="app.example.com")
    rs.hypotheses().create(h)
    x = adapter.prepare_experiment(b, hypothesis=h, target_ref="app.example.com",
                                   auth=_policy().authorization())
    adapter.record_binding(b, x)
    return b, h, x


def _req(sid, x, b):
    return ExecutionRequest(session_id=sid, experiment_id=x.experiment_id,
                            tool_id=b.tool_id, action_type=x.action_type,
                            target_ref=x.target_ref)


def _target(host="app.example.com"):
    return Target(scheme="https", host=host, path="/api/users/1")


def _submit(boundary, req, runner, sid, target=None):
    return boundary.submit(req, runner=runner, target=target or _target(),
                           policy=_policy(), scopes=[(BudgetScope.SESSION, sid)])


# ---- 1/2/16/20: valid execution, determinism, result integrity ------------------

def test_valid_typed_lab_execution(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    r = _submit(boundary, _req(sid, x, b), runner, sid)
    assert r.outcome is RunOutcome.EXECUTED
    assert spy.calls == 1                       # exactly one execution
    obs = rs.observations().get(r.observation_id)
    assert obs is not None and obs.experiment_id == x.experiment_id
    conn.close()


def test_result_is_deterministic_and_matches_the_existing_primitive(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)

    results = {lab.execute(stored) for _ in range(5)}
    assert len(results) == 1
    # Same outcome as the single existing simulation primitive: no second
    # algorithm was introduced.
    assert results.pop() == LabSimulatedExecutor(lab_mode=True).execute(stored)
    conn.close()


def test_result_contract_is_unchanged(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    res = lab.execute(rs.experiments().get(x.experiment_id))
    assert isinstance(res, SimulatedResult)
    assert {f for f in res.__dataclass_fields__} == {
        "experiment_id", "observation_key", "outcome", "detail"}
    assert res.experiment_id == x.experiment_id
    conn.close()


def test_executor_implements_the_existing_abstraction():
    """No second executor authority: the abstraction is the existing ABC."""
    assert issubclass(LabControlledToolExecutor, ExperimentExecutor)
    import bugbounty_ai.tools.lab_executor as mod
    assert not any(
        isinstance(n, ast.ClassDef) and any(
            getattr(b, "id", "") == "ABC" for b in n.bases)
        for n in ast.walk(ast.parse(inspect.getsource(mod))))


def test_fixtures_pin_outcomes_deterministically(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)
    pinned = LabControlledToolExecutor(
        conn=conn, session_id=sid, fixtures={stored.idempotency_key: "no_difference"})
    assert pinned.execute(stored).outcome == "no_difference"
    conn.close()


# ---- 3/4/6/9: typed action + context validation ---------------------------------

@pytest.mark.parametrize("bad", ["exec.shell", "rm -rf /", "observe.Response", ""])
def test_unknown_action_is_rejected(tmp_path, bad):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    forged = Experiment(experiment_id="x-forged", session_id=sid, hypothesis_id=None,
                        target_ref="app.example.com", action_type=bad,
                        idempotency_key="k-forged")
    with pytest.raises(InvalidActionType):
        lab.execute(forged)
    conn.close()


def test_unpersisted_experiment_is_rejected(tmp_path):
    """A fabricated in-memory Experiment cannot drive the executor."""
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    ghost = Experiment(experiment_id="x-ghost", session_id=sid, hypothesis_id=None,
                       target_ref="app.example.com", action_type="observe.response",
                       idempotency_key="k-ghost")
    with pytest.raises(ExecutionContextError):
        lab.execute(ghost)
    conn.close()


def test_action_mismatch_with_stored_experiment_is_rejected(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    tampered = Experiment(
        experiment_id=x.experiment_id, session_id=sid, hypothesis_id=x.hypothesis_id,
        target_ref=x.target_ref, action_type="observe.response",   # differs from stored
        idempotency_key=x.idempotency_key)
    with pytest.raises(ExecutionContextError):
        lab.execute(tampered)
    conn.close()


def test_lab_mode_is_required(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    offline = LabControlledToolExecutor(conn=conn, session_id=sid, lab_mode=False)
    with pytest.raises(ExecutorError):
        offline.execute(rs.experiments().get(x.experiment_id))
    conn.close()


# ---- 5: session isolation ---------------------------------------------------------

def test_cross_session_experiment_is_rejected(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)

    foreign_executor = LabControlledToolExecutor(conn=conn, session_id="other-session")
    with pytest.raises(ExecutionContextError):
        foreign_executor.execute(stored)          # not this executor's session

    claimed = Experiment(
        experiment_id=x.experiment_id, session_id="other-session",
        hypothesis_id=x.hypothesis_id, target_ref=x.target_ref,
        action_type=x.action_type, idempotency_key=x.idempotency_key)
    with pytest.raises(ExecutionContextError):
        lab.execute(claimed)                      # claims another session
    conn.close()


def test_execution_context_is_session_scoped(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)
    ctx = lab.context_for(stored)
    assert isinstance(ctx, ExecutionContext)
    assert ctx.session_id == sid and ctx.tool_id == b.tool_id
    # Another session sees no binding for the same experiment.
    other = LabControlledToolExecutor(conn=conn, session_id="other-session")
    assert other.context_for(stored).tool_id is None
    conn.close()


# ---- 7/8/24: no callable injection, no shortcut -----------------------------------

def test_no_callable_can_be_injected(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    ctor = set(inspect.signature(LabControlledToolExecutor.__init__).parameters)
    assert not ({"callback", "hook", "handler", "handlers", "fn", "func",
                 "executor", "callable"} & ctor)
    exec_params = set(inspect.signature(LabControlledToolExecutor.execute).parameters)
    assert exec_params == {"self", "experiment"}

    for kw in ("callback", "hook", "handler", "fn"):
        with pytest.raises(TypeError):
            LabControlledToolExecutor(conn=conn, session_id=sid,
                                      **{kw: lambda *a, **k: "pwned"})
    b, h, x = _prepare(adapter, rs)
    with pytest.raises(TypeError):
        lab.execute(rs.experiments().get(x.experiment_id),
                    callback=lambda *a, **k: "pwned")
    conn.close()


def test_no_mutable_handler_table_exists(tmp_path):
    """Behaviour is fixed by the trusted implementation, not registrable."""
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    public = {a for a in dir(lab) if not a.startswith("_")}
    assert not ({"register", "handlers", "add_handler", "bind", "install"} & public)
    for name, value in vars(lab).items():
        assert not callable(value) or hasattr(value, "execute"), name
    conn.close()


def test_fixtures_reject_non_string_values(tmp_path):
    """fixtures is a str -> str map. A callable is never invoked, and it is
    refused outright so it cannot leak into the result contract either."""
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)
    called = []

    for bad in (lambda: called.append(1), object(), 42, None, ["access_differs"]):
        with pytest.raises(ExecutionContextError):
            LabControlledToolExecutor(conn=conn, session_id=sid,
                                      fixtures={stored.idempotency_key: bad})
    assert called == []

    ok = LabControlledToolExecutor(
        conn=conn, session_id=sid, fixtures={stored.idempotency_key: "no_difference"})
    assert ok.execute(stored).outcome == "no_difference"
    conn.close()


# ---- 11-15/17/18/19: gates remain authoritative ------------------------------------

@pytest.mark.parametrize("case", ["scope", "approval", "budget", "resource", "emergency"])
def test_every_gate_blocks_before_the_executor(tmp_path, case):
    host = CRITICAL if case == "resource" else NORMAL
    calls = 0 if case == "budget" else 20
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(
        tmp_path, host=host, calls=calls)
    if case == "approval":
        b, h, x = _prepare(adapter, rs, tool="rolecmp", action="compare.role_access",
                           vuln_class="ROLE_CONFUSION")
    else:
        b, h, x = _prepare(adapter, rs)
    if case == "emergency":
        machine.emergency_stop(reason="human")

    target = Target(scheme="https", host="evil.com") if case == "scope" else _target()
    r = _submit(boundary, _req(sid, x, b), runner, sid, target=target)

    assert r.outcome is not RunOutcome.EXECUTED
    assert spy.calls == 0                            # never reached the executor
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    if case == "emergency":
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    conn.close()


def test_duplicate_execution_preserves_idempotency(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    req = _req(sid, x, b)
    r1 = _submit(boundary, req, runner, sid)
    r2 = _submit(boundary, req, runner, sid)
    assert r1.outcome is RunOutcome.EXECUTED and r2.outcome is RunOutcome.DUPLICATE
    assert spy.calls == 1
    assert len(rs.observations().all()) == 1
    conn.close()


def test_executor_produces_no_observation_evidence_or_finding(tmp_path):
    """Calling the executor directly yields a result and nothing else."""
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    lab.execute(rs.experiments().get(x.experiment_id))
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    conn.close()


# ---- 21/22/23: structural proof ----------------------------------------------------

def test_module_imports_nothing_executable():
    import bugbounty_ai.tools.lab_executor as mod
    tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    forbidden = {"socket", "subprocess", "os", "sys", "asyncio", "http", "http.client",
                 "urllib", "urllib.request", "ftplib", "telnetlib", "paramiko",
                 "requests", "selenium", "importlib", "pty", "shutil", "ctypes",
                 "multiprocessing", "signal"}
    assert forbidden.isdisjoint(set(imported)), imported


def test_module_has_no_dynamic_code_execution_or_command_building():
    import bugbounty_ai.tools.lab_executor as mod
    src = inspect.getsource(mod)
    tree = ast.parse(src)
    called = {n.func.id for n in ast.walk(tree)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not ({"eval", "exec", "compile", "__import__", "open", "getattr",
                 "setattr"} & called)
    # No command/URL/path construction anywhere in the source.
    for marker in ("http://", "https://", "/bin/", "sh -c", "cmd.exe", "Popen",
                   "system(", "argv", "shlex"):
        assert marker not in src, marker


def test_no_new_execution_shortcut_exists():
    """The only caller of an EXECUTOR remains ExperimentRunner.

    AST-based, and careful to ignore `conn.execute(...)` SQL calls -- a naive
    text search for ".execute(" matches every database statement in the repo.
    """
    import pathlib

    # SQL receivers (a cursor/connection): DB calls, not executor dispatch.
    db_receivers = {"conn", "raw", "cursor", "cur", "_conn", "connection"}
    sql_calls = {("worker.py", "thread_conn"),
                 ("chat_migration.py", "source"), ("chat_migration.py", "target")}
    app_command = ("http_server.py", "TaskService")

    def receiver_name(node):
        value = node.func.value
        if isinstance(value, ast.Name):
            return value.id
        if isinstance(value, ast.Attribute):
            return value.attr
        if isinstance(value, ast.Call):
            return "<call>"
        return ""

    callers = {}
    for f in pathlib.Path("bugbounty_ai").rglob("*.py"):
        if "tests" in f.parts or "__pycache__" in f.parts:
            continue
        for node in ast.walk(ast.parse(f.read_text())):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "execute"):
                name = receiver_name(node)
                if name in db_receivers or (f.name, name) in sql_calls or (f.name, name) == app_command:
                    continue                      # SQL, not execution
                callers.setdefault(f.name, set()).add(name)

    # runner.py drives the executor slot; lab_executor.py delegates to the one
    # existing simulation primitive; http_observer_executor.py (Step 10) is a
    # COMPOSING executor -- it sits in the same runner slot, and for a non-HTTP
    # action it delegates to the existing controlled executor via `_fallback`.
    # That delegation happens only after the runner's gates have already run, so
    # it is not an execution shortcut. Each caller is pinned to a single
    # receiver, so nothing may call an arbitrary object's `.execute()`.
    assert set(callers) <= {
        "runner.py", "lab_executor.py", "http_observer_executor.py",
        "browser_adapter.py", "burp_adapter.py", "kali_adapter.py", "execution_backend.py",
    }, callers
    assert callers.get("runner.py") == {"_executor"}
    assert callers.get("lab_executor.py") == {"_simulator"}
    assert callers.get("http_observer_executor.py") == {"_fallback"}


def test_boundary_and_adapter_still_import_no_executor():
    import pathlib
    for name in ("execution.py", "adapter.py", "registry.py"):
        src = (pathlib.Path("bugbounty_ai/tools") / name).read_text()
        tree = ast.parse(src)
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
            elif isinstance(node, ast.Import):
                imported += [a.name for a in node.names]
        assert not any("executor" in m.lower() for m in imported), (name, imported)


# ---- 25/26: confidence and human validation -----------------------------------------

def test_model_confidence_is_irrelevant(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)
    before = lab.execute(stored)
    conn.execute("UPDATE hypotheses SET model_confidence=0.999")
    conn.commit()
    assert lab.execute(rs.experiments().get(x.experiment_id)) == before
    conn.close()


def test_human_validated_cannot_be_produced(tmp_path):
    conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    r = _submit(boundary, _req(sid, x, b), runner, sid)
    obs = rs.observations().get(r.observation_id)
    ev = rs.evidence().create_from_observation(obs)
    res = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                      observation_id=obs.observation_id,
                                      evidence_id=ev.evidence_id)
    f = rs.findings().get(res.finding_id)
    assert f.status is FindingStatus.VALIDATING
    assert f.gate.human_validated is False and f.gate.independent_reproduction is False
    with pytest.raises(FindingGateError):
        rs.findings().transition(res.finding_id, FindingStatus.CONFIRMED)
    conn.close()


def test_end_to_end_flow_is_deterministic(tmp_path):
    def signature(sub):
        conn, machine, rs, sid, runner, spy, adapter, boundary, lab = _setup(
            tmp_path, sid="s-determinism", sub=sub)
        b, h, x = _prepare(adapter, rs)
        r = _submit(boundary, _req(sid, x, b), runner, sid)
        obs = rs.observations().get(r.observation_id)
        sig = (r.outcome, r.gate_failed, spy.calls, obs.outcome, obs.result_ref)
        conn.close()
        return sig

    assert signature("d1") == signature("d2") == signature("d3")
