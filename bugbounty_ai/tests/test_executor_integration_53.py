import ast
import inspect
import pathlib
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.executor import ExperimentExecutor, LabSimulatedExecutor, SimulatedResult
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.research.finding import FindingGateError, FindingStatus
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus, hypothesis_id_for
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import ToolAdapter
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest, ExecutionRequestError
from bugbounty_ai.tools.lab_executor import ExecutionContextError, LabControlledToolExecutor
from bugbounty_ai.tools.registry import ToolCapability, ToolDefinition, ToolRegistry, tool_id_for


def M(v):
    return MetricValue.ok(v)


NORMAL = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
                      swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))
CRITICAL = HostSnapshot(memory_pressure=M(0.95), free_memory_gb=M(0.5), total_memory_gb=M(16.0),
                        swap_used_gb=M(4.0), cpu_load_ratio=M(1.9), thermal_pressure=M(0.95))


class CountingExecutor(ExperimentExecutor):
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


def _setup(tmp_path, *, host=NORMAL, calls=20, sid=None, sub="a", executor="default"):
    """executor='default' exercises the new default wiring (no executor passed)."""
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="wire")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    kwargs = dict(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host)))
    if executor != "default":
        kwargs["executor"] = executor
    runner = ExperimentRunner(**kwargs)
    reg = _registry()
    adapter = ToolAdapter(reg, conn, sid, audit=machine.audit)
    boundary = ExecutionBoundary(conn, sid, reg, audit=machine.audit)
    return conn, machine, rs, sid, runner, adapter, boundary, reg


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


# ---- 1: default wiring ----------------------------------------------------------

def test_runner_defaults_to_the_controlled_executor(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    assert isinstance(runner._executor, LabControlledToolExecutor)
    assert not isinstance(runner._executor, LabSimulatedExecutor)
    conn.close()


def test_default_loop_execution_path_uses_the_controlled_executor(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    loop = ResearchLoop(rs, runner, _policy(), config=LoopConfig(max_iterations=4))
    spec = TargetSpec(program="lab:juice-shop", host="app.example.com", application="web",
                      endpoints=(EndpointSpec(path="/api/account",
                                              parameters=(ParameterSpec(name="user_id"),),
                                              behaviors=("authorization",)),))
    report = loop.run(spec)
    assert report.executed > 0
    assert isinstance(runner._executor, LabControlledToolExecutor)
    assert len(rs.observations().all()) == report.executed
    conn.close()


def test_injection_is_still_honoured(tmp_path):
    """Dependency injection preserved: an explicit executor still wins."""
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(
        tmp_path, executor=LabSimulatedExecutor(lab_mode=True))
    assert isinstance(runner._executor, LabSimulatedExecutor)
    conn.close()


def test_no_production_code_constructs_the_old_executor_as_default():
    """The only default in production code is the controlled one."""
    hits = []
    for f in pathlib.Path("bugbounty_ai").rglob("*.py"):
        if "tests" in f.parts or "__pycache__" in f.parts:
            continue
        for node in ast.walk(ast.parse(f.read_text())):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "LabSimulatedExecutor"):
                hits.append(f.name)
    # Only the controlled executor instantiates the primitive, as its delegate.
    assert set(hits) <= {"lab_executor.py"}, hits


# ---- 2/4: end-to-end LAB flow ------------------------------------------------------

def test_end_to_end_flow_through_the_controlled_executor(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    r = _submit(boundary, _req(sid, x, b), runner, sid)
    assert r.outcome is RunOutcome.EXECUTED

    obs = rs.observations().get(r.observation_id)
    assert obs is not None
    ev = rs.evidence().create_from_observation(obs)
    assessment = rs.critic().assess(obs.observation_id, ev.evidence_id)
    assert assessment.status_after in (HypothesisStatus.SUPPORTED,
                                       HypothesisStatus.WEAKENED)
    res = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                      observation_id=obs.observation_id,
                                      evidence_id=ev.evidence_id)
    f = rs.findings().get(res.finding_id)
    assert f.status is FindingStatus.VALIDATING          # never auto-CONFIRMED
    assert f.gate.human_validated is False
    with pytest.raises(FindingGateError):
        rs.findings().transition(res.finding_id, FindingStatus.CONFIRMED)
    conn.close()


def test_controlled_result_matches_the_primitive_contract(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)
    produced = runner._executor.execute(stored)
    assert produced == LabSimulatedExecutor(lab_mode=True).execute(stored)
    conn.close()


# ---- 3: gate preservation ------------------------------------------------------------

@pytest.mark.parametrize("case", ["scope", "approval", "budget", "resource", "emergency"])
def test_gates_still_block_before_the_default_executor(tmp_path, case):
    host = CRITICAL if case == "resource" else NORMAL
    calls = 0 if case == "budget" else 20
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(
        tmp_path, host=host, calls=calls)
    # Wrap the DEFAULT executor so calls are counted without replacing it.
    counting = CountingExecutor(runner._executor)
    assert isinstance(counting._inner, LabControlledToolExecutor)
    runner._executor = counting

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
    assert counting.calls == 0
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    if case == "emergency":
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    conn.close()


def test_approved_high_risk_reaches_the_controlled_executor(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    counting = CountingExecutor(runner._executor)
    runner._executor = counting
    b, h, x = _prepare(adapter, rs, tool="rolecmp", action="compare.role_access",
                       vuln_class="ROLE_CONFUSION")
    req = _req(sid, x, b)
    assert _submit(boundary, req, runner, sid).outcome is RunOutcome.REQUIRE_HUMAN
    assert counting.calls == 0

    rs.approval_gate().grant(x.experiment_id, actor=Actor.HUMAN)
    r = _submit(boundary, req, runner, sid)
    assert r.outcome is RunOutcome.EXECUTED and counting.calls == 1
    assert conn.execute("SELECT COUNT(*) AS n FROM gate_clearances "
                        "WHERE consumed_at IS NOT NULL").fetchone()["n"] == 1
    conn.close()


# ---- 5: session isolation --------------------------------------------------------------

def test_cross_session_execution_is_rejected(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)

    # The default executor of another session refuses this experiment.
    foreign = LabControlledToolExecutor(conn=conn, session_id="other-session")
    with pytest.raises(ExecutionContextError):
        foreign.execute(stored)
    # And the boundary refuses a cross-session request outright.
    with pytest.raises(ExecutionRequestError):
        ExecutionBoundary(conn, "other-session", reg).validate(
            ExecutionRequest(session_id="other-session", experiment_id=x.experiment_id,
                             tool_id=b.tool_id, action_type=x.action_type))
    conn.close()


def test_unbound_tool_cannot_execute(tmp_path):
    """No registry entry / no binding -> no execution."""
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    counting = CountingExecutor(runner._executor)
    runner._executor = counting

    b = adapter.resolve(tool_id_for("rescmp", "1.0"), "compare.resource_access")
    h = Hypothesis(hypothesis_id=hypothesis_id_for(sid, "app.example.com", "IDOR", "nb"),
                   session_id=sid, vuln_class="IDOR", statement="nb",
                   target_ref="app.example.com")
    rs.hypotheses().create(h)
    x = adapter.prepare_experiment(b, hypothesis=h, target_ref="app.example.com",
                                   auth=_policy().authorization())
    # deliberately no record_binding()
    with pytest.raises(ExecutionRequestError):
        _submit(boundary, _req(sid, x, b), runner, sid)
    assert counting.calls == 0
    conn.close()


# ---- 6: idempotency ----------------------------------------------------------------------

def test_duplicate_execution_calls_the_executor_once(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    counting = CountingExecutor(runner._executor)
    runner._executor = counting
    b, h, x = _prepare(adapter, rs)
    req = _req(sid, x, b)

    r1 = _submit(boundary, req, runner, sid)
    r2 = _submit(boundary, req, runner, sid)
    assert r1.outcome is RunOutcome.EXECUTED and r2.outcome is RunOutcome.DUPLICATE
    assert counting.calls == 1
    assert len(rs.observations().all()) == 1

    obs = rs.observations().get(r1.observation_id)
    ev1 = rs.evidence().create_from_observation(obs)
    ev2 = rs.evidence().create_from_observation(obs)
    assert ev1.evidence_id == ev2.evidence_id and len(rs.evidence().all()) == 1
    s1 = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                     observation_id=obs.observation_id,
                                     evidence_id=ev1.evidence_id)
    s2 = rs.synthesizer().synthesize(hypothesis_id=h.hypothesis_id,
                                     observation_id=obs.observation_id,
                                     evidence_id=ev1.evidence_id)
    assert s1.finding_id == s2.finding_id and len(rs.findings().all()) == 1
    conn.close()


# ---- 7: no direct bypass -------------------------------------------------------------------

def test_no_production_path_calls_an_executor_outside_the_runner():
    """AST check; `conn.execute(...)` SQL calls are excluded deliberately."""
    # SQL receivers (a cursor/connection): DB calls, not executor dispatch.
    db_receivers = {"conn", "raw", "cursor", "cur", "_conn", "connection"}
    sql_calls = {("worker.py", "thread_conn"),
                 ("chat_migration.py", "source"), ("chat_migration.py", "target")}
    app_command = ("http_server.py", "TaskService")
    callers = {}
    for f in pathlib.Path("bugbounty_ai").rglob("*.py"):
        if "tests" in f.parts or "__pycache__" in f.parts:
            continue
        for node in ast.walk(ast.parse(f.read_text())):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "execute"):
                value = node.func.value
                name = (value.id if isinstance(value, ast.Name)
                        else value.attr if isinstance(value, ast.Attribute) else "")
                if name in db_receivers or (f.name, name) in sql_calls or (f.name, name) == app_command:
                    continue
                callers.setdefault(f.name, set()).add(name)
    # http_observer_executor.py (Step 10) is a composing executor in the same
    # runner slot: for a non-HTTP action it delegates to the existing controlled
    # executor via `_fallback`, only after the gates have run. Pinned to that one
    # receiver, so it is not an execution path outside the runner.
    assert set(callers) <= {
        "runner.py", "lab_executor.py", "http_observer_executor.py",
        "browser_adapter.py", "burp_adapter.py", "kali_adapter.py", "execution_backend.py",
    }, callers
    assert callers["runner.py"] == {"_executor"}
    assert callers["lab_executor.py"] == {"_simulator"}
    assert callers["http_observer_executor.py"] == {"_fallback"}


def test_loop_does_not_touch_an_executor():
    src = pathlib.Path("bugbounty_ai/research/loop.py").read_text()
    tree = ast.parse(src)
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
        elif isinstance(node, ast.Import):
            imported += [a.name for a in node.names]
    assert not any("executor" in m.lower() for m in imported), imported
    assert "LabControlledToolExecutor(" not in src


# ---- 8: old executor compatibility -----------------------------------------------------------

def test_old_executor_contract_is_unchanged(tmp_path):
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    b, h, x = _prepare(adapter, rs)
    stored = rs.experiments().get(x.experiment_id)
    old = LabSimulatedExecutor(lab_mode=True)
    r1, r2 = old.execute(stored), old.execute(stored)
    assert r1 == r2 and isinstance(r1, SimulatedResult)
    assert r1.experiment_id == stored.experiment_id
    conn.close()


def test_controlled_executor_is_stricter_than_the_primitive(tmp_path):
    """The primitive accepts a fabricated experiment; the controlled one does not."""
    conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(tmp_path)
    ghost = Experiment(experiment_id="x-ghost", session_id=sid, hypothesis_id=None,
                       target_ref="app.example.com", action_type="observe.response",
                       idempotency_key="k-ghost")
    assert LabSimulatedExecutor(lab_mode=True).execute(ghost) is not None
    with pytest.raises(ExecutionContextError):
        runner._executor.execute(ghost)
    conn.close()


# ---- 9: no escape --------------------------------------------------------------------------

def test_integration_code_has_no_escape_hatches():
    for rel in ("research/runner.py", "tools/lab_executor.py", "tools/execution.py",
                "tools/adapter.py"):
        path = pathlib.Path("bugbounty_ai") / rel
        src = path.read_text()
        tree = ast.parse(src)
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        forbidden = {"socket", "subprocess", "os", "sys", "urllib", "urllib.request",
                     "requests", "http", "http.client", "paramiko", "selenium",
                     "importlib", "pty", "ctypes", "shutil", "multiprocessing"}
        assert forbidden.isdisjoint(set(imported)), (rel, imported)

        called = {n.func.id for n in ast.walk(tree)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        assert not ({"eval", "exec", "compile", "__import__"} & called), rel
        for marker in ("Popen", "os.system", "http://", "https://", "/bin/", "sh -c"):
            assert marker not in src, (rel, marker)


def test_default_wiring_is_deterministic(tmp_path):
    def signature(sub):
        conn, machine, rs, sid, runner, adapter, boundary, reg = _setup(
            tmp_path, sid="s-determinism", sub=sub)
        b, h, x = _prepare(adapter, rs)
        r = _submit(boundary, _req(sid, x, b), runner, sid)
        obs = rs.observations().get(r.observation_id)
        sig = (type(runner._executor).__name__, r.outcome, r.gate_failed,
               obs.outcome, obs.result_ref)
        conn.close()
        return sig

    assert signature("d1") == signature("d2") == signature("d3")
