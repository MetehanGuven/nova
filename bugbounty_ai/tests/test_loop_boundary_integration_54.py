import ast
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
from bugbounty_ai.research.executor import ExperimentExecutor, SimulatedResult
from bugbounty_ai.research.finding import FindingGateError, FindingStatus
from bugbounty_ai.research.hypothesis import HypothesisStatus
from bugbounty_ai.research.loop import LoopConfig, LoopStop, ResearchLoop
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution import ExecutionBoundary
from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor
from bugbounty_ai.tools.registry import (
    ToolCapability,
    ToolDefinition,
    ToolRegistry,
    default_lab_registry,
)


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


def _policy(host="app.example.com"):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec(host="app.example.com", behaviors=("authorization",)):
    return TargetSpec(
        program="lab:juice-shop", host=host, application="web",
        endpoints=(EndpointSpec(path="/api/account", method="GET",
                                parameters=(ParameterSpec(name="user_id"),),
                                behaviors=tuple(behaviors)),))


def _setup(tmp_path, *, host=NORMAL, calls=50, sid=None, sub="a", policy=None,
           registry=None, config=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sub}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = policy or _policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="loop54")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))
    runner = ExperimentRunner(          # default executor: controlled
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host)))
    counting = CountingExecutor(runner._executor)
    runner._executor = counting
    loop = ResearchLoop(rs, runner, pol, registry=registry,
                        config=config or LoopConfig(max_iterations=6))
    return conn, machine, rs, sid, runner, counting, loop, pol


# ---- 1: the loop goes through the boundary --------------------------------------

def test_loop_execution_path_goes_through_the_boundary(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    seen = []
    original = loop._boundary.submit

    def spy_submit(request, **kw):
        seen.append(request)
        return original(request, **kw)

    loop._boundary.submit = spy_submit
    report = loop.run(_spec())

    assert report.executed > 0
    assert len(seen) == len(report.iterations)          # every attempt via boundary
    for req, it in zip(seen, report.iterations):
        assert req.experiment_id == it.experiment_id
        assert req.tool_id == it.tool_id
    conn.close()


def test_loop_does_not_call_the_runner_directly(tmp_path):
    """If the boundary is the only path, disabling it stops all execution."""
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)

    def refuse(*a, **kw):
        raise AssertionError("boundary bypassed")

    loop._boundary.submit = refuse
    with pytest.raises(AssertionError, match="boundary bypassed"):
        loop.run(_spec())
    assert spy.calls == 0
    assert rs.observations().all() == []
    conn.close()


def test_loop_source_has_no_direct_runner_or_executor_dispatch():
    src = pathlib.Path("bugbounty_ai/research/loop.py").read_text()
    tree = ast.parse(src)
    attrs = {n.func.attr for n in ast.walk(tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert "run" not in attrs, "loop must not call runner.run() directly"
    assert "execute" not in attrs
    assert "submit" in attrs
    for banned in ("_executor", "LabSimulatedExecutor(", "LabControlledToolExecutor(",
                   "runner.run("):
        assert banned not in src, banned


# ---- 2: valid end-to-end ----------------------------------------------------------

def test_valid_end_to_end_pipeline(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    report = loop.run(_spec())

    assert report.stop_reason is LoopStop.ALL_ATTEMPTED
    assert report.executed == spy.calls > 0
    assert len(rs.observations().all()) == report.executed
    assert len(rs.evidence().all()) == report.executed
    assert rs.findings().all() != []
    for it in report.iterations:
        if it.run_outcome == RunOutcome.EXECUTED.value:
            assert it.tool_id and it.evidence_id and it.critic_edge
            assert it.hypothesis_status in ("SUPPORTED", "WEAKENED")
    # Findings never auto-confirm.
    for f in rs.findings().all():
        assert f.status is FindingStatus.VALIDATING
        assert f.gate.independent_reproduction is False
        assert f.gate.human_validated is False
        with pytest.raises(FindingGateError):
            rs.findings().transition(f.finding_id, FindingStatus.CONFIRMED)
    conn.close()


def test_default_registry_is_used_and_is_not_shared(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    assert {t.name for t in loop._registry.all()} == {
        "lab.observer", "lab.parameter-probe",
        "lab.resource-compare", "lab.role-compare"}
    assert loop._registry is not default_lab_registry()      # fresh each time
    conn.close()


# ---- 3: gate blocks ------------------------------------------------------------------

@pytest.mark.parametrize("case", ["scope", "approval", "budget", "resource", "emergency"])
def test_gates_still_block_with_zero_executor_calls(tmp_path, case):
    host = CRITICAL if case == "resource" else NORMAL
    calls = 0 if case == "budget" else 50
    cfg = (LoopConfig(max_iterations=4, vuln_classes=("ROLE_CONFUSION",))
           if case == "approval" else LoopConfig(max_iterations=4))
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(
        tmp_path, host=host, calls=calls, config=cfg)

    if case == "scope":
        # Surface modelled in scope, then researched under a denying policy.
        loop._model_surface(_spec())
        loop._seed_hypotheses()
        strict = _policy(host="other.example.com")
        loop = ResearchLoop(rs, runner, strict, config=LoopConfig(max_iterations=4))
        report = loop.run()
    else:
        if case == "emergency":
            machine.emergency_stop(reason="human")
        report = loop.run(_spec())

    assert report.executed == 0
    assert spy.calls == 0
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.findings().all() == []
    if case == "emergency":
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM gate_clearances").fetchone()["n"] == 0
    conn.close()


def test_high_risk_needs_approval_then_executes(tmp_path):
    cfg = LoopConfig(max_iterations=4, vuln_classes=("ROLE_CONFUSION",))
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path, config=cfg)
    report = loop.run(_spec())
    assert spy.calls == 0
    assert all(i.gate_failed == "approval" for i in report.iterations)

    for it in report.iterations:
        rs.approval_gate().grant(it.experiment_id, actor=Actor.HUMAN)
    resumed = ResearchLoop(rs, runner, pol, config=cfg)
    report2 = resumed.run()
    assert report2.executed > 0 and spy.calls == report2.executed
    conn.close()


# ---- 4/5: mismatch and unknown tools ---------------------------------------------------

def test_registry_without_a_matching_tool_fails_closed(tmp_path):
    """The loop plans compare.resource_access; only an observer is registered."""
    reg = ToolRegistry()
    reg.register(ToolDefinition(
        name="lab.observer", version="1.0",
        capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
        action_types=frozenset({"observe.response"})))
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path, registry=reg)
    report = loop.run(_spec())

    assert report.executed == 0
    assert spy.calls == 0
    assert all(i.note and i.note.startswith("no_registered_tool") for i in report.iterations)
    assert rs.observations().all() == []
    assert rs.evidence().all() == []
    assert rs.experiments().all() == []          # nothing even planned
    conn.close()


def test_empty_registry_fails_closed(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path, registry=ToolRegistry())
    report = loop.run(_spec())
    assert report.executed == 0 and spy.calls == 0
    assert all(i.note and i.note.startswith("no_registered_tool") for i in report.iterations)
    conn.close()


def test_action_consistency_holds_across_the_chain(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    report = loop.run(_spec())
    for it in report.iterations:
        if it.run_outcome != RunOutcome.EXECUTED.value:
            continue
        experiment = rs.experiments().get(it.experiment_id)
        binding = loop._adapter.binding_for(it.experiment_id)
        definition = loop._registry.get(it.tool_id)
        assert experiment.action_type == binding.action_type
        assert binding.action_type in definition.action_types
        assert binding.tool_id == it.tool_id
    conn.close()


def test_execution_without_a_binding_is_refused(tmp_path):
    """Deleting the binding mid-flight makes the boundary refuse."""
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    original = loop._adapter.record_binding
    loop._adapter.record_binding = lambda *a, **kw: None    # skip binding
    report = loop.run(_spec())
    loop._adapter.record_binding = original

    assert spy.calls == 0
    assert all(i.note and i.note.startswith("execution_refused")
               for i in report.iterations)
    assert rs.observations().all() == []
    conn.close()


# ---- 6: session isolation ------------------------------------------------------------

def test_sessions_stay_isolated(tmp_path):
    conn_a, m_a, rs_a, sid_a, run_a, spy_a, loop_a, pol_a = _setup(tmp_path, sub="a")
    loop_a.run(_spec())
    conn_b, m_b, rs_b, sid_b, run_b, spy_b, loop_b, pol_b = _setup(tmp_path, sub="b")
    loop_b.run(_spec())

    a_exp = {x.experiment_id for x in rs_a.experiments().all()}
    b_exp = {x.experiment_id for x in rs_b.experiments().all()}
    assert a_exp and b_exp and a_exp.isdisjoint(b_exp)
    # Session A's boundary cannot see session B's experiment.
    from bugbounty_ai.tools.execution import ExecutionRequest, ExecutionRequestError
    some_b = next(iter(b_exp))
    with pytest.raises(ExecutionRequestError):
        loop_a._boundary.validate(ExecutionRequest(
            session_id=sid_a, experiment_id=some_b,
            tool_id=loop_a._registry.all()[0].tool_id,
            action_type="compare.resource_access"))
    conn_a.close()
    conn_b.close()


def test_binding_lookup_is_session_scoped(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    report = loop.run(_spec())
    executed = [i for i in report.iterations if i.run_outcome == RunOutcome.EXECUTED.value]
    assert executed
    from bugbounty_ai.tools.adapter import ToolAdapter
    foreign = ToolAdapter(loop._registry, conn, "other-session")
    for it in executed:
        assert loop._adapter.binding_for(it.experiment_id) is not None
        assert foreign.binding_for(it.experiment_id) is None
    conn.close()


# ---- 7/8: idempotency and resume ---------------------------------------------------------

def test_rerunning_the_loop_executes_nothing_new(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    loop.run(_spec())
    first_calls = spy.calls
    obs, ev, fnd = (len(rs.observations().all()), len(rs.evidence().all()),
                    len(rs.findings().all()))
    bindings = conn.execute(
        "SELECT COUNT(*) AS n FROM experiment_tool_bindings").fetchone()["n"]
    edges = conn.execute("SELECT COUNT(*) AS n FROM graph_edges").fetchone()["n"]

    resumed = ResearchLoop(rs, runner, pol, config=LoopConfig(max_iterations=6))
    report = resumed.run()
    assert all(i.run_outcome == RunOutcome.DUPLICATE.value for i in report.iterations)
    assert spy.calls == first_calls
    assert len(rs.observations().all()) == obs
    assert len(rs.evidence().all()) == ev
    assert len(rs.findings().all()) == fnd
    assert conn.execute("SELECT COUNT(*) AS n FROM experiment_tool_bindings"
                        ).fetchone()["n"] == bindings
    assert conn.execute("SELECT COUNT(*) AS n FROM graph_edges").fetchone()["n"] == edges
    conn.close()


def test_resume_does_not_duplicate_tool_bound_audit_events(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    loop.run(_spec())
    before = len([e for e in rs.audit.events(sid) if e.action == "tool.bound"])
    ResearchLoop(rs, runner, pol, config=LoopConfig(max_iterations=6)).run()
    after = len([e for e in rs.audit.events(sid) if e.action == "tool.bound"])
    assert before == after > 0
    ok, bad = rs.audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_checkpoints_are_still_written(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    loop.run(_spec())
    n = conn.execute("SELECT COUNT(*) AS n FROM checkpoints WHERE session_id=?",
                     (sid,)).fetchone()["n"]
    assert n > 0
    conn.close()


# ---- 10: traceability ----------------------------------------------------------------------

def test_full_traceability_chain(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    report = loop.run(_spec())
    executed = [i for i in report.iterations if i.run_outcome == RunOutcome.EXECUTED.value]
    assert executed

    for it in executed:
        binding = loop._adapter.binding_for(it.experiment_id)
        experiment = rs.experiments().get(it.experiment_id)
        obs = rs.observations().get(it.observation_id)
        assert binding.tool_id == it.tool_id
        assert experiment.session_id == sid
        assert obs.experiment_id == experiment.experiment_id
        assert loop._registry.get(it.tool_id).name.startswith("lab.")
    events = {e.action for e in rs.audit.events(sid)}
    assert {"tool.bound", "execution.submitted"} <= events
    conn.close()


def test_loop_flow_is_deterministic(tmp_path):
    def signature(sub):
        conn, machine, rs, sid, runner, spy, loop, pol = _setup(
            tmp_path, sid="s-determinism", sub=sub)
        report = loop.run(_spec())
        sig = (report.stop_reason, spy.calls,
               tuple((i.tool_id, i.run_outcome, i.gate_failed, i.critic_edge,
                      i.synthesis_outcome) for i in report.iterations))
        conn.close()
        return sig

    assert signature("d1") == signature("d2") == signature("d3")


# ---- 9: no escape ----------------------------------------------------------------------------

def test_no_new_escape_hatches_in_integration_code():
    for rel in ("research/loop.py", "tools/registry.py", "tools/adapter.py",
                "tools/execution.py"):
        src = (pathlib.Path("bugbounty_ai") / rel).read_text()
        tree = ast.parse(src)
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        forbidden = {"socket", "subprocess", "os", "sys", "urllib", "requests",
                     "http", "http.client", "paramiko", "selenium", "importlib",
                     "pty", "ctypes", "shutil"}
        assert forbidden.isdisjoint(set(imported)), (rel, imported)
        called = {n.func.id for n in ast.walk(tree)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        assert not ({"eval", "exec", "compile", "__import__"} & called), rel
        assert not any(m in src for m in ("Popen", "os.system", "http://", "/bin/"))


def test_only_the_runner_dispatches_to_an_executor():
    # SQL `.execute(...)` receivers (a cursor/connection), excluded because they
    # are database calls, not executor dispatch. `thread_conn` (worker) and
    # `source`/`target` are SQL only in the chat DB migration.
    db_receivers = {"conn", "raw", "cursor", "cur", "_conn", "connection"}
    sql_calls = {("worker.py", "thread_conn"),
                 ("chat_migration.py", "source"), ("chat_migration.py", "target")}
    # `TaskService.execute(...)` is the HTTP handler invoking the application
    # task-service command entry (a classmethod), which itself routes through the
    # worker -> runner -> seven gates. It is an app-layer command dispatch, not a
    # tool executor running a security action, so it is not counted here.
    service_receivers = {"TaskService"}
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
                if name in db_receivers or (f.name, name) in sql_calls or \
                        (f.name == "http_server.py" and name in service_receivers):
                    continue
                callers.setdefault(f.name, set()).add(name)
    # Every remaining `.execute()` is a TOOL executor, and each lives in the
    # runner's executor slot or is a composing executor reached only from it,
    # after the gates have run:
    #   * runner.py drives the slot (`_executor`);
    #   * lab_executor.py wraps the one simulation primitive (`_simulator`);
    #   * http_observer_executor.py delegates non-HTTP actions to the controlled
    #     executor via `_fallback`;
    #   * execution_backend.py's CoordinatedExecutor fills the slot and dispatches
    #     ONLY after re-verifying the DB tool binding, the registry entry and the
    #     action match (fail closed; no silent fallback);
    #   * the browser/burp/kali adapters are the per-tool executors the coordinator
    #     dispatches to (`_executor`), never a free-standing entry point.
    # Each file is pinned to a single receiver below, so nothing may call an
    # arbitrary object's `.execute()` outside this gated chain.
    assert set(callers) <= {
        "runner.py", "lab_executor.py", "http_observer_executor.py",
        "browser_adapter.py", "burp_adapter.py", "kali_adapter.py",
        "execution_backend.py",
    }, callers
    assert callers.get("runner.py") == {"_executor"}
    assert callers.get("http_observer_executor.py", {"_fallback"}) == {"_fallback"}
    assert callers.get("execution_backend.py", {"executor"}) == {"executor"}
    for adapter in ("browser_adapter.py", "burp_adapter.py", "kali_adapter.py"):
        assert callers.get(adapter, {"_executor"}) == {"_executor"}


def test_default_executor_is_still_the_controlled_one(tmp_path):
    conn, machine, rs, sid, runner, spy, loop, pol = _setup(tmp_path)
    assert isinstance(spy._inner, LabControlledToolExecutor)
    conn.close()
