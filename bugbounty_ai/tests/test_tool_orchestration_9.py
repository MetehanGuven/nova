"""Step 9 -- research tool orchestration & experiment planning.

Covers the new orchestration seam end to end:

    registry backend/read-only metadata
      -> deterministic ToolSelector
      -> ResearchOrchestrator experiment plan
      -> the existing ResearchLoop (hypothesis -> experiment -> tool selection
         -> controlled execution -> observation -> critic -> hypothesis update)

Orchestration is planning, not authority: these tests assert that a selection
is metadata (never a command), that unknown tools/capabilities/backends fail
closed, that risk and approval come from F3 and can never be lowered, and that
the seven gates and idempotency stay exactly where they were.
"""
import ast
import pathlib
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.experiment import (
    ActionRisk, InvalidActionType, requires_human_approval, risk_for_action)
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStatus
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.orchestrator import (
    ExperimentPlan,
    NoToolForActionError,
    OrchestrationError,
    PlanBlocked,
    ResearchOrchestrator,
    ToolSelection,
    ToolSelector,
    UnsupportedBackendError,
)
from bugbounty_ai.research.planner import action_for_class, approval_required_for
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.tools.registry import (
    CAPABILITY_ACTIONS,
    ConflictingToolError,
    InvalidToolDefinition,
    ToolCapability,
    ToolDefinition,
    ToolRegistry,
    default_lab_registry,
)

_ENGINE = pathlib.Path(__file__).resolve().parent.parent


def _hyp(vuln_class="IDOR", target="http://app.example.com/api/account",
         sid="s-orch") -> Hypothesis:
    return Hypothesis(
        hypothesis_id=f"h-{vuln_class.lower()}", session_id=sid,
        vuln_class=vuln_class, statement=f"{vuln_class} may hold", target_ref=target)


def _lab_selector() -> ToolSelector:
    return ToolSelector(default_lab_registry(), backend=ExecutionBackend.LAB)


def _lab_orchestrator() -> ResearchOrchestrator:
    return ResearchOrchestrator(_lab_selector())


# ===================== registry backend / read-only metadata ================

def test_default_lab_tools_support_only_lab():
    for tool in default_lab_registry().all():
        assert tool.supported_backends == frozenset({ExecutionBackend.LAB})
        assert tool.sorted_backends == (ExecutionBackend.LAB,)


def test_read_only_is_derived_from_capabilities():
    registry = default_lab_registry()
    by_name = {t.name: t for t in registry.all()}
    assert by_name["lab.observer"].read_only is True          # passive only
    assert by_name["lab.role-compare"].read_only is False     # crosses a boundary
    assert by_name["lab.parameter-probe"].read_only is False


def test_supported_backends_must_be_non_empty_and_typed():
    with pytest.raises(InvalidToolDefinition):
        ToolRegistry().register(ToolDefinition(
            name="x", version="1",
            capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
            action_types=frozenset({"observe.response"}),
            supported_backends=frozenset()))
    with pytest.raises(InvalidToolDefinition):
        ToolRegistry().register(ToolDefinition(
            name="x", version="1",
            capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
            action_types=frozenset({"observe.response"}),
            supported_backends=frozenset({"lab"})))     # raw string, not the enum


def test_a_tool_may_declare_multiple_backends_as_metadata():
    """Declaring a backend is metadata, not permission -- it enables nothing."""
    registry = ToolRegistry()
    stored = registry.register(ToolDefinition(
        name="multi", version="1",
        capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
        action_types=frozenset({"observe.response"}),
        supported_backends=frozenset({ExecutionBackend.LAB, ExecutionBackend.KALI})))
    assert stored.supported_backends == frozenset(
        {ExecutionBackend.LAB, ExecutionBackend.KALI})


def test_backend_is_part_of_tool_identity_metadata_conflict():
    registry = default_lab_registry()
    observer = next(t for t in registry.all() if t.name == "lab.observer")
    with pytest.raises(ConflictingToolError):
        registry.register(ToolDefinition(
            name=observer.name, version=observer.version,
            capabilities=observer.capabilities, action_types=observer.action_types,
            supported_backends=frozenset({ExecutionBackend.KALI})))


# ===================== ToolSelector: deterministic matching =================

def test_selects_the_capability_matching_tool_for_each_action():
    selector = _lab_selector()
    expected = {
        "observe.response": "lab.observer",
        "compare.resource_access": "lab.resource-compare",
        "compare.role_access": "lab.role-compare",
        "probe.parameter": "lab.parameter-probe",
    }
    for action, name in expected.items():
        selection = selector.select(action)
        assert selection.tool_name == name
        assert selection.action_type == action
        assert selection.matched_capabilities  # never empty
        for cap in selection.matched_capabilities:
            assert action in CAPABILITY_ACTIONS[ToolCapability(cap)]


def test_selection_is_deterministic_across_calls_and_registries():
    first = _lab_selector().select("compare.resource_access")
    for _ in range(5):
        again = _lab_selector().select("compare.resource_access")
        assert again == first


def test_multiple_matching_tools_pick_lowest_tool_id_deterministically():
    registry = ToolRegistry()
    made = []
    for name in ("zeta.obs", "alpha.obs", "mid.obs"):
        made.append(registry.register(ToolDefinition(
            name=name, version="1",
            capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
            action_types=frozenset({"observe.response"}))))
    selector = ToolSelector(registry, backend=ExecutionBackend.LAB)
    chosen = selector.select("observe.response")
    lowest = min(made, key=lambda t: t.tool_id)
    assert chosen.tool_id == lowest.tool_id
    # ...and it stays that choice no matter the registration order.
    assert selector.select("observe.response").tool_id == lowest.tool_id


def test_unknown_action_is_rejected_by_f3_not_defaulted():
    with pytest.raises(InvalidActionType):
        _lab_selector().select("exec.shell")
    with pytest.raises(InvalidActionType):
        _lab_selector().select("; rm -rf /")


def test_no_registered_tool_fails_closed():
    with pytest.raises(NoToolForActionError):
        ToolSelector(ToolRegistry()).select("observe.response")


def test_unsupported_backend_fails_closed():
    # Every default tool is LAB-only; asking for KALI must refuse, not fall back.
    selector = ToolSelector(default_lab_registry(), backend=ExecutionBackend.KALI)
    with pytest.raises(UnsupportedBackendError):
        selector.select("observe.response")


def test_selector_rejects_a_raw_backend():
    with pytest.raises(OrchestrationError):
        ToolSelector(default_lab_registry(), backend="lab")   # type: ignore[arg-type]


def test_risk_and_approval_come_from_f3_not_the_tool():
    selector = _lab_selector()
    for action in ("observe.response", "compare.resource_access",
                   "compare.role_access", "probe.parameter"):
        selection = selector.select(action)
        assert selection.risk_level is risk_for_action(action)
        assert selection.requires_approval is requires_human_approval(action)
    assert selector.select("compare.role_access").risk_level is ActionRisk.HIGH
    assert selector.select("compare.role_access").requires_approval is True


def test_selection_reason_is_a_deterministic_template():
    selection = _lab_selector().select("observe.response")
    assert selection.reason == (
        "Selected 'lab.observer' because it provides the required "
        "READ_ONLY_OBSERVATION capability for action 'observe.response'.")


# ===================== ResearchOrchestrator: experiment plans ===============

def test_plan_separates_why_what_withwhat_expected_risk_approval():
    plan = _lab_orchestrator().plan(_hyp("IDOR"), target_ref="http://t/a")
    assert isinstance(plan, ExperimentPlan)
    assert plan.action_type == "compare.resource_access"
    assert plan.with_what == "lab.resource-compare"
    assert plan.why and plan.what and plan.expected_observation
    assert plan.risk_level is ActionRisk.MEDIUM
    assert plan.approval == "NOT_REQUIRED"
    assert plan.selection.tool_name == "lab.resource-compare"


def test_plan_action_matches_the_planner_mapping_for_every_class():
    orch = _lab_orchestrator()
    for vuln_class in ("IDOR", "BOLA", "ROLE_CONFUSION", "OWNERSHIP_FAILURE",
                       "PUBLIC_RESOURCE", "TENANT_ISOLATION"):
        plan = orch.plan(_hyp(vuln_class), target_ref="http://t/a")
        assert isinstance(plan, ExperimentPlan)
        assert plan.action_type == action_for_class(vuln_class)


def test_plan_approval_is_the_planner_union_rule_never_weaker():
    orch = _lab_orchestrator()
    # ROLE_CONFUSION: HIGH action AND an approval-required class.
    role = orch.plan(_hyp("ROLE_CONFUSION"), target_ref="http://t/a")
    assert role.approval == "REQUIRED"
    assert approval_required_for("ROLE_CONFUSION",
                                 action_for_class("ROLE_CONFUSION")) is True
    # TENANT_ISOLATION: MEDIUM action but still an approval-required class.
    tenant = orch.plan(_hyp("TENANT_ISOLATION"), target_ref="http://t/a")
    assert tenant.approval == "REQUIRED"


def test_plan_blocks_when_no_tool_is_registered():
    orch = ResearchOrchestrator(ToolSelector(ToolRegistry()))
    plan = orch.plan(_hyp("IDOR"), target_ref="http://t/a")
    assert isinstance(plan, PlanBlocked)
    assert plan.reason_code == "no_registered_tool"
    assert plan.action_type == "compare.resource_access"


def test_plan_blocks_on_unsupported_backend():
    orch = ResearchOrchestrator(
        ToolSelector(default_lab_registry(), backend=ExecutionBackend.KALI))
    plan = orch.plan(_hyp("IDOR"), target_ref="http://t/a")
    assert isinstance(plan, PlanBlocked)
    assert plan.reason_code == "unsupported_backend"


def test_plan_carries_no_model_confidence_concept():
    plan = _lab_orchestrator().plan(_hyp("IDOR"), target_ref="http://t/a")
    for obj in (plan, plan.selection):
        names = {f for f in obj.__dataclass_fields__}          # type: ignore[attr-defined]
        assert not any("confidence" in n.lower() for n in names)


# ===================== security: no execution surface =======================

_FORBIDDEN_IMPORTS = {"subprocess", "socket", "os", "sys", "shutil", "requests",
                      "urllib", "http", "importlib", "ctypes", "asyncio"}


def test_orchestrator_module_imports_nothing_that_can_execute():
    tree = ast.parse((_ENGINE / "research" / "orchestrator.py").read_text())
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    assert imported & _FORBIDDEN_IMPORTS == set(), imported & _FORBIDDEN_IMPORTS


def test_orchestrator_holds_no_connection_or_runner_or_executor():
    """It is a planner: no db handle, no runner, no executor, no execute/submit.

    Read through the AST so the module's own docstring -- which mentions
    ExperimentRunner and 'connection' to describe what it does NOT do -- is not
    mistaken for the thing it forbids.
    """
    tree = ast.parse((_ENGINE / "research" / "orchestrator.py").read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    # No executor/runner authority is named in code.
    for forbidden in ("ExperimentRunner", "ExperimentExecutor", "eval", "exec",
                      "compile", "__import__"):
        assert forbidden not in names, forbidden
    # No call that could touch a database, a process or a socket.
    for forbidden in ("execute", "executemany", "submit", "run", "Popen",
                      "system", "connect"):
        assert forbidden not in attrs, forbidden
    # No parameter or attribute named `conn` -- it holds no connection.
    params = {a.arg for fn in ast.walk(tree)
              if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
              for a in fn.args.args}
    assert "conn" not in params
    assert "conn" not in attrs


def test_a_shell_metacharacter_tool_name_is_only_data():
    """A hostile tool NAME never becomes a command; it is metadata a plan may
    quote and nothing more."""
    registry = ToolRegistry()
    hostile = registry.register(ToolDefinition(
        name="$(whoami); rm -rf /", version="1",
        capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
        action_types=frozenset({"observe.response"})))
    selection = ToolSelector(registry).select("observe.response")
    assert selection.tool_id == hostile.tool_id
    # The name is carried verbatim as a string; risk still comes from F3.
    assert selection.risk_level is risk_for_action("observe.response")
    assert isinstance(selection.tool_name, str)


def test_orchestrator_cannot_widen_scope_or_bypass_approval():
    """The plan cannot lower approval below what the planner requires, and it
    exposes no scope field it could widen."""
    plan = _lab_orchestrator().plan(_hyp("ROLE_CONFUSION"), target_ref="http://t/a")
    assert plan.approval == "REQUIRED"
    # No scope-authority field exists on the plan to tamper with.
    assert not any("scope" in f.lower() for f in plan.__dataclass_fields__)


# ===================== ResearchLoop integration (LAB benchmark) =============

def _M(v):
    return MetricValue.ok(v)


_NORMAL = HostSnapshot(memory_pressure=_M(0.2), free_memory_gb=_M(6.0),
                       total_memory_gb=_M(16.0), swap_used_gb=_M(0.0),
                       cpu_load_ratio=_M(0.3), thermal_pressure=_M(0.1))


def _policy(host="app.example.com"):
    return ProgramPolicy(
        program="lab:juice-shop", policy_version="p1", scope_version="s1",
        authorization_source="lab:juice-shop",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec(host="app.example.com"):
    return TargetSpec(
        program="lab:juice-shop", host=host, application="web",
        endpoints=(EndpointSpec(path="/api/account", method="GET",
                                parameters=(ParameterSpec(name="user_id"),),
                                behaviors=("authorization",)),))


def _setup(tmp_path, *, registry=None, sid=None, config=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = _policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="step9")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)))
    loop = ResearchLoop(rs, runner, pol, registry=registry,
                        config=config or LoopConfig(max_iterations=6))
    return conn, machine, rs, sid, loop


def test_full_chain_hypothesis_to_hypothesis_update(tmp_path):
    """Deterministic LAB benchmark (spec section 13). No LLM, no network."""
    conn, machine, rs, sid, loop = _setup(tmp_path)
    report = loop.run(_spec())
    assert report.executed > 0
    # An iteration that ran end to end shows the whole chain.
    completed = [it for it in report.iterations
                 if it.run_outcome == RunOutcome.EXECUTED.value and it.observation_id]
    assert completed, report.iterations
    it = completed[0]
    assert it.tool_id and it.experiment_id and it.observation_id
    # tool selection was recorded, and it matches what the orchestrator chose.
    selected = [e for e in rs.audit.events(sid) if e.action == "tool.selected"]
    assert selected
    ev = selected[0]
    assert ev.details["tool_id"] == report.iterations[0].tool_id
    assert ev.details["action_type"] in ("compare.resource_access",
                                         "observe.response", "probe.parameter",
                                         "compare.role_access")
    # a hypothesis moved off PROPOSED because of the critic.
    statuses = {h.status for h in rs.hypotheses().all()}
    assert statuses & {HypothesisStatus.SUPPORTED, HypothesisStatus.WEAKENED,
                       HypothesisStatus.REJECTED, HypothesisStatus.INVESTIGATING}
    conn.close()


def test_loop_selection_matches_the_orchestrator(tmp_path):
    """The tool the loop binds is exactly the one the orchestrator selects."""
    conn, machine, rs, sid, loop = _setup(tmp_path)
    report = loop.run(_spec())
    orch = ResearchOrchestrator(
        ToolSelector(default_lab_registry(), backend=ExecutionBackend.LAB))
    for it in report.iterations:
        if it.tool_id is None:
            continue
        hyp = rs.hypotheses().get(it.hypothesis_id)
        plan = orch.plan(hyp, target_ref=hyp.target_ref)
        assert isinstance(plan, ExperimentPlan)
        assert plan.selection.tool_id == it.tool_id
    conn.close()


def test_idempotency_no_duplicate_execution_on_rerun(tmp_path):
    conn, machine, rs, sid, loop = _setup(tmp_path)
    loop.run(_spec())
    observations_after_first = len(rs.observations().all())
    experiments_after_first = len(rs.experiments().all())
    # A second run over the same session must not re-execute completed work.
    loop.run(_spec())
    assert len(rs.observations().all()) == observations_after_first
    assert len(rs.experiments().all()) == experiments_after_first
    conn.close()


def test_emergency_stop_plans_and_runs_nothing(tmp_path):
    conn, machine, rs, sid, loop = _setup(tmp_path)
    machine.emergency_stop()
    report = loop.run(_spec())
    assert report.executed == 0
    assert rs.observations().all() == []
    assert rs.experiments().all() == []          # nothing even planned
    assert [e for e in rs.audit.events(sid) if e.action == "tool.selected"] == []
    conn.close()


def test_empty_registry_blocks_and_audits(tmp_path):
    conn, machine, rs, sid, loop = _setup(tmp_path, registry=ToolRegistry())
    report = loop.run(_spec())
    assert report.executed == 0
    assert all(it.note and it.note.startswith("no_registered_tool")
               for it in report.iterations)
    blocked = [e for e in rs.audit.events(sid) if e.action == "experiment.blocked"]
    assert blocked
    assert blocked[0].details["reason_code"] == "no_registered_tool"
    conn.close()


def test_tool_selected_audit_carries_no_command_or_secret(tmp_path):
    conn, machine, rs, sid, loop = _setup(tmp_path)
    loop.run(_spec())
    for event in rs.audit.events(sid):
        if event.action != "tool.selected":
            continue
        assert set(event.details) == {
            "hypothesis_id", "tool_id", "action_type", "risk", "approval",
            "matched_capabilities"}
        blob = str(event.details)
        for bad in (";", "$(", "`", "rm -rf", "/bin/", "--", "&&"):
            assert bad not in blob
    conn.close()
