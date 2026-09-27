"""Tool adapter (Phase 4.2) -- the bridge, not a second executor.

The only path this module introduces is:

    ToolRegistry -> ToolAdapter -> ExperimentPlanner -> ExperimentRunner
                 -> existing gates -> LabSimulatedExecutor

There is no shortcut. The adapter never imports an executor, never holds a
callable, and never touches a socket, a subprocess or a shell. Its entire job
is to translate "this registered tool, this action" into an Experiment that the
EXISTING pipeline can judge, and then hand that Experiment to the existing
ExperimentRunner.

What it deliberately does not do:

* It re-derives nothing. Scope, approval, budget, resource, emergency state and
  gate clearance stay with ExperimentRunner; action risk stays with F3.
* It does not choose the action. ExperimentPlanner decides what a hypothesis
  warrants; the adapter only checks that the requested tool actually matches
  that decision, and refuses otherwise. A tool can never substitute a different
  action for the one the planner chose.
* It accepts no callables. Tool identity and action type are declarative
  metadata, so a caller cannot inject code and turn this into arbitrary
  execution. `submit` takes a real ExperimentRunner and type-checks it.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, replace

from typing import Any

from ..core.actors import Actor, utc_now_iso
from ..persistence.audit import AuditLog
from ..research.experiment import (
    ActionRisk,
    Experiment,
    ExperimentStore,
    requires_human_approval,
    risk_for_action,
    validate_action_type,
)
from ..research.hypothesis import Hypothesis
from ..research.planner import ExperimentPlanner
from ..research.runner import ExperimentRunner, RunResult
from ..scope.authorization import AuthorizationContext
from .contracts import (
    ExecutionBoundaryRequiredError,
    MalformedRequestError,
    ToolRequest,
    ToolResult,
    validate_tool_request,
)
from .registry import ToolDefinition, ToolRegistry


class ToolBindingError(ValueError):
    """The requested tool/action/hypothesis combination does not hold up:
    a cross-session hypothesis, or an action the planner would not plan."""


class UnsafeRunnerError(TypeError):
    """submit() was handed something other than a real ExperimentRunner. The
    executor boundary is not caller-pluggable."""


@dataclass(frozen=True)
class ToolBinding:
    """A resolved, validated (tool, action) pair. Pure metadata: no callable,
    no target, no authorization -- and therefore no permission to run."""
    tool_id: str
    tool_name: str
    action_type: str
    risk: ActionRisk
    requires_human_approval: bool


class ToolAdapter:
    """Turns registry metadata into an Experiment for the existing pipeline."""

    def __init__(self, registry: ToolRegistry, conn: sqlite3.Connection,
                 session_id: str, audit: AuditLog | None = None) -> None:
        self._registry = registry
        self._conn = conn
        self._sid = session_id
        self._audit = audit if audit is not None else AuditLog(conn)

    # --- resolution ---------------------------------------------------------

    def resolve(self, tool_id: str, action_type: str) -> ToolBinding:
        """Registry lookup + F3 validation. Raises for an unknown tool, an
        unknown action, or an action the tool does not declare."""
        # Registry raises UnknownToolError / InvalidActionType itself.
        resolution = self._registry.resolve_action(tool_id, action_type)
        definition: ToolDefinition = self._registry.get(tool_id)

        # Re-derive risk straight from F3 rather than trusting the resolution:
        # the tool's own metadata can never make a HIGH action look lower.
        validate_action_type(action_type)
        risk = risk_for_action(action_type)
        approval = requires_human_approval(action_type)
        assert resolution.risk is risk and resolution.requires_human_approval is approval

        return ToolBinding(
            tool_id=definition.tool_id, tool_name=definition.name,
            action_type=action_type, risk=risk, requires_human_approval=approval)

    # --- experiment preparation ---------------------------------------------

    def prepare_experiment(self, binding: ToolBinding, *, hypothesis: Hypothesis,
                           target_ref: str, auth: AuthorizationContext,
                           parameters: dict | None = None,
                           action_type: str | None = None) -> Experiment:
        """Plan through ExperimentPlanner, then attach the tool's identity.

        The planner stays authoritative: it decides the action type and the
        approval requirement. If the requested tool's action differs from what
        the planner chose for this hypothesis, the request is refused rather
        than the plan being rewritten.
        """
        if hypothesis.session_id != self._sid:
            raise ToolBindingError(
                f"hypothesis belongs to session {hypothesis.session_id!r}, "
                f"not {self._sid!r}")

        experiment = ExperimentPlanner().plan(
            hypothesis, target_ref=target_ref, auth=auth, parameters=parameters,
            action_type=action_type)

        if experiment.action_type != binding.action_type:
            raise ToolBindingError(
                f"tool {binding.tool_name!r} offers {binding.action_type!r}, but the "
                f"planner plans {experiment.action_type!r} for vuln_class "
                f"{hypothesis.vuln_class!r}; refusing to substitute the action"
            )
        # Identity only. requires_approval stays exactly as the planner set it.
        bound = replace(experiment, planned_by=f"ToolAdapter:{binding.tool_name}")
        # Persist the plan so downstream layers can resolve it by id instead of
        # trusting a caller-held object. A PLANNED experiment carries no
        # authority: it has no gate clearance and cannot reach EXECUTING.
        # ExperimentStore.create() applies the F3 action allowlist here too.
        ExperimentStore(self._conn, self._sid).create(bound)
        return bound

    def record_binding(self, binding: ToolBinding, experiment: Experiment) -> None:
        """Persist which tool an experiment was bound to, for traceability.
        Provenance only -- nothing reads this to make a security decision."""
        cur = self._conn.execute(
            """INSERT OR IGNORE INTO experiment_tool_bindings
               (session_id, experiment_id, tool_id, tool_name, action_type, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (self._sid, experiment.experiment_id, binding.tool_id, binding.tool_name,
             binding.action_type, utc_now_iso()),
        )
        self._conn.commit()
        # Audit the binding once. Re-binding on a resumed run is a no-op here,
        # so a replayed loop does not pad the audit chain with duplicates.
        if cur.rowcount == 1:
            self._audit.record(
                Actor.SYSTEM, "tool.bound", self._sid,
                {"tool_id": binding.tool_id, "action_type": binding.action_type,
                 "experiment_id": experiment.experiment_id, "risk": binding.risk.value})

    def binding_for(self, experiment_id: str) -> ToolBinding | None:
        """Session-scoped lookup of the tool an experiment was bound to."""
        row = self._conn.execute(
            "SELECT tool_id, tool_name, action_type FROM experiment_tool_bindings "
            "WHERE session_id=? AND experiment_id=?",
            (self._sid, experiment_id),
        ).fetchone()
        if row is None:
            return None
        action = row["action_type"]
        return ToolBinding(
            tool_id=row["tool_id"], tool_name=row["tool_name"], action_type=action,
            risk=risk_for_action(action),
            requires_human_approval=requires_human_approval(action))

    # --- handing over to the existing pipeline ------------------------------

    def submit(self, experiment: Experiment, *, runner: ExperimentRunner, target,
               policy, scopes) -> RunResult:
        """Hand the experiment to the EXISTING runner. Contains no execution
        logic and no gate logic: every decision below this line already
        belongs to ExperimentRunner.

        `runner` is type-checked so a caller cannot pass a look-alike object
        whose `run` does something else -- the executor boundary is not
        pluggable from here.
        """
        if not isinstance(runner, ExperimentRunner):
            raise UnsafeRunnerError(
                "submit() requires a real ExperimentRunner; the execution boundary "
                "cannot be supplied by the caller")
        return runner.run(experiment, target=target, policy=policy, scopes=scopes)

    # --- typed contract boundary (Step 28) ----------------------------------

    def create_tool_request(
        self,
        experiment: Experiment,
        hypothesis: Hypothesis,
        binding: ToolBinding,
        parameters: dict | None = None,
    ) -> ToolRequest:
        """Construct an immutable, typed ToolRequest for an already planned and bound experiment."""
        if experiment.session_id != self._sid:
            raise ToolBindingError(
                f"experiment session mismatch: {experiment.session_id!r} != {self._sid!r}"
            )
        if hypothesis.session_id != self._sid:
            raise ToolBindingError(
                f"hypothesis session mismatch: {hypothesis.session_id!r} != {self._sid!r}"
            )
        params = parameters if parameters is not None else experiment.parameters
        if params and "_policy_hash" in params:
            raise ToolBindingError("tool request parameters must not contain reserved security field '_policy_hash'")
        return ToolRequest(
            session_id=self._sid,
            experiment_id=experiment.experiment_id,
            hypothesis_id=hypothesis.hypothesis_id,
            action_type=experiment.action_type,
            target_ref=experiment.target_ref,
            tool_id=binding.tool_id,
            parameters=params,
        )

    def validate_tool_request(self, request: ToolRequest) -> None:
        """Validate a ToolRequest against contract rules and registry.
        ToolRegistry remains the sole authoritative tool metadata registry."""
        if request.session_id != self._sid:
            raise MalformedRequestError(
                f"request session {request.session_id!r} does not match adapter session {self._sid!r}"
            )
        validate_tool_request(request, registry=self._registry)

    def submit_request(
        self,
        request: ToolRequest,
        *,
        boundary: Any,
        runner: ExperimentRunner,
        target: Any,
        policy: Any,
        scopes: list,
    ) -> ToolResult:
        """Hand the ToolRequest to the authoritative ExecutionBoundary.

        Contains no gate logic and no execution engine: delegates strictly to
        ExecutionBoundary -> 7 Gates -> ExperimentRunner.
        """
        from .execution import ExecutionBoundary, ExecutionRequest

        if boundary is None or not isinstance(boundary, ExecutionBoundary):
            raise ExecutionBoundaryRequiredError(
                "submit_request requires an authoritative ExecutionBoundary; "
                "direct adapter execution is rejected"
            )
        if runner is None or not isinstance(runner, ExperimentRunner):
            raise UnsafeRunnerError(
                "submit_request requires a real ExperimentRunner"
            )

        # Validate contract & registered capabilities
        self.validate_tool_request(request)

        # Build ExecutionRequest (identifiers only)
        exec_req = ExecutionRequest.from_tool_request(request)

        run_result = boundary.submit(
            exec_req, runner=runner, target=target, policy=policy, scopes=scopes
        )

        # Correlate evidence if observation exists
        evidence_id = None
        if run_result.observation_id:
            row = self._conn.execute(
                "SELECT evidence_id FROM evidence WHERE observation_id=? AND session_id=?",
                (run_result.observation_id, self._sid),
            ).fetchone()
            if row is not None:
                evidence_id = row[0]

        return ToolResult(
            request_id=request.request_id,
            tool_id=request.tool_id,
            action_type=request.action_type,
            status=run_result.outcome.value,
            output_metadata={
                "gate_failed": run_result.gate_failed,
                "reasons": list(run_result.reasons),
            },
            error_code=run_result.gate_failed,
            observation_id=run_result.observation_id,
            evidence_id=evidence_id,
            experiment_id=request.experiment_id,
        )

