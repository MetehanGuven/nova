"""Controlled execution boundary (Phase 5.1) -- still LAB-only.

Shapes the seam a real executor will one day sit behind, without granting any
new power today:

    ToolAdapter -> ExecutionRequest -> ExecutionBoundary
                -> ExperimentRunner -> existing gates -> LabSimulatedExecutor

The boundary is a checkpoint, not an authority. It re-validates that a request
refers to real, session-scoped records and then hands the work to
ExperimentRunner. It re-implements no gate: scope, approval, budget, resource,
emergency state and gate clearance all stay exactly where they already live,
and F3 stays the only source of action risk.

Two design choices carry most of the safety:

* An ExecutionRequest carries IDENTIFIERS ONLY -- no Experiment object, no
  policy, no executor, no callable. There is nothing in it to forge: every id
  must resolve against the database in this session, or the request is refused.
* There is no way to supply an executor. `submit` takes a real
  ExperimentRunner and type-checks it; no parameter, field or hook anywhere
  accepts a callable.

The boundary never interprets a result. Whatever ExperimentRunner returns is
returned unchanged -- a blocked run is never rewritten into a successful one.
"""
from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from typing import Any

from ..core.actors import Actor
from ..persistence.audit import AuditLog
from ..research.experiment import (
    ActionRisk,
    ExperimentStatus,
    ExperimentStore,
    requires_human_approval,
    risk_for_action,
    validate_action_type,
)
from ..research.runner import ExperimentRunner, RunResult
from .adapter import ToolAdapter
from .registry import ToolRegistry

_NS = uuid.UUID("8e7d6c5b-4a39-4281-b0f6-9d8c7b6a5e43")


class ExecutionRequestError(ValueError):
    """The request does not resolve against durable, session-scoped state:
    unknown experiment, missing tool binding, or a tool/action/experiment
    mismatch."""


class UnsafeRunnerError(TypeError):
    """submit() was handed something other than a real ExperimentRunner. The
    execution boundary is not caller-pluggable."""


def request_id_for(session_id: str, experiment_id: str, tool_id: str,
                   action_type: str) -> str:
    """Deterministic request identity, for traceability and equality only.
    Execution idempotency remains the experiment's own idempotency_key -- this
    is NOT a second idempotency system."""
    return str(uuid.uuid5(_NS, f"{session_id}|{experiment_id}|{tool_id}|{action_type}"))


@dataclass(frozen=True)
class ExecutionRequest:
    """An execution INTENT: "this already-planned experiment should be put
    through the gates", never "run this now".

    Identifiers only. There is deliberately no scope, approval, budget,
    resource, emergency or risk field -- a request cannot carry an override
    for a policy it is not allowed to influence.
    """
    session_id: str
    experiment_id: str
    tool_id: str
    action_type: str
    target_ref: str | None = None

    @property
    def request_id(self) -> str:
        return request_id_for(self.session_id, self.experiment_id,
                              self.tool_id, self.action_type)

    @property
    def risk(self) -> ActionRisk:
        """Straight from F3; the request cannot state a risk of its own."""
        return risk_for_action(self.action_type)

    @property
    def requires_human_approval(self) -> bool:
        return requires_human_approval(self.action_type)

    @classmethod
    def from_tool_request(cls, req: Any) -> ExecutionRequest:
        """Convert a typed ToolRequest into an identifier-only ExecutionRequest."""
        return cls(
            session_id=req.session_id,
            experiment_id=req.experiment_id,
            tool_id=req.tool_id,
            action_type=req.action_type,
            target_ref=req.target_ref,
        )


@dataclass(frozen=True)
class ValidatedRequest:
    """A request whose ids were all resolved against the database."""
    request: ExecutionRequest
    experiment_id: str
    action_type: str
    tool_id: str
    status: ExperimentStatus


class ExecutionBoundary:
    """Validates execution intents and hands them to ExperimentRunner."""

    def __init__(self, conn: sqlite3.Connection, session_id: str,
                 registry: ToolRegistry, audit: AuditLog | None = None) -> None:
        self._conn = conn
        self._sid = session_id
        self._registry = registry
        self._experiments = ExperimentStore(conn, session_id)
        self._adapter = ToolAdapter(registry, conn, session_id, audit=audit)
        self._audit = audit if audit is not None else AuditLog(conn)

    # --- validation ---------------------------------------------------------

    def validate(self, request: ExecutionRequest) -> ValidatedRequest:
        """Resolve every identifier against durable, session-scoped state.

        Nothing here trusts the caller: the request carries only ids, and each
        one must exist in THIS session and agree with the others. Validation
        grants nothing -- a validated request is still subject to every gate.
        """
        if request.session_id != self._sid:
            raise ExecutionRequestError(
                f"request targets session {request.session_id!r}, not {self._sid!r}")

        # F3 remains the authority on what an action even is.
        validate_action_type(request.action_type)

        experiment = self._experiments.get(request.experiment_id)
        if experiment is None:
            raise ExecutionRequestError(
                f"experiment {request.experiment_id!r} is not persisted in session "
                f"{self._sid!r}")
        if experiment.action_type != request.action_type:
            raise ExecutionRequestError(
                f"request action {request.action_type!r} does not match experiment "
                f"action {experiment.action_type!r}")

        # The tool binding is consistency/provenance, never authority.
        binding = self._adapter.binding_for(request.experiment_id)
        if binding is None:
            raise ExecutionRequestError(
                f"experiment {request.experiment_id!r} has no tool binding in this session")
        if binding.tool_id != request.tool_id:
            raise ExecutionRequestError(
                f"experiment is bound to tool {binding.tool_id!r}, not {request.tool_id!r}")
        if binding.action_type != request.action_type:
            raise ExecutionRequestError(
                f"binding action {binding.action_type!r} does not match request "
                f"{request.action_type!r}")
        # The tool must still be registered and still declare this action.
        self._registry.resolve_action(request.tool_id, request.action_type)

        return ValidatedRequest(
            request=request, experiment_id=experiment.experiment_id,
            action_type=experiment.action_type, tool_id=binding.tool_id,
            status=experiment.status)

    # --- handover -----------------------------------------------------------

    def submit(self, request: ExecutionRequest, *, runner: ExperimentRunner,
               target, policy, scopes) -> RunResult:
        """Validate, then hand the experiment to the EXISTING runner.

        Contains no gate logic and no executor call. The result is returned
        exactly as ExperimentRunner produced it: blocked stays blocked, failed
        stays failed, and Observation/Evidence remain the pipeline's job.
        """
        if not isinstance(runner, ExperimentRunner):
            raise UnsafeRunnerError(
                "submit() requires a real ExperimentRunner; the execution boundary "
                "cannot be supplied by the caller")
        validated = self.validate(request)

        # Re-read the experiment from the store rather than trusting anything
        # the caller may still be holding.
        experiment = self._experiments.get(validated.experiment_id)
        result = runner.run(experiment, target=target, policy=policy, scopes=scopes)

        self._audit.record(
            Actor.SYSTEM, "execution.submitted", self._sid,
            {"request_id": request.request_id, "tool_id": validated.tool_id,
             "action_type": validated.action_type,
             "experiment_id": validated.experiment_id,
             "outcome": result.outcome.value, "gate_failed": result.gate_failed})
        return result
