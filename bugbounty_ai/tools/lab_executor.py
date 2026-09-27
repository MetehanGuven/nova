"""Trusted LAB tool executor (Phase 5.2) -- still simulation only.

Design decision, stated up front because the alternative was tempting:

    The abstraction is the EXISTING `ExperimentExecutor` ABC.

No new engine interface is introduced. `ExperimentExecutor` already types the
contract (`execute(Experiment) -> SimulatedResult`) and is already the slot
ExperimentRunner fills, so adding a parallel `ToolExecutionEngine` would create
a second executor authority -- exactly what must not exist. When a real tool
executor arrives it implements the same ABC and lands in the same slot, behind
the same gates.

`LabControlledToolExecutor` is therefore a sibling of LabSimulatedExecutor, not
a replacement and not a wrapper around a second simulation. It adds two things
and nothing else:

* typed-action enforcement -- the action must be in F3's allowlist, or it
  fails closed before any simulation happens;
* session/persistence consistency -- the experiment must really exist in this
  executor's session, so a fabricated in-memory Experiment cannot drive it.

The deterministic simulation itself is delegated to the single existing
primitive, LabSimulatedExecutor. There is no second simulation algorithm.

What this module cannot do, by construction: build a command, a URL, a path or
any argument list; accept a callable, callback or handler; import subprocess,
socket, requests, urllib or importlib; decide scope, approval, budget, resource
or emergency state (those stay in ExperimentRunner, upstream of here); or
produce an Observation, Evidence or Finding.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from ..research.executor import (
    ExecutorError,
    ExperimentExecutor,
    LabSimulatedExecutor,
    SimulatedResult,
)
from ..research.experiment import Experiment, ExperimentStore, validate_action_type


class ExecutionContextError(ExecutorError):
    """The experiment handed to the executor does not belong to this session,
    is not persisted, or carries an action outside the typed allowlist."""


@dataclass(frozen=True)
class ExecutionContext:
    """Read-only provenance for one execution. Metadata only: nothing here
    decides anything, and tool_id grants no authority whatsoever."""
    session_id: str
    experiment_id: str
    action_type: str
    target_ref: str | None
    tool_id: str | None


class LabControlledToolExecutor(ExperimentExecutor):
    """The trusted executor slot's LAB implementation.

    Constructed with a connection and a session id -- and nothing callable.
    There is deliberately no handler map, no registry of functions and no way
    for a caller to supply behaviour: what an action does is fixed by the
    trusted implementation below.
    """

    def __init__(self, *, conn: sqlite3.Connection, session_id: str,
                 lab_mode: bool = True, fixtures: dict[str, str] | None = None) -> None:
        self._conn = conn
        self._sid = session_id
        self._lab_mode = bool(lab_mode)
        # `fixtures` is a plain str -> str map. Enforced, not assumed: a
        # callable value is never invoked by the simulator, but it would end up
        # verbatim in the result's `outcome` field and break the contract, so
        # reject anything that is not a string outright.
        for key, value in (fixtures or {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ExecutionContextError(
                    f"fixtures must map str -> str; got {type(key).__name__} -> "
                    f"{type(value).__name__} for {key!r}")
        # Delegate to the one existing simulation primitive; do not reimplement it.
        self._simulator = LabSimulatedExecutor(lab_mode=lab_mode, fixtures=fixtures)
        self._experiments = ExperimentStore(conn, session_id)

    # --- context (traceability only) ----------------------------------------

    def context_for(self, experiment: Experiment) -> ExecutionContext:
        """Provenance for an execution, including which tool the experiment was
        bound to (Phase 4.2). Purely informational."""
        row = self._conn.execute(
            "SELECT tool_id FROM experiment_tool_bindings "
            "WHERE session_id=? AND experiment_id=?",
            (self._sid, experiment.experiment_id),
        ).fetchone()
        return ExecutionContext(
            session_id=self._sid, experiment_id=experiment.experiment_id,
            action_type=experiment.action_type, target_ref=experiment.target_ref,
            tool_id=row["tool_id"] if row else None)

    # --- execution ----------------------------------------------------------

    def execute(self, experiment: Experiment) -> SimulatedResult:
        """Validate the minimum invariants this layer owns, then simulate.

        This runs only after ExperimentRunner has already cleared every gate --
        scope, approval, budget, resource, emergency and the single-use gate
        clearance. None of that is re-decided here; the checks below are
        consistency checks, not authorization.
        """
        if not self._lab_mode:
            raise ExecutorError(
                "LabControlledToolExecutor refuses to run outside LAB mode")

        # Typed action or nothing. An arbitrary string never reaches simulation.
        validate_action_type(experiment.action_type)

        if experiment.session_id != self._sid:
            raise ExecutionContextError(
                f"experiment belongs to session {experiment.session_id!r}, "
                f"not {self._sid!r}")

        # Do not trust the object handed in: the experiment must really exist
        # in this session, and the stored row is what gets simulated.
        stored = self._experiments.get(experiment.experiment_id)
        if stored is None:
            raise ExecutionContextError(
                f"experiment {experiment.experiment_id!r} is not persisted in session "
                f"{self._sid!r}")
        if stored.action_type != experiment.action_type:
            raise ExecutionContextError(
                f"action {experiment.action_type!r} does not match the stored "
                f"experiment's {stored.action_type!r}")

        # Deterministic LAB outcome from the existing primitive. The result
        # contract is returned unchanged: no field is added, removed or
        # reinterpreted, and no Observation/Evidence/Finding is produced here.
        return self._simulator.execute(stored)
