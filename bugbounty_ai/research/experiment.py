"""Experiment model + deterministic lifecycle (spec 3d).

An experiment is a structured, planned unit. action_type is typed/allowlisted --
never a raw command. The state machine is deterministic and invalid transitions
are rejected. No raw secrets/credentials are stored (parameters are redacted).
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact
from ..persistence.audit import AuditLog

_NS = uuid.UUID("d4e5f6a7-8b9c-4d0e-9f1a-2b3c4d5e6f70")
_CLEARANCE_NS = uuid.UUID("0f1e2d3c-4b5a-4968-8776-655443322110")


class ExperimentStatus(str, Enum):
    PLANNED = "PLANNED"
    GATE_CHECKING = "GATE_CHECKING"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


_S = ExperimentStatus
ALLOWED_X: dict[ExperimentStatus, set[ExperimentStatus]] = {
    _S.PLANNED: {_S.GATE_CHECKING, _S.CANCELLED},
    _S.GATE_CHECKING: {_S.EXECUTING, _S.BLOCKED, _S.REQUIRE_HUMAN, _S.FAILED, _S.CANCELLED},
    _S.EXECUTING: {_S.COMPLETED, _S.FAILED},
    _S.BLOCKED: {_S.GATE_CHECKING, _S.CANCELLED},
    _S.REQUIRE_HUMAN: {_S.GATE_CHECKING, _S.CANCELLED},
    _S.FAILED: {_S.GATE_CHECKING, _S.CANCELLED},
    _S.COMPLETED: set(),
    _S.CANCELLED: set(),
}


class InvalidExperimentTransition(RuntimeError):
    pass


class ExperimentGateError(RuntimeError):
    """An experiment tried to enter EXECUTING without durable proof that the
    gate pipeline cleared it. ALLOWED_X constrains only the shape of a state
    change; this guards the authority behind it."""


def clearance_id_for(session_id: str, experiment_id: str, idempotency_key: str, policy_hash: str | None = None) -> str:
    seed = f"{session_id}|{experiment_id}|{idempotency_key}"
    if policy_hash:
        seed += f"|{policy_hash}"
    return str(uuid.uuid5(_CLEARANCE_NS, seed))


# Typed action allowlist. These are simulated in LAB; none is a raw command.
ALLOWED_ACTION_TYPES = frozenset({
    "observe.response",
    "compare.resource_access",
    "compare.role_access",
    "probe.parameter",
    "system.network_summary",
})


class ActionRisk(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


# Deterministic risk per typed action. Same action => same risk, always. This
# is a policy input only: no model output, no model_confidence, and no gate
# reads it to decide execution -- it decides whether a HUMAN must approve.
# Graded by how far the action reaches: passive read < active manipulation of
# one object/parameter < crossing a privilege boundary.
ACTION_RISK: dict[str, ActionRisk] = {
    "observe.response": ActionRisk.LOW,          # passive: read what is returned
    "compare.resource_access": ActionRisk.MEDIUM,  # another object of the same role
    "probe.parameter": ActionRisk.MEDIUM,          # crafted value into one parameter
    "compare.role_access": ActionRisk.HIGH,        # crosses a privilege boundary
    "system.network_summary": ActionRisk.HIGH,     # local system network inspection
}

# Risk levels that always require an explicit human approval.
APPROVAL_REQUIRED_RISK = frozenset({ActionRisk.HIGH})


class InvalidActionType(ValueError):
    """An action_type outside the typed allowlist. Actions are a security
    boundary, not free text: an unlisted action has no defined risk and is
    refused rather than defaulted to something permissive."""


def validate_action_type(action_type: str) -> str:
    """Fail closed on anything not explicitly allowlisted."""
    if action_type not in ALLOWED_ACTION_TYPES:
        raise InvalidActionType(
            f"action_type {action_type!r} is not in the typed allowlist "
            f"{sorted(ALLOWED_ACTION_TYPES)}"
        )
    return action_type


def risk_for_action(action_type: str) -> ActionRisk:
    """Deterministic risk for an allowlisted action. Unknown actions have no
    risk level at all -- they are rejected, never defaulted to LOW."""
    validate_action_type(action_type)
    risk = ACTION_RISK.get(action_type)
    if risk is None:
        # Allowlisted but unclassified: refuse rather than guess low.
        raise InvalidActionType(
            f"action_type {action_type!r} has no risk classification"
        )
    return risk


def requires_human_approval(action_type: str) -> bool:
    """Deterministic approval requirement derived from the action's risk."""
    return risk_for_action(action_type) in APPROVAL_REQUIRED_RISK


@dataclass
class Experiment:
    experiment_id: str
    session_id: str
    hypothesis_id: str | None
    target_ref: str | None
    action_type: str
    idempotency_key: str
    parameters: dict = field(default_factory=dict)
    planned_by: str = "planner"
    scope_ref: str | None = None
    authorization_source: str | None = None
    scope_version: str | None = None
    policy_version: str | None = None
    requires_approval: bool = False
    approval_ref: str | None = None
    budget_ref: str | None = None
    resource_decision: str | None = None
    status: ExperimentStatus = ExperimentStatus.PLANNED
    result_ref: str | None = None
    policy_hash: str | None = None


class ExperimentStore:
    def __init__(self, conn: sqlite3.Connection, session_id: str,
                 kill_switch: "Callable[[], bool] | None" = None) -> None:
        self._conn = conn
        self._sid = session_id
        # Optional out-of-band kill-switch probe (SessionMachine.kill_switch_engaged).
        # The durable EMERGENCY_STOPPED check below never depends on it; this only
        # adds the file-flag signal, which lives outside the database.
        self._kill_switch = kill_switch

    def create(self, x: Experiment) -> str:
        # The persistence boundary is the choke point: an experiment that is
        # never stored can never reach EXECUTING (it has no clearance and no
        # row), so it can never reach the executor, an Observation, or
        # Evidence. Validating here makes the allowlist a real boundary rather
        # than documentation.
        validate_action_type(x.action_type)
        if "_policy_hash" in x.parameters:
            raise ValueError("parameters must not contain reserved security field '_policy_hash'")
        now = utc_now_iso()
        params_to_save = dict(x.parameters)
        if x.policy_hash is not None:
            params_to_save["_policy_hash"] = x.policy_hash
        self._conn.execute(
            """INSERT OR IGNORE INTO experiments
               (experiment_id, session_id, hypothesis_id, target_ref, action_type,
                parameters_ref, planned_by, scope_ref, authorization_source,
                scope_version, policy_version, requires_approval, approval_ref,
                budget_ref, resource_decision, idempotency_key, status, result_ref,
                created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (x.experiment_id, self._sid, x.hypothesis_id, x.target_ref, x.action_type,
             json.dumps(redact(params_to_save)), x.planned_by, x.scope_ref,
             x.authorization_source, x.scope_version, x.policy_version,
             int(x.requires_approval), x.approval_ref, x.budget_ref, x.resource_decision,
             x.idempotency_key, x.status.value, x.result_ref, now, now),
        )
        self._conn.commit()
        return x.experiment_id

    def get(self, experiment_id: str) -> Experiment | None:
        row = self._conn.execute(
            "SELECT * FROM experiments WHERE experiment_id=? AND session_id=?",
            (experiment_id, self._sid),
        ).fetchone()
        if row is None:
            return None
        raw_params = json.loads(row["parameters_ref"] or "{}")
        p_hash = raw_params.pop("_policy_hash", None)
        return Experiment(
            experiment_id=row["experiment_id"], session_id=row["session_id"],
            hypothesis_id=row["hypothesis_id"], target_ref=row["target_ref"],
            action_type=row["action_type"], idempotency_key=row["idempotency_key"],
            parameters=raw_params, planned_by=row["planned_by"],
            scope_ref=row["scope_ref"], authorization_source=row["authorization_source"],
            scope_version=row["scope_version"], policy_version=row["policy_version"],
            requires_approval=bool(row["requires_approval"]), approval_ref=row["approval_ref"],
            budget_ref=row["budget_ref"], resource_decision=row["resource_decision"],
            status=ExperimentStatus(row["status"]), result_ref=row["result_ref"],
            policy_hash=p_hash,
        )

    def all(self) -> list[Experiment]:
        rows = self._conn.execute(
            "SELECT experiment_id FROM experiments WHERE session_id=? ORDER BY created_at ASC",
            (self._sid,),
        ).fetchall()
        return [self.get(r["experiment_id"]) for r in rows]  # type: ignore[misc]

    # --- gate clearance -----------------------------------------------------

    def grant_gate_clearance(self, experiment_id: str) -> str:
        """Record durable proof that THIS experiment cleared the full gate
        pipeline. ExperimentRunner calls it only after every gate has passed.

        The clearance is bound to (session_id, experiment_id, idempotency_key)
        read from the stored row -- not from any caller-supplied object -- so
        one experiment's clearance can never authorise another's, or another
        session's. It is single-use, so it cannot be replayed for a later
        execution attempt. Every grant is written to the tamper-evident audit
        log, so a clearance minted outside the runner is visible rather than
        silent.
        """
        x = self.get(experiment_id)
        if x is None:
            raise KeyError(experiment_id)
        cid = clearance_id_for(self._sid, experiment_id, x.idempotency_key, x.policy_hash)
        self._conn.execute(
            """INSERT OR IGNORE INTO gate_clearances
               (clearance_id, session_id, experiment_id, idempotency_key,
                granted_at, consumed_at)
               VALUES (?, ?, ?, ?, ?, NULL)""",
            (cid, self._sid, experiment_id, x.idempotency_key, utc_now_iso()),
        )
        self._conn.commit()
        AuditLog(self._conn).record(
            Actor.SYSTEM, "experiment.gate_clearance_granted", self._sid,
            {"experiment_id": experiment_id, "clearance_id": cid},
        )
        return cid

    def _consume_gate_clearance(self, x: Experiment) -> None:
        """Atomically spend the clearance for this exact experiment, or refuse.

        A clearance records that the gates passed when it was MINTED; that is
        not the same as the gates still holding when it is SPENT. An emergency
        stop raised in between (or a run that crashed after minting) must not
        be overridden by a stale clearance -- emergency stop cannot be bypassed
        (spec 47.9). So the emergency state is re-evaluated here, at consumption.

        The durable EMERGENCY_STOPPED check rides inside the same UPDATE as the
        clearance spend, so there is no check-then-act window: SQLite evaluates
        the whole statement atomically, and if the session is latched the
        statement matches no rows. A refused consume therefore leaves
        consumed_at NULL -- a failed security decision never burns the
        clearance.
        """
        # Out-of-band file flag: lives outside the DB, so it cannot be folded
        # into the statement below. Checked first, and it touches nothing.
        if self._kill_switch is not None and self._kill_switch():
            raise ExperimentGateError(
                f"experiment {x.experiment_id!r} may not enter "
                f"{ExperimentStatus.EXECUTING.value}: out-of-band kill switch engaged"
            )

        cur = self._conn.execute(
            """UPDATE gate_clearances SET consumed_at=?
               WHERE clearance_id=? AND session_id=? AND experiment_id=?
                 AND idempotency_key=? AND consumed_at IS NULL
                 AND NOT EXISTS (
                     SELECT 1 FROM sessions
                     WHERE session_id=? AND state=?
                 )""",
            (utc_now_iso(),
             clearance_id_for(self._sid, x.experiment_id, x.idempotency_key, x.policy_hash),
             self._sid, x.experiment_id, x.idempotency_key,
             self._sid, "EMERGENCY_STOPPED"),
        )
        self._conn.commit()
        if cur.rowcount != 1:
            raise ExperimentGateError(
                f"experiment {x.experiment_id!r} may not enter "
                f"{ExperimentStatus.EXECUTING.value}: no unconsumed gate clearance for this "
                "(session, experiment, idempotency_key), or the session is "
                "emergency-stopped. Execution is reachable only through the "
                "ExperimentRunner gate pipeline."
            )

    def transition(self, experiment_id: str, dst: ExperimentStatus) -> ExperimentStatus:
        x = self.get(experiment_id)
        if x is None:
            raise KeyError(experiment_id)
        if dst not in ALLOWED_X.get(x.status, set()):
            raise InvalidExperimentTransition(f"{x.status.value} -> {dst.value} not allowed")
        # Entering execution is the security-sensitive edge: shape alone is not
        # authority. Every other transition keeps its existing behaviour.
        if dst is ExperimentStatus.EXECUTING:
            self._consume_gate_clearance(x)
        self._conn.execute(
            "UPDATE experiments SET status=?, updated_at=? WHERE experiment_id=? AND session_id=?",
            (dst.value, utc_now_iso(), experiment_id, self._sid),
        )
        self._conn.commit()
        return dst

    def set_fields(self, experiment_id: str, **cols) -> None:
        if not cols:
            return
        # set_fields is a raw column write; without this an already-validated
        # experiment could have its action_type rewritten after creation,
        # leaking straight past the allowlist.
        if "action_type" in cols:
            validate_action_type(cols["action_type"])
        cols["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{k}=?" for k in cols)
        self._conn.execute(
            f"UPDATE experiments SET {assignments} WHERE experiment_id=? AND session_id=?",
            (*cols.values(), experiment_id, self._sid),
        )
        self._conn.commit()
