"""Minimal ApprovalGate (spec 3d approval; extended later in 3h).

Requests are PENDING until an explicit HUMAN grants them. There is deliberately
NO code path that auto-approves. is_approved() is the predicate the gate pipeline
consults before allowing an experiment that requires approval.
"""
from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from enum import Enum

from ..core.actors import Actor, utc_now_iso

_NS = uuid.UUID("7a3e9d21-4c88-4b6a-9e2f-1d5c0b8a7f34")


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    GRANTED = "GRANTED"
    DENIED = "DENIED"
    CONSUMED = "CONSUMED"


class ApprovalError(RuntimeError):
    pass


@dataclass(frozen=True)
class Approval:
    approval_id: str
    session_id: str
    experiment_id: str
    status: ApprovalStatus
    reason: str | None


class ApprovalGate:
    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id

    def _approval_id(self, experiment_id: str) -> str:
        return str(uuid.uuid5(_NS, f"{self._sid}|{experiment_id}"))

    def request(self, experiment_id: str, reason: str) -> Approval:
        aid = self._approval_id(experiment_id)
        now = utc_now_iso()
        self._conn.execute(
            """INSERT OR IGNORE INTO approvals
               (approval_id, session_id, experiment_id, status, reason, actor, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, NULL, ?, ?)""",
            (aid, self._sid, experiment_id, ApprovalStatus.PENDING.value, reason, now, now),
        )
        self._conn.commit()
        return Approval(aid, self._sid, experiment_id, ApprovalStatus.PENDING, reason)

    def grant(self, experiment_id: str, actor: Actor) -> Approval:
        # Human authority only. No automatic approval is possible.
        if actor is not Actor.HUMAN:
            raise ApprovalError("only a HUMAN may grant approval")
        return self._set(experiment_id, ApprovalStatus.GRANTED, actor)

    def deny(self, experiment_id: str, actor: Actor) -> Approval:
        if actor is not Actor.HUMAN:
            raise ApprovalError("only a HUMAN may deny approval")
        return self._set(experiment_id, ApprovalStatus.DENIED, actor)

    def _set(self, experiment_id: str, status: ApprovalStatus, actor: Actor) -> Approval:
        aid = self._approval_id(experiment_id)
        now = utc_now_iso()
        # Ensure a row exists (a grant may follow an out-of-band request).
        self._conn.execute(
            """INSERT OR IGNORE INTO approvals
               (approval_id, session_id, experiment_id, status, reason, actor, created_at, updated_at)
               VALUES (?, ?, ?, ?, NULL, ?, ?, ?)""",
            (aid, self._sid, experiment_id, ApprovalStatus.PENDING.value, actor.value, now, now),
        )
        self._conn.execute(
            "UPDATE approvals SET status=?, actor=?, updated_at=? WHERE approval_id=?",
            (status.value, actor.value, now, aid),
        )
        self._conn.commit()
        return Approval(aid, self._sid, experiment_id, status, None)

    def status_of(self, experiment_id: str) -> ApprovalStatus | None:
        row = self._conn.execute(
            "SELECT status FROM approvals WHERE approval_id=?",
            (self._approval_id(experiment_id),),
        ).fetchone()
        return ApprovalStatus(row["status"]) if row else None

    def is_approved(self, experiment_id: str) -> bool:
        return self.status_of(experiment_id) is ApprovalStatus.GRANTED

    def is_approved_for_group(self, experiment_id: str, expected_group_contract_hash: str) -> bool:
        """Check if approved and bound to the exact precommitted group contract hash."""
        aid = self._approval_id(experiment_id)
        row = self._conn.execute(
            "SELECT status, reason FROM approvals WHERE approval_id=?",
            (aid,),
        ).fetchone()
        if row is None:
            return False
        if row["status"] != ApprovalStatus.GRANTED.value:
            return False
        if expected_group_contract_hash:
            reason = row["reason"] or ""
            if expected_group_contract_hash not in reason:
                return False
        return True

    def consume_approval(self, experiment_id: str, expected_group_contract_hash: str | None = None) -> bool:
        """Atomically spend the approval for this experiment, transitioning GRANTED -> CONSUMED.

        Single-use: subsequent checks return False.
        """
        aid = self._approval_id(experiment_id)
        now = utc_now_iso()
        query = "UPDATE approvals SET status=?, updated_at=? WHERE approval_id=? AND status=?"
        params = [ApprovalStatus.CONSUMED.value, now, aid, ApprovalStatus.GRANTED.value]
        if expected_group_contract_hash:
            query += " AND (reason LIKE ? OR reason IS NULL)"
            params.append(f"%{expected_group_contract_hash}%")
        cur = self._conn.execute(query, params)
        self._conn.commit()
        return cur.rowcount == 1
