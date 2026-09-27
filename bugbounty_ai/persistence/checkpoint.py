"""Checkpoint store (spec sections 9, 10, 99).

A checkpoint is a full, self-describing snapshot of session state, protected by
a SHA-256 checksum. Recovery walks checkpoints newest-first and returns the
first one whose checksum verifies -- a corrupted latest snapshot does not lose
the whole investigation. If none verify, recovery refuses and requires a human.

Also hosts the idempotency ledger: record_operation / is_operation_done let
higher layers guard against duplicate execution after a crash (spec section 9).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from typing import Any

from ..core.actors import utc_now_iso
from ..core.redaction import redact


class CheckpointCorruption(RuntimeError):
    """No verifiable checkpoint exists for the session."""


@dataclass(frozen=True)
class Checkpoint:
    checkpoint_id: str
    session_id: str
    seq: int
    created_at: str
    reason: str
    payload: dict


def _checksum(payload_json: str) -> str:
    return hashlib.sha256(payload_json.encode("utf-8")).hexdigest()


class CheckpointStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _next_seq(self, session_id: str) -> int:
        row = self._conn.execute(
            "SELECT MAX(seq) AS m FROM checkpoints WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        return (row["m"] or 0) + 1

    def save(self, session_id: str, payload: dict[str, Any], reason: str) -> Checkpoint:
        """Persist a snapshot. Payload is redacted before storage."""
        safe_payload = redact(dict(payload))
        payload_json = json.dumps(safe_payload, sort_keys=True, ensure_ascii=False)
        seq = self._next_seq(session_id)
        checkpoint_id = str(uuid.uuid4())
        created_at = utc_now_iso()
        self._conn.execute(
            """INSERT INTO checkpoints
               (checkpoint_id, session_id, seq, created_at, reason, payload, checksum)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                checkpoint_id,
                session_id,
                seq,
                created_at,
                reason,
                payload_json,
                _checksum(payload_json),
            ),
        )
        self._conn.commit()
        return Checkpoint(checkpoint_id, session_id, seq, created_at, reason, safe_payload)

    def _row_to_checkpoint(self, row: sqlite3.Row) -> Checkpoint | None:
        """Return a Checkpoint if the checksum verifies, else None."""
        if _checksum(row["payload"]) != row["checksum"]:
            return None
        return Checkpoint(
            checkpoint_id=row["checkpoint_id"],
            session_id=row["session_id"],
            seq=row["seq"],
            created_at=row["created_at"],
            reason=row["reason"],
            payload=json.loads(row["payload"]),
        )

    def latest_valid(self, session_id: str) -> Checkpoint:
        """Newest checkpoint that passes integrity verification."""
        rows = self._conn.execute(
            "SELECT * FROM checkpoints WHERE session_id = ? ORDER BY seq DESC",
            (session_id,),
        ).fetchall()
        for row in rows:
            cp = self._row_to_checkpoint(row)
            if cp is not None:
                return cp
        raise CheckpointCorruption(
            f"No verifiable checkpoint for session {session_id!r}; human required."
        )

    def all_for(self, session_id: str) -> list[Checkpoint]:
        rows = self._conn.execute(
            "SELECT * FROM checkpoints WHERE session_id = ? ORDER BY seq ASC",
            (session_id,),
        ).fetchall()
        out: list[Checkpoint] = []
        for row in rows:
            cp = self._row_to_checkpoint(row)
            if cp is not None:
                out.append(cp)
        return out

    # --- idempotency ledger -------------------------------------------------

    def record_operation(self, session_id: str, op_key: str, result: str | None = None) -> bool:
        """Record an operation as done. Returns True if newly recorded,
        False if it was already present (i.e. a replay to be skipped)."""
        try:
            self._conn.execute(
                "INSERT INTO operations (op_key, session_id, recorded_at, result) "
                "VALUES (?, ?, ?, ?)",
                (op_key, session_id, utc_now_iso(), result),
            )
            self._conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def is_operation_done(self, op_key: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM operations WHERE op_key = ?", (op_key,)
        ).fetchone()
        return row is not None
