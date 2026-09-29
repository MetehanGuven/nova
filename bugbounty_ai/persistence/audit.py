"""Append-only, hash-chained audit log (spec section 73).

Each event stores the hash of the previous event; an event's own hash covers
its canonical content plus that previous hash. Any later mutation, deletion, or
reordering breaks the chain and is detectable by verify_chain(). This is
"tamper-evident", not "tamper-proof": a determined local attacker with write
access could recompute the whole chain. That limitation is documented honestly
rather than papered over.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass
from typing import Any

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact

GENESIS_HASH = "0" * 64
_AUDIT_LOCK = threading.RLock()


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    session_id: str | None
    created_at: str
    actor: str
    action: str
    details: dict
    prev_hash: str
    hash: str


def _canonical(payload: dict[str, Any]) -> str:
    # sort_keys + no whitespace => stable bytes for hashing across runs.
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_hash(prev_hash: str, body: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("utf-8"))
    h.update(_canonical(body).encode("utf-8"))
    return h.hexdigest()


class AuditLog:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def _last_hash(self) -> str:
        row = self._conn.execute(
            "SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row["hash"] if row else GENESIS_HASH

    def record(
        self,
        actor: Actor,
        action: str,
        session_id: str | None = None,
        details: dict[str, Any] | None = None,
        *, commit: bool = True,
    ) -> AuditEvent:
        """Append one event. Details are redacted before storage."""
        with _AUDIT_LOCK:
            # SQLite serializes appends across processes as well as local threads.
            if not self._conn.in_transaction:
                if not commit:
                    raise ValueError("Deferred audit requires an existing transaction")
                self._conn.execute("BEGIN IMMEDIATE")
            created_at = utc_now_iso()
            safe_details = redact(dict(details or {}))
            prev_hash = self._last_hash()
            body = {
                "session_id": session_id,
                "created_at": created_at,
                "actor": actor.value,
                "action": action,
                "details": safe_details,
            }
            event_hash = _compute_hash(prev_hash, body)
            cur = self._conn.execute(
                """INSERT INTO audit_events
                   (session_id, created_at, actor, action, details, prev_hash, hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id,
                    created_at,
                    actor.value,
                    action,
                    _canonical(safe_details),
                    prev_hash,
                    event_hash,
                ),
            )
            if commit:
                self._conn.commit()
            return AuditEvent(
                seq=cur.lastrowid,
                session_id=session_id,
                created_at=created_at,
                actor=actor.value,
                action=action,
                details=safe_details,
                prev_hash=prev_hash,
                hash=event_hash,
            )

    def verify_chain(self) -> tuple[bool, int | None]:
        """Recompute the whole chain.

        Returns (ok, first_bad_seq). ok=True means intact. first_bad_seq is the
        seq of the first event that fails verification, or None if intact.
        """
        prev_hash = GENESIS_HASH
        rows = self._conn.execute(
            "SELECT seq, session_id, created_at, actor, action, details, prev_hash, hash "
            "FROM audit_events ORDER BY seq ASC"
        ).fetchall()
        for row in rows:
            body = {
                "session_id": row["session_id"],
                "created_at": row["created_at"],
                "actor": row["actor"],
                "action": row["action"],
                "details": json.loads(row["details"]),
            }
            if row["prev_hash"] != prev_hash:
                return False, row["seq"]
            expected = _compute_hash(prev_hash, body)
            if expected != row["hash"]:
                return False, row["seq"]
            prev_hash = row["hash"]
        return True, None

    def events(self, session_id: str | None = None) -> list[AuditEvent]:
        if session_id is None:
            rows = self._conn.execute(
                "SELECT * FROM audit_events ORDER BY seq ASC"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM audit_events WHERE session_id = ? ORDER BY seq ASC",
                (session_id,),
            ).fetchall()
        return [
            AuditEvent(
                seq=r["seq"],
                session_id=r["session_id"],
                created_at=r["created_at"],
                actor=r["actor"],
                action=r["action"],
                details=json.loads(r["details"]),
                prev_hash=r["prev_hash"],
                hash=r["hash"],
            )
            for r in rows
        ]
