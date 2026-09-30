"""Session-scoped activity tail over the existing audit log (MVP step 3).

The audit log is already an append-only, hash-chained, session-scoped record of
every gate decision, so it needs no companion event table: `audit_events.seq` is
an AUTOINCREMENT integer and therefore a natural polling cursor. A UI remembers
the last `seq` it saw and asks for what came after.

This module is READ ONLY. It issues exactly one SELECT and never INSERTs,
UPDATEs or DELETEs, never recomputes or repairs the hash chain, and never hands
back a connection, a cursor, a sqlite3.Row or a raw payload -- only immutable
DTOs.

Payload safety: `AuditLog.record` already redacts details before they are
stored. This layer does not rely on that alone -- it never forwards the raw
details dict. It builds a deterministic `summary` from the action plus an
explicit allowlist of known-safe scalar keys, with per-value and total length
caps. No natural-language generation, no model call, no shell text, no
credential, no argv.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass

from .commands import validate_session_id

MAX_LIMIT = 1000
DEFAULT_LIMIT = 100
_MAX_VALUE_CHARS = 64
_MAX_SUMMARY_CHARS = 240

# Detail keys that may appear in a summary. Taken from the keys the engine
# actually records (experiment.gate, evidence.created, tool.bound,
# execution.submitted, research.*). Anything not listed is dropped rather than
# forwarded -- an allowlist, so a future detail key cannot leak by default.
_SUMMARY_KEYS: tuple[str, ...] = (
    "action_type", "error_category", "evidence_id", "experiment_id",
    "finding_id", "gate", "hypothesis_id", "job_id", "leg_number", "level",
    "method", "observation_id", "outcome", "quality", "reason", "request_id",
    "result", "risk", "state", "status", "control", "delivery", "tool_id",
    "task_id", "observation_count", "verified_finding_count",
)


class ActivityQueryError(ValueError):
    """The cursor query did not validate. Fail closed: no rows are read."""


@dataclass(frozen=True)
class ActivityEventDTO:
    """One audit event, reduced to what a UI may see.

    Field names mirror the real `audit_events` columns (`created_at`, `actor`,
    `action`); `summary` is derived. The hash-chain columns (`prev_hash`,
    `hash`) are deliberately NOT exposed: they are integrity machinery, not UI
    data, and surfacing them invites a UI to imply verification it did not do.
    """
    seq: int
    session_id: str
    created_at: str
    actor: str
    action: str
    summary: str


def _require_index(name: str, value: object, *, minimum: int,
                   maximum: int | None = None) -> int:
    # `type(x) is int` rejects bool outright (True would otherwise pass as 1).
    if type(value) is not int:
        raise ActivityQueryError(f"{name} must be an int")
    if value < minimum:
        raise ActivityQueryError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ActivityQueryError(f"{name} must be <= {maximum}")
    return value


def _summarise(action: str, raw_details: str) -> str:
    """Deterministic, allowlisted, bounded. Same input => same summary."""
    try:
        details = json.loads(raw_details) if raw_details else {}
    except (ValueError, TypeError):
        return action                      # unreadable payload: action alone
    if not isinstance(details, dict):
        return action

    parts: list[str] = []
    for key in _SUMMARY_KEYS:              # fixed order => deterministic
        if key not in details:
            continue
        value = details[key]
        if not isinstance(value, (str, int, float, bool)):
            continue                       # never flatten nested structures
        if isinstance(value, bool):
            text = "true" if value else "false"
        else:
            text = str(value)
        if not text:
            continue
        parts.append(f"{key}={text[:_MAX_VALUE_CHARS]}")
    summary = action if not parts else f"{action} " + " ".join(parts)
    return summary[:_MAX_SUMMARY_CHARS]


class NovaActivityReader:
    """Cursor-based, session-scoped tail of the audit log."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        if conn is None:
            raise ActivityQueryError("a database connection is required")
        self._conn = conn

    def read_after(self, session_id: str, after_seq: int = 0,
                   limit: int = DEFAULT_LIMIT) -> tuple[ActivityEventDTO, ...]:
        """Events strictly after `after_seq` for ONE session, oldest first.

        `after_seq` is exclusive, so the last seq a caller received is passed
        back unchanged as the next cursor. Ordering is by `seq`, never by
        timestamp: seq is the authoritative append order.

        A well-formed id with no events -- including one that never existed --
        yields an empty tuple. This is an audit tail, not a session API: it
        reports what was recorded, and reports nothing for a session that
        recorded nothing.
        """
        sid = validate_session_id(session_id)          # shape only (step 1)
        after = _require_index("after_seq", after_seq, minimum=0)
        count = _require_index("limit", limit, minimum=1, maximum=MAX_LIMIT)

        rows = self._conn.execute(
            "SELECT seq, session_id, created_at, actor, action, details "
            "FROM audit_events WHERE session_id = ? AND seq > ? "
            "ORDER BY seq ASC LIMIT ?",
            (sid, after, count),
        ).fetchall()

        return tuple(
            ActivityEventDTO(
                seq=int(r["seq"]),
                session_id=r["session_id"],
                created_at=r["created_at"],
                actor=r["actor"],
                action=r["action"],
                summary=_summarise(r["action"], r["details"]),
            )
            for r in rows
        )
