"""Model-call lifecycle persistence (spec 2d/1,2,9,10,12).

Records the lifecycle of every model call as a durable row keyed by a
DETERMINISTIC call_id (uuid5 of session|task|request_id) so a later phase can
trace which calls contributed to an observation without storing any raw
payload (2d/12). Columns hold only opaque ids and numeric metadata; token/cost
columns are NULL when usage is unknown (2d/9). No prompts, responses, secrets,
or error traces are ever stored -- only a coarse error_category (2d/2,3,10).
"""
from __future__ import annotations

import sqlite3
import uuid

from ..core.actors import utc_now_iso
from ..core.redaction import redact

# Stable namespace so call_ids are reproducible across runs/processes.
_CALL_NS = uuid.UUID("6f9b1e34-0c2a-4d77-9d2a-2b7d0f1e4c88")


def make_call_id(session_id: str | None, task_id: str | None, request_id: str) -> str:
    basis = f"{session_id or '-'}|{task_id or '-'}|{request_id}"
    return str(uuid.uuid5(_CALL_NS, basis))


class ModelCallStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def open(
        self,
        call_id: str,
        *,
        session_id: str | None,
        task_id: str | None,
        program: str | None,
        task_type: str,
        classification: str,
        provider_id: str | None,
        model_id: str | None,
        routing_outcome: str,
        budget_decision: str,
        status: str = "RESERVED",
    ) -> None:
        now = utc_now_iso()
        self._conn.execute(
            """INSERT INTO model_calls
               (call_id, session_id, task_id, program, task_type, classification,
                provider_id, model_id, routing_outcome, budget_decision, status,
                created_at, updated_at, usage_known)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
            (call_id, session_id, task_id, program, task_type, classification,
             provider_id, model_id, routing_outcome, budget_decision, status, now, now),
        )
        self._conn.commit()

    def mark_started(self, call_id: str) -> None:
        self._conn.execute(
            "UPDATE model_calls SET status='STARTED', updated_at=? WHERE call_id=?",
            (utc_now_iso(), call_id),
        )
        self._conn.commit()

    def complete(self, call_id: str, *, usage, latency_ms: float | None) -> None:
        now = utc_now_iso()
        if usage.known:
            self._conn.execute(
                """UPDATE model_calls
                   SET status='COMPLETED', updated_at=?, latency_ms=?,
                       prompt_tokens=?, completion_tokens=?, cost_estimate=?, usage_known=1
                   WHERE call_id=?""",
                (now, latency_ms, usage.prompt_tokens, usage.completion_tokens,
                 usage.cost, call_id),
            )
        else:
            # Unknown usage: leave token/cost columns NULL; mark usage_known=0.
            self._conn.execute(
                """UPDATE model_calls
                   SET status='COMPLETED', updated_at=?, latency_ms=?, usage_known=0
                   WHERE call_id=?""",
                (now, latency_ms, call_id),
            )
        self._conn.commit()

    def fail(self, call_id: str, *, error_category: str, latency_ms: float | None = None) -> None:
        # error_category is coarse and redacted; never a raw message/trace.
        safe = redact({"c": error_category})["c"]
        self._conn.execute(
            """UPDATE model_calls
               SET status='FAILED', updated_at=?, latency_ms=?, error_category=?, usage_known=0
               WHERE call_id=?""",
            (utc_now_iso(), latency_ms, safe, call_id),
        )
        self._conn.commit()

    def get(self, call_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM model_calls WHERE call_id=?", (call_id,)
        ).fetchone()
        return dict(row) if row else None

    def for_session(self, session_id: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM model_calls WHERE session_id=? ORDER BY created_at ASC",
            (session_id,),
        ).fetchall()
        return [dict(r) for r in rows]
