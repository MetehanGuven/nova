"""Session state machine: the control plane (spec sections 8, 9, 50, 51).

Ties together the durable stores. Every lifecycle operation:
  1. validates the transition deterministically,
  2. writes the new state to the sessions table,
  3. appends an audit event,
  4. (where meaningful) writes a checkpoint.

Emergency stop is honoured from any live state and also from an out-of-band
file flag, so a human can halt the system even if higher layers (including any
model) are frozen or misbehaving. The model has no method here at all -- only
HUMAN and SYSTEM actors drive lifecycle changes.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..config.settings import Settings
from ..core.actors import Actor, utc_now_iso
from ..persistence.audit import AuditLog
from ..persistence.checkpoint import Checkpoint, CheckpointStore
from .states import (
    ALLOWED,
    EMERGENCY_SOURCES,
    TERMINAL_STATES,
    SessionState,
    can_transition,
)

# A recovery validation hook inspects a restored checkpoint payload and returns
# True if it is still safe to proceed (e.g. authorization / scope / policy
# version still valid). Any hook returning False keeps the session PAUSED.
RecoveryHook = Callable[[Checkpoint], bool]


class InvalidTransition(RuntimeError):
    pass


class EmergencyLatched(RuntimeError):
    """Operation refused because the out-of-band kill switch is engaged."""


@dataclass
class SessionMachine:
    session_id: str
    settings: Settings
    conn: sqlite3.Connection
    supervisor_client: Any = None
    audit: AuditLog = field(init=False)
    checkpoints: CheckpointStore = field(init=False)

    def __post_init__(self) -> None:
        self.audit = AuditLog(self.conn)
        self.checkpoints = CheckpointStore(self.conn)

    # --- construction -------------------------------------------------------

    @classmethod
    def create(
        cls,
        conn: sqlite3.Connection,
        settings: Settings,
        session_id: str,
        program: str | None = None,
        policy_version: str | None = None,
    ) -> "SessionMachine":
        now = utc_now_iso()
        conn.execute(
            """INSERT INTO sessions
               (session_id, mode, state, created_at, updated_at, program, policy_version)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                session_id,
                settings.mode.value,
                SessionState.CREATED.value,
                now,
                now,
                program,
                policy_version,
            ),
        )
        conn.commit()
        machine = cls(session_id=session_id, settings=settings, conn=conn)
        machine.audit.record(
            Actor.SYSTEM,
            "session.create",
            session_id,
            {"mode": settings.mode.value, "program": program},
        )
        return machine

    @classmethod
    def load(cls, conn: sqlite3.Connection, settings: Settings, session_id: str) -> "SessionMachine":
        row = conn.execute(
            "SELECT session_id FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"Unknown session {session_id!r}")
        return cls(session_id=session_id, settings=settings, conn=conn)

    # --- state access -------------------------------------------------------

    @property
    def state(self) -> SessionState:
        row = self.conn.execute(
            "SELECT state FROM sessions WHERE session_id = ?", (self.session_id,)
        ).fetchone()
        return SessionState(row["state"])

    def _kill_flag_path(self) -> Path:
        return Path(self.settings.control_dir) / f"EMERGENCY_{self.session_id}"

    def kill_switch_engaged(self) -> bool:
        return self._kill_flag_path().exists()

    # --- internal transition primitive -------------------------------------

    def _set_state(
        self,
        dst: SessionState,
        actor: Actor,
        action: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.conn.execute(
            "UPDATE sessions SET state = ?, updated_at = ? WHERE session_id = ?",
            (dst.value, utc_now_iso(), self.session_id),
        )
        self.conn.commit()
        self.audit.record(actor, action, self.session_id, details or {})

    def _guard_not_latched(self) -> None:
        # A latched kill switch blocks every non-emergency operation, whatever
        # the recorded state. If the flag was set out-of-band while the DB still
        # says something else, normalise the state first, then refuse.
        if self.kill_switch_engaged():
            if self.state != SessionState.EMERGENCY_STOPPED:
                self._set_state(
                    SessionState.EMERGENCY_STOPPED,
                    Actor.SYSTEM,
                    "session.emergency_stop.latched",
                    {"source": "kill_switch_file"},
                )
            raise EmergencyLatched("Out-of-band kill switch engaged; refusing operation.")

    def _transition(
        self,
        dst: SessionState,
        actor: Actor,
        action: str,
        details: dict[str, Any] | None = None,
    ) -> SessionState:
        self._guard_not_latched()
        src = self.state
        if not can_transition(src, dst):
            raise InvalidTransition(f"{src.value} -> {dst.value} not allowed")
        self._set_state(dst, actor, action, details)
        return dst

    # --- lifecycle operations (spec section 8) ------------------------------

    def start(self, actor: Actor = Actor.HUMAN) -> SessionState:
        self._guard_not_latched()
        if self.state != SessionState.CREATED:
            raise InvalidTransition(f"start only valid from CREATED, not {self.state.value}")
        return self._transition(SessionState.RUNNING, actor, "session.start")

    def pause(self, actor: Actor = Actor.HUMAN, next_actions: dict | None = None) -> SessionState:
        """Stop scheduling new work, snapshot, then mark PAUSED (spec section 8)."""
        self._guard_not_latched()
        src = self.state
        if not can_transition(src, SessionState.PAUSED):
            raise InvalidTransition(f"{src.value} -> PAUSED not allowed")
        # Snapshot BEFORE flipping state so the checkpoint captures pending work.
        self.checkpoints.save(
            self.session_id,
            {"state_before_pause": src.value, "next_actions": next_actions or {}},
            reason="pause",
        )
        self._set_state(SessionState.PAUSED, actor, "session.pause")
        return SessionState.PAUSED

    def resume(self, actor: Actor = Actor.HUMAN) -> SessionState:
        self._guard_not_latched()
        if self.state != SessionState.PAUSED:
            raise InvalidTransition(f"resume only valid from PAUSED, not {self.state.value}")
        return self._transition(SessionState.RUNNING, actor, "session.resume")

    def _cancel_active_remote_jobs(self, reason: str) -> None:
        """Safety cancellation: cancel any tracked in-flight remote execution jobs."""
        if self.supervisor_client is None:
            return
        try:
            table_check = self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='remote_execution_jobs'"
            ).fetchone()
            if table_check is None:
                return
            active = self.conn.execute(
                """SELECT job_id FROM remote_execution_jobs
                   WHERE session_id = ? AND state IN ('STARTING', 'RUNNING', 'CANCEL_REQUESTED', 'TERMINATING')""",
                (self.session_id,),
            ).fetchall()
            for row in active:
                try:
                    self.supervisor_client.cancel_job(
                        row["job_id"],
                        conn=self.conn,
                        reason=reason,
                        audit=self.audit,
                    )
                except Exception:
                    try:
                        self.audit.record(Actor.SYSTEM,"remote_job.cancel_unconfirmed",self.session_id,{"job_id":row["job_id"]})
                    except Exception:
                        pass
        except Exception:
            pass

    def stop(self, actor: Actor = Actor.HUMAN) -> SessionState:
        self._transition(SessionState.STOPPING, actor, "session.stop.begin")
        self._cancel_active_remote_jobs(reason="session_stopped")
        self.checkpoints.save(self.session_id, {"final": True}, reason="stop")
        return self._transition(SessionState.STOPPED, Actor.SYSTEM, "session.stop.complete")

    def fail(self, actor: Actor = Actor.SYSTEM, reason: str = "unspecified") -> SessionState:
        """Mark the session FAILED after an unrecoverable error.

        The transition table already permits FAILED from CREATED / RUNNING /
        PAUSED / STOPPING; this is the public entry point for it, so callers
        never need the private `_transition`. Defaults to Actor.SYSTEM because a
        failure is detected, not requested.

        Applies nothing itself: `_transition` stays the single authority, so a
        latched kill switch still refuses (an emergency stop has already decided
        the outcome) and a disallowed source state still raises.
        """
        src = self.state
        if not can_transition(src, SessionState.FAILED):
            raise InvalidTransition(f"{src.value} -> FAILED not allowed")
        return self._transition(SessionState.FAILED, actor, "session.failed",
                                {"reason": reason})

    def emergency_stop(self, actor: Actor = Actor.HUMAN, reason: str = "manual") -> SessionState:
        """Halt immediately from any live state, independent of the model.

        Engages the out-of-band kill flag first (so a crash right after this
        still leaves the system latched), then records the state.
        """
        src = self.state
        if src == SessionState.EMERGENCY_STOPPED:
            self._cancel_active_remote_jobs(reason=f"emergency_stop:{reason}")
            return src  # idempotent
        if src not in EMERGENCY_SOURCES:
            raise InvalidTransition(f"emergency stop not valid from {src.value}")
        flag = self._kill_flag_path()
        flag.parent.mkdir(parents=True, exist_ok=True)
        flag.write_text(f"{utc_now_iso()} {reason}\n", encoding="utf-8")
        self._set_state(
            SessionState.EMERGENCY_STOPPED,
            actor,
            "session.emergency_stop",
            {"reason": reason},
        )
        self._cancel_active_remote_jobs(reason=f"emergency_stop:{reason}")
        return SessionState.EMERGENCY_STOPPED

    def clear_emergency(self, actor: Actor = Actor.HUMAN) -> None:
        """Human-only: disengage the kill switch so recovery can begin."""
        self._kill_flag_path().unlink(missing_ok=True)
        self.audit.record(actor, "session.emergency_clear", self.session_id, {})

    # --- recovery (spec sections 8, 9) --------------------------------------

    def recover(
        self,
        actor: Actor = Actor.SYSTEM,
        hooks: list[RecoveryHook] | None = None,
    ) -> tuple[SessionState, Checkpoint]:
        """Load latest valid checkpoint, run validation hooks, land in PAUSED.

        Never resumes automatically. If any hook fails, the session stays PAUSED
        and the failure is audited -- a human must investigate and resume.
        Raises CheckpointCorruption (from the store) if nothing verifies.
        """
        if self.kill_switch_engaged():
            raise EmergencyLatched("Clear the kill switch before recovery.")
        self._transition(SessionState.RECOVERING, actor, "session.recover.begin")
        checkpoint = self.checkpoints.latest_valid(self.session_id)
        results = []
        for hook in hooks or []:
            ok = bool(hook(checkpoint))
            results.append(ok)
        all_ok = all(results) if results else True
        self._transition(
            SessionState.PAUSED,
            Actor.SYSTEM,
            "session.recover.complete",
            {
                "checkpoint_id": checkpoint.checkpoint_id,
                "checkpoint_seq": checkpoint.seq,
                "hooks_passed": all_ok,
                "hook_results": results,
            },
        )
        return SessionState.PAUSED, checkpoint

    def status(self) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (self.session_id,)
        ).fetchone()
        return {
            "session_id": row["session_id"],
            "mode": row["mode"],
            "state": row["state"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "program": row["program"],
            "policy_version": row["policy_version"],
            "kill_switch": self.kill_switch_engaged(),
            "checkpoints": len(self.checkpoints.all_for(self.session_id)),
        }
