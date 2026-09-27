"""ResearchSession (Phase 3b).

Wraps the Phase-1 SessionMachine WITHOUT bypassing it (spec 3b/1,2): operational
state transitions (RUNNING/PAUSED/STOP/EMERGENCY) stay with Phase 1. This class
adds a durable research substate and the checkpoint/recovery integration.

Recovery is always safe (spec 3b/3): it lands the operational state in PAUSED
(never auto-RUNNING) and, if the checkpoint's scope_version / policy_version /
authorization_source no longer match the CURRENT authorization, marks the
research substate BLOCKED and flags it stale -- an old checkpoint is never
trusted after authorization changes (spec 3b/6,7). Continuation requires an
explicit human resume.

No LLM, no network, no executor here.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field
from typing import Any

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact
from ..persistence.checkpoint import Checkpoint, CheckpointCorruption
from ..scope.authorization import AuthorizationContext
from .states import (
    ACTIVE_SUBSTATES,
    ResearchSubstate,
    can_advance,
)


class InvalidSubstateTransition(RuntimeError):
    pass


class OperationalStateError(RuntimeError):
    """Raised when a research action requires the Phase-1 session to be RUNNING."""


@dataclass
class ResearchCheckpointState:
    """Everything needed to reconstruct the investigation (spec 3b/4).
    Only opaque ids/versions -- never raw payloads or secrets (spec 3b/5)."""
    substate: str
    return_substate: str | None = None
    active_strategy_ref: str | None = None
    open_hypotheses: list[str] = field(default_factory=list)
    pending_experiments: list[str] = field(default_factory=list)
    idempotency_refs: list[str] = field(default_factory=list)
    validation_state: dict[str, Any] = field(default_factory=dict)
    authorization_source: str | None = None
    scope_version: str | None = None
    policy_version: str | None = None
    budget_ref: str | None = None
    memory_version: str | None = None
    strategy_version: str | None = None
    next_action: str | None = None

    def to_dict(self) -> dict:
        return redact(asdict(self))

    @classmethod
    def from_dict(cls, data: dict) -> "ResearchCheckpointState":
        known = {f: data.get(f) for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in known.items() if v is not None})


@dataclass(frozen=True)
class RecoveryReport:
    operational_state: str
    substate: ResearchSubstate
    stale: bool
    corrupted: bool
    restored: bool
    next_action: str | None = None


class ResearchSession:
    def __init__(self, conn: sqlite3.Connection, machine) -> None:
        self.conn = conn
        self.machine = machine  # Phase-1 SessionMachine (source of truth)
        self.session_id = machine.session_id
        self.audit = machine.audit

    # --- construction -------------------------------------------------------

    @classmethod
    def create(
        cls,
        conn: sqlite3.Connection,
        machine,
        auth: AuthorizationContext,
        objective: str,
        target: str | None = None,
    ) -> "ResearchSession":
        now = utc_now_iso()
        conn.execute(
            """INSERT INTO research_sessions
               (session_id, substate, return_substate, objective, target, program,
                scope_version, policy_version, authorization_source,
                active_strategy_ref, memory_version, strategy_version, next_action,
                working_refs, stale, created_at, updated_at)
               VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, 0, ?, ?)""",
            (machine.session_id, ResearchSubstate.SCOPING.value, objective, target,
             auth.program, auth.scope_version, auth.policy_version,
             auth.authorization_source, json.dumps({}), now, now),
        )
        conn.commit()
        rs = cls(conn, machine)
        rs.audit.record(Actor.SYSTEM, "research.create", machine.session_id,
                        {"program": auth.program, "scope_version": auth.scope_version,
                         "policy_version": auth.policy_version})
        return rs

    @property
    def target(self) -> str | None:
        """The user's research target as persisted at creation (Step 13)."""
        row = self.conn.execute(
            "SELECT target FROM research_sessions WHERE session_id=?",
            (self.session_id,)).fetchone()
        return row["target"] if row is not None else None

    @classmethod
    def load(cls, conn: sqlite3.Connection, machine) -> "ResearchSession":
        row = conn.execute(
            "SELECT session_id FROM research_sessions WHERE session_id=?",
            (machine.session_id,),
        ).fetchone()
        if row is None:
            raise KeyError(f"no research session for {machine.session_id!r}")
        return cls(conn, machine)

    # --- row access ---------------------------------------------------------

    def _row(self) -> sqlite3.Row:
        return self.conn.execute(
            "SELECT * FROM research_sessions WHERE session_id=?", (self.session_id,)
        ).fetchone()

    @property
    def substate(self) -> ResearchSubstate:
        return ResearchSubstate(self._row()["substate"])

    @property
    def return_substate(self) -> ResearchSubstate | None:
        v = self._row()["return_substate"]
        return ResearchSubstate(v) if v else None

    @property
    def stale(self) -> bool:
        return bool(self._row()["stale"])

    def _set(self, **cols: Any) -> None:
        cols["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{k}=?" for k in cols)
        self.conn.execute(
            f"UPDATE research_sessions SET {assignments} WHERE session_id=?",
            (*cols.values(), self.session_id),
        )
        self.conn.commit()

    def _require_running(self) -> None:
        from ..control.states import SessionState
        if self.machine.state is not SessionState.RUNNING:
            raise OperationalStateError(
                f"research action requires RUNNING, but operational state is "
                f"{self.machine.state.value}"
            )

    # --- normal substate transitions ---------------------------------------

    def advance(self, dst: ResearchSubstate) -> ResearchSubstate:
        self._require_running()
        src = self.substate
        if not can_advance(src, dst):
            raise InvalidSubstateTransition(f"{src.value} -> {dst.value} not allowed")
        self._set(substate=dst.value)
        self.audit.record(Actor.SYSTEM, "research.advance", self.session_id,
                          {"from": src.value, "to": dst.value})
        return dst

    # --- special-state operations (safety) ----------------------------------

    def request_approval(self, reason: str) -> ResearchSubstate:
        self._require_running()
        cur = self.substate
        self._set(substate=ResearchSubstate.AWAITING_APPROVAL.value,
                  return_substate=cur.value)
        self.audit.record(Actor.SYSTEM, "research.await_approval", self.session_id,
                          {"return_substate": cur.value, "reason": reason})
        return ResearchSubstate.AWAITING_APPROVAL

    def grant_approval(self, actor: Actor = Actor.HUMAN) -> ResearchSubstate:
        self._require_running()
        if self.substate is not ResearchSubstate.AWAITING_APPROVAL:
            raise InvalidSubstateTransition("no pending approval")
        ret = self.return_substate or ResearchSubstate.SCOPING
        self._set(substate=ret.value, return_substate=None)
        self.audit.record(actor, "research.approval_granted", self.session_id,
                          {"resumed_substate": ret.value})
        return ret

    def block(self, reason: str) -> ResearchSubstate:
        # A safety action; allowed regardless of operational state.
        cur = self.substate
        ret = cur.value if cur in ACTIVE_SUBSTATES else self._row()["return_substate"]
        self._set(substate=ResearchSubstate.BLOCKED.value, return_substate=ret)
        self.audit.record(Actor.SYSTEM, "research.blocked", self.session_id, {"reason": reason})
        return ResearchSubstate.BLOCKED

    def unblock(self, actor: Actor = Actor.HUMAN) -> ResearchSubstate:
        self._require_running()
        if self.substate is not ResearchSubstate.BLOCKED:
            raise InvalidSubstateTransition("not blocked")
        ret_raw = self._row()["return_substate"]
        ret = ResearchSubstate(ret_raw) if ret_raw else ResearchSubstate.SCOPING
        self._set(substate=ret.value, return_substate=None, stale=0)
        self.audit.record(actor, "research.unblocked", self.session_id,
                          {"resumed_substate": ret.value})
        return ret

    def mark_exhausted(self, reason: str = "budget") -> ResearchSubstate:
        self._set(substate=ResearchSubstate.EXHAUSTED.value)
        self.audit.record(Actor.SYSTEM, "research.exhausted", self.session_id, {"reason": reason})
        return ResearchSubstate.EXHAUSTED

    # --- working refs + idempotency -----------------------------------------

    def update_working(
        self,
        *,
        active_strategy_ref: str | None = None,
        open_hypotheses: list[str] | None = None,
        pending_experiments: list[str] | None = None,
        idempotency_refs: list[str] | None = None,
        validation_state: dict | None = None,
        budget_ref: str | None = None,
        memory_version: str | None = None,
        strategy_version: str | None = None,
        next_action: str | None = None,
    ) -> None:
        refs = redact({
            "open_hypotheses": open_hypotheses or [],
            "pending_experiments": pending_experiments or [],
            "idempotency_refs": idempotency_refs or [],
            "validation_state": validation_state or {},
            "budget_ref": budget_ref,
        })
        cols: dict[str, Any] = {"working_refs": json.dumps(refs)}
        if active_strategy_ref is not None:
            cols["active_strategy_ref"] = active_strategy_ref
        if memory_version is not None:
            cols["memory_version"] = memory_version
        if strategy_version is not None:
            cols["strategy_version"] = strategy_version
        if next_action is not None:
            cols["next_action"] = next_action
        self._set(**cols)

    def record_operation(self, op_key: str) -> bool:
        """Idempotency: returns True if newly recorded, False if a replay."""
        return self.machine.checkpoints.record_operation(self.session_id, op_key)

    def is_operation_done(self, op_key: str) -> bool:
        return self.machine.checkpoints.is_operation_done(op_key)

    # --- Phase 3c integration (graph / hypotheses / findings) ---------------
    # Lightweight accessors bound to this session_id, so all research artifacts
    # stay session-isolated in the durable store.

    def graph(self):
        from .graph import ResearchGraph
        return ResearchGraph(self.conn, self.session_id)

    def attack_surface(self, scope_guard=None):
        from ..scope.guard import ScopeGuard
        from .attack_surface import AttackSurfaceBuilder
        return AttackSurfaceBuilder(self.graph(), scope_guard or ScopeGuard(), self.session_id)

    def hypotheses(self):
        from .hypothesis import HypothesisStore
        return HypothesisStore(self.conn, self.session_id)

    def hypothesis_engine(self):
        from .hypothesis import HypothesisEngine
        return HypothesisEngine(self.hypotheses())

    def critic(self):
        from .critic import ResearchCritic
        return ResearchCritic(self.conn, self.session_id, audit=self.audit)

    def prioritizer(self):
        from .prioritization import HypothesisPrioritizer
        return HypothesisPrioritizer(self.conn, self.session_id)

    def synthesizer(self):
        from .synthesis import FindingSynthesizer
        return FindingSynthesizer(self.conn, self.session_id, audit=self.audit)

    def findings(self):
        from .finding import FindingStore
        return FindingStore(self.conn, self.session_id)

    def observations(self):
        from .observation import ObservationStore
        return ObservationStore(self.conn, self.session_id)

    def evidence(self):
        from .evidence import EvidenceStore
        return EvidenceStore(self.conn, self.session_id, audit=self.audit)

    # --- Phase 3d integration (experiments / approval / planner) ------------

    def experiments(self):
        from .experiment import ExperimentStore
        return ExperimentStore(self.conn, self.session_id,
                               kill_switch=self.machine.kill_switch_engaged)

    def approval_gate(self):
        from ..approval.gate import ApprovalGate
        return ApprovalGate(self.conn, self.session_id)

    def planner(self):
        from .planner import ExperimentPlanner
        return ExperimentPlanner()

    # --- checkpoint state ---------------------------------------------------

    def _checkpoint_state(self) -> ResearchCheckpointState:
        row = self._row()
        refs = json.loads(row["working_refs"] or "{}")
        return ResearchCheckpointState(
            substate=row["substate"],
            return_substate=row["return_substate"],
            active_strategy_ref=row["active_strategy_ref"],
            open_hypotheses=refs.get("open_hypotheses", []),
            pending_experiments=refs.get("pending_experiments", []),
            idempotency_refs=refs.get("idempotency_refs", []),
            validation_state=refs.get("validation_state", {}),
            authorization_source=row["authorization_source"],
            scope_version=row["scope_version"],
            policy_version=row["policy_version"],
            budget_ref=refs.get("budget_ref"),
            memory_version=row["memory_version"],
            strategy_version=row["strategy_version"],
            next_action=row["next_action"],
        )

    def checkpoint(self, reason: str = "research") -> Checkpoint:
        payload = {"next_actions": self._checkpoint_state().to_dict()}
        return self.machine.checkpoints.save(self.session_id, payload, reason=reason)

    def pause(self, actor: Actor = Actor.HUMAN) -> None:
        """Operational pause via Phase 1, snapshotting research state with it."""
        payload = self._checkpoint_state().to_dict()
        self.machine.pause(actor=actor, next_actions=payload)

    # --- recovery -----------------------------------------------------------

    def _versions_match(self, cp_state: ResearchCheckpointState, auth: AuthorizationContext) -> bool:
        return (
            cp_state.scope_version == auth.scope_version
            and cp_state.policy_version == auth.policy_version
            and cp_state.authorization_source == auth.authorization_source
        )

    def recover(self, current_auth: AuthorizationContext) -> RecoveryReport:
        """Safe recovery. Lands operational state in PAUSED (via Phase 1), then
        restores the research substate ONLY if authorization still matches;
        otherwise marks it BLOCKED + stale (spec 3b/3,6,7,9)."""
        def version_hook(cp: Checkpoint) -> bool:
            rp = cp.payload.get("next_actions") or {}
            state = ResearchCheckpointState.from_dict(rp) if rp else None
            return bool(state and self._versions_match(state, current_auth))

        # 1) Phase-1 recovery. Corrupted -> safe BLOCKED, never auto-continue.
        try:
            self.machine.recover(hooks=[version_hook])
        except CheckpointCorruption:
            self.block(reason="checkpoint_corrupted")
            self._set(stale=1)
            self.audit.record(Actor.SYSTEM, "research.recover.corrupted", self.session_id, {})
            return RecoveryReport(self.machine.state.value, ResearchSubstate.BLOCKED,
                                  stale=True, corrupted=True, restored=False)

        # 2) Read the validated checkpoint's research state.
        cp = self.machine.checkpoints.latest_valid(self.session_id)
        rp = cp.payload.get("next_actions") or {}
        cp_state = ResearchCheckpointState.from_dict(rp) if rp else None

        if cp_state is None or "substate" not in rp:
            self.block(reason="no_research_state_in_checkpoint")
            self.audit.record(Actor.SYSTEM, "research.recover.no_state", self.session_id, {})
            return RecoveryReport(self.machine.state.value, ResearchSubstate.BLOCKED,
                                  stale=False, corrupted=False, restored=False)

        # 3) Stale authorization -> never trusted; BLOCKED + flagged.
        if not self._versions_match(cp_state, current_auth):
            self._set(substate=ResearchSubstate.BLOCKED.value,
                      return_substate=cp_state.substate, stale=1)
            self.audit.record(Actor.SYSTEM, "research.recover.stale", self.session_id,
                              {"checkpoint_scope_version": cp_state.scope_version,
                               "current_scope_version": current_auth.scope_version,
                               "checkpoint_policy_version": cp_state.policy_version,
                               "current_policy_version": current_auth.policy_version})
            return RecoveryReport(self.machine.state.value, ResearchSubstate.BLOCKED,
                                  stale=True, corrupted=False, restored=False,
                                  next_action=cp_state.next_action)

        # 4) Fresh authorization -> restore substate (operational stays PAUSED;
        #    no research advance happens until an explicit human resume).
        self._set(substate=cp_state.substate, return_substate=cp_state.return_substate,
                  next_action=cp_state.next_action, stale=0)
        self.audit.record(Actor.SYSTEM, "research.recover.restored", self.session_id,
                          {"substate": cp_state.substate})
        return RecoveryReport(self.machine.state.value, ResearchSubstate(cp_state.substate),
                              stale=False, corrupted=False, restored=True,
                              next_action=cp_state.next_action)
