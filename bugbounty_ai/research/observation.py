"""Observation model + durable store (Phase 3e).

An Observation is the deterministic record of what an already-gated, already-
executed Experiment produced. It is built ONLY from a real Experiment plus the
executor's SimulatedResult (spec 3e/21) -- never from model opinion, never from
model_confidence (there is no such field here, and none is accepted anywhere in
this module). If any security gate failed, the executor is never called
(research/runner.py), so no Observation can exist for that run.

Observation ids are deterministic (uuid5 over session/experiment/idempotency
key), so re-processing the same experiment result is idempotent: the same row
is produced, never a duplicate.
"""
from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass

from ..core.actors import utc_now_iso
from ..core.redaction import redact
from .executor import SimulatedResult
from .experiment import Experiment, ExperimentStatus, ExperimentStore
from .graph import EdgeKind, NodeKind, ResearchGraph

_NS = uuid.UUID("1a2b3c4d-5e6f-4708-9a0b-1c2d3e4f5061")


class ObservationLinkageError(ValueError):
    """Raised when a SimulatedResult does not belong to the given Experiment, or
    when a (session_id, idempotency_key) pair is already bound to a different
    experiment_id than the one supplied (idempotency-key collision)."""


class ObservationPersistenceError(RuntimeError):
    """Raised if, after an insert attempt, no row can be found for the target
    (session_id, idempotency_key) at all. Should be unreachable in practice;
    guards against silently returning nothing instead of failing loudly."""


@dataclass(frozen=True)
class Observation:
    observation_id: str
    session_id: str
    experiment_id: str
    hypothesis_id: str | None
    target_ref: str | None
    action_type: str
    outcome: str
    detail: str
    result_ref: str
    idempotency_key: str
    created_at: str


def observation_id_for(session_id: str, experiment_id: str, idempotency_key: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{experiment_id}|{idempotency_key}"))


class ObservationStore:
    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id

    # --- creation -------------------------------------------------------

    def create_from_result(self, experiment: Experiment, result: SimulatedResult) -> Observation:
        """The ONLY way to create an Observation: from a PERSISTED Experiment
        that has actually entered execution, plus the executor's own result.

        The caller-supplied Experiment is not trusted as provenance -- an
        in-memory object proves nothing. The authoritative row is re-read from
        the experiments table (session-scoped) and must be in EXECUTING, the
        state the runner is in when it produces a result.

        EXECUTING is not merely a shape in ALLOWED_X: entering it consumes a
        single-use gate clearance that ExperimentRunner grants only after every
        gate passed (see ExperimentStore.grant_gate_clearance). That is what
        makes this check meaningful -- on its own, the state machine would
        happily allow GATE_CHECKING -> EXECUTING to be walked by hand for a
        gate-rejected experiment (spec 3e/21).

        Every check runs BEFORE any INSERT or graph write, so a rejected call
        leaves no trace.
        """
        if experiment.session_id != self._sid:
            raise ObservationLinkageError("experiment does not belong to this session")

        # Authoritative, session-scoped re-read: another session's experiment
        # (or a fabricated one) resolves to None here.
        stored = ExperimentStore(self._conn, self._sid).get(experiment.experiment_id)
        if stored is None:
            raise ObservationLinkageError(
                f"experiment_id={experiment.experiment_id!r} is not persisted in session "
                f"{self._sid!r}; observations require a real, stored experiment"
            )
        if stored.status is not ExperimentStatus.EXECUTING:
            raise ObservationLinkageError(
                f"experiment_id={stored.experiment_id!r} is {stored.status.value}, not "
                f"{ExperimentStatus.EXECUTING.value}; only an experiment that cleared the "
                "gate pipeline and entered execution may produce an observation"
            )
        if result.experiment_id != stored.experiment_id:
            raise ObservationLinkageError(
                "SimulatedResult.experiment_id does not match the stored Experiment"
            )
        experiment = stored

        obs_id = observation_id_for(self._sid, experiment.experiment_id, experiment.idempotency_key)
        safe_detail = redact({"d": result.detail})["d"]
        now = utc_now_iso()
        self._conn.execute(
            """INSERT OR IGNORE INTO observations
               (observation_id, session_id, experiment_id, hypothesis_id, target_ref,
                action_type, outcome, detail, result_ref, idempotency_key, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (obs_id, self._sid, experiment.experiment_id, experiment.hypothesis_id,
             experiment.target_ref, experiment.action_type, result.outcome, safe_detail,
             result.observation_key, experiment.idempotency_key, now),
        )
        self._conn.commit()

        # INSERT OR IGNORE either created this exact row or was silently
        # dropped because a row for this (session_id, idempotency_key) already
        # exists (UNIQUE constraint). Re-read by that key -- never by obs_id --
        # so a genuine collision is detected explicitly instead of surfacing
        # as a missing row.
        existing = self.by_idempotency_key(experiment.idempotency_key)
        if existing is None:
            raise ObservationPersistenceError(
                f"observation for idempotency_key={experiment.idempotency_key!r} "
                "could not be created or found after insert"
            )
        if existing.experiment_id != experiment.experiment_id:
            raise ObservationLinkageError(
                f"idempotency_key {experiment.idempotency_key!r} is already bound to "
                f"experiment_id={existing.experiment_id!r}, not {experiment.experiment_id!r}"
            )
        self._link_graph(experiment, existing)
        return existing

    def _link_graph(self, experiment: Experiment, obs: Observation) -> None:
        """Idempotent linkage into the existing Research Graph (spec 3c/3e):
        OBSERVATION -DERIVED_FROM-> EXPERIMENT. No graph schema change."""
        graph = ResearchGraph(self._conn, self._sid)
        exp_node = graph.add_node(NodeKind.EXPERIMENT, experiment.experiment_id,
                                   scope_ref=experiment.scope_ref)
        obs_node = graph.add_node(NodeKind.OBSERVATION, obs.observation_id,
                                   scope_ref=experiment.scope_ref,
                                   attrs={"outcome": obs.outcome})
        graph.add_edge(obs_node, EdgeKind.DERIVED_FROM, exp_node)

    # --- reads ------------------------------------------------------------

    def get(self, observation_id: str) -> Observation | None:
        row = self._conn.execute(
            "SELECT * FROM observations WHERE observation_id=? AND session_id=?",
            (observation_id, self._sid),
        ).fetchone()
        return self._from_row(row)

    def by_experiment(self, experiment_id: str) -> list[Observation]:
        rows = self._conn.execute(
            "SELECT * FROM observations WHERE session_id=? AND experiment_id=? "
            "ORDER BY created_at ASC",
            (self._sid, experiment_id),
        ).fetchall()
        return [self._from_row(r) for r in rows]  # type: ignore[misc]

    def by_idempotency_key(self, idempotency_key: str) -> Observation | None:
        row = self._conn.execute(
            "SELECT * FROM observations WHERE session_id=? AND idempotency_key=?",
            (self._sid, idempotency_key),
        ).fetchone()
        return self._from_row(row)

    def all(self) -> list[Observation]:
        rows = self._conn.execute(
            "SELECT * FROM observations WHERE session_id=? ORDER BY created_at ASC",
            (self._sid,),
        ).fetchall()
        return [self._from_row(r) for r in rows]  # type: ignore[misc]

    @staticmethod
    def _from_row(row: sqlite3.Row | None) -> Observation | None:
        if row is None:
            return None
        return Observation(
            observation_id=row["observation_id"], session_id=row["session_id"],
            experiment_id=row["experiment_id"], hypothesis_id=row["hypothesis_id"],
            target_ref=row["target_ref"], action_type=row["action_type"],
            outcome=row["outcome"], detail=row["detail"], result_ref=row["result_ref"],
            idempotency_key=row["idempotency_key"], created_at=row["created_at"],
        )
