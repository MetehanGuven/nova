"""Evidence model + durable store (Phase 3e, second sub-step).

Logical chain:

    ExperimentResult -> Observation -> Evidence

Evidence is built ONLY from an already-persisted Observation (research/
observation.py) -- never from model opinion. There is no model_confidence
field anywhere in this module, and Evidence Quality (evaluate_quality) reads
only Observation structure: it never consults a Hypothesis's
model_confidence or any LLM output.

Evidence alone never confirms a Finding: this module does not import or
mutate research/finding.py. The existing FindingGate, its independent-
reproduction requirement, and HUMAN_VALIDATED semantics are untouched (spec
3e: "existing FindingGate remains authoritative").

Integrity is tamper-evident, mirroring persistence/audit.py's hash-chain and
research/finding.py's fingerprint: integrity_hash is a SHA-256 over the
canonical (sort_keys, no whitespace) JSON of every other persisted field.
verify_integrity() recomputes that hash from an Evidence's current field
values; if a stored field is later changed, verification fails and the
Evidence must be treated as EvidenceQuality.INVALID regardless of the
quality value that was originally computed (see effective_quality()).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from enum import Enum

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact
from ..persistence.audit import AuditLog
from .executor import LabSimulatedExecutor
from .experiment import Experiment
from .graph import EdgeKind, NodeKind, ResearchGraph
from .observation import Observation, ObservationStore

_NS = uuid.UUID("6d5e4f3a-2b1c-4d0e-9f8a-7b6c5d4e3f21")


class EvidenceQuality(str, Enum):
    INVALID = "INVALID"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class EvidenceLinkageError(ValueError):
    """Raised when the given Observation/Experiment does not support the
    Evidence being created: wrong session, mismatched experiment_id, or an
    idempotency_key already bound to a different observation_id."""


class EvidencePersistenceError(RuntimeError):
    """Raised if, after an insert attempt, no row can be found for the target
    (session_id, idempotency_key) at all. Should be unreachable in practice;
    guards against silently returning nothing instead of failing loudly."""


def evidence_id_for(session_id: str, observation_id: str, idempotency_key: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{observation_id}|{idempotency_key}"))


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_integrity_hash(basis: dict) -> str:
    """Deterministic SHA-256 over the canonical JSON of `basis`."""
    return hashlib.sha256(_canonical(basis).encode("utf-8")).hexdigest()


# Recognized observation outcomes. These are ALLOW-lists, not deny-lists: an outcome
# outside both sets is an unrecognised/ambiguous state and fails closed rather
# than being promoted to MEDIUM/HIGH (CLAUDE.md 36, 47.3).
DIFFERENTIAL_OUTCOMES = frozenset({"access_differs"})
# A denial records a response; by itself it shows no access difference.
NON_DIFFERENTIAL_OUTCOMES = frozenset({"no_difference", "unknown", "access_denied"})
NON_SECURITY_HTTP_OUTCOMES = frozenset({"response_received"})


def evaluate_quality(observation: Observation) -> tuple[EvidenceQuality, list[str]]:
    """Deterministic Evidence Quality from Observation structure alone.

    Never reads model_confidence: Observation carries no such field, and no
    Hypothesis is consulted here. Criteria:

    - missing core linkage (no target/result/action) -> INVALID
    - outcome outside the executor's known vocabulary -> INVALID (fail closed)
    - HTTP response without comparative access evidence -> LOW
    - known non-differential outcome (no_difference/unknown/access_denied) -> LOW
    - differential outcome, no hypothesis link -> MEDIUM
    - differential outcome, linked to a hypothesis -> HIGH
    """
    reasons: list[str] = []
    if not observation.result_ref or not observation.target_ref or not observation.action_type:
        reasons.append("missing_core_linkage")
        return EvidenceQuality.INVALID, reasons

    if observation.outcome in DIFFERENTIAL_OUTCOMES:
        has_differential = True
    elif observation.outcome in NON_DIFFERENTIAL_OUTCOMES | NON_SECURITY_HTTP_OUTCOMES:
        has_differential = False
    else:
        # Unknown vocabulary: never inferred as differential.
        reasons.append("unrecognized_outcome")
        return EvidenceQuality.INVALID, reasons

    has_hypothesis = observation.hypothesis_id is not None

    if not has_differential:
        reasons.append("no_differential_outcome")
        return EvidenceQuality.LOW, reasons

    reasons.append("differential_outcome")
    if has_hypothesis:
        reasons.append("linked_to_hypothesis")
        return EvidenceQuality.HIGH, reasons

    reasons.append("no_hypothesis_link")
    return EvidenceQuality.MEDIUM, reasons


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    session_id: str
    experiment_id: str
    observation_id: str
    evidence_type: str
    quality: EvidenceQuality
    quality_reasons: list[str]
    reproducibility: dict
    integrity_hash: str
    idempotency_key: str
    created_at: str


def _integrity_basis(
    *, evidence_id: str, session_id: str, experiment_id: str, observation_id: str,
    evidence_type: str, quality: str, quality_reasons: list[str], reproducibility: dict,
    idempotency_key: str, created_at: str,
) -> dict:
    return {
        "evidence_id": evidence_id, "session_id": session_id,
        "experiment_id": experiment_id, "observation_id": observation_id,
        "evidence_type": evidence_type, "quality": quality,
        "quality_reasons": quality_reasons, "reproducibility": reproducibility,
        "idempotency_key": idempotency_key, "created_at": created_at,
    }


def verify_integrity(evidence: Evidence) -> bool:
    """Recompute the hash from the Evidence's current fields and compare.
    False means the row was tampered with after creation."""
    expected = compute_integrity_hash(_integrity_basis(
        evidence_id=evidence.evidence_id, session_id=evidence.session_id,
        experiment_id=evidence.experiment_id, observation_id=evidence.observation_id,
        evidence_type=evidence.evidence_type, quality=evidence.quality.value,
        quality_reasons=evidence.quality_reasons, reproducibility=evidence.reproducibility,
        idempotency_key=evidence.idempotency_key, created_at=evidence.created_at,
    ))
    return expected == evidence.integrity_hash


def effective_quality(evidence: Evidence) -> EvidenceQuality:
    """The quality that must actually be trusted: INVALID if tampered,
    otherwise the deterministically computed quality."""
    if not verify_integrity(evidence):
        return EvidenceQuality.INVALID
    return evidence.quality


class EvidenceStore:
    def __init__(self, conn: sqlite3.Connection, session_id: str,
                 audit: AuditLog | None = None) -> None:
        self._conn = conn
        self._sid = session_id
        # Audit is an architectural invariant, not an opt-in: a store built
        # without one still audits, via the same hash-chained AuditLog on the
        # same connection. Passing an explicit instance stays supported.
        self._audit = audit if audit is not None else AuditLog(conn)

    # --- creation -----------------------------------------------------------

    def create_from_observation(
        self,
        observation: Observation,
        *,
        evidence_type: str = "experiment_observation",
        experiment: Experiment | None = None,
    ) -> Evidence:
        """The ONLY way to create Evidence: from a real, session-matched,
        PERSISTED Observation. `experiment` is optional and, if given, only
        enriches reproducibility metadata with its (redacted) parameters -- it
        must match the Observation's own experiment_id."""
        if observation.session_id != self._sid:
            raise EvidenceLinkageError("observation does not belong to this session")

        # Do NOT trust the caller-supplied object. Re-read the authoritative
        # row from the observations table (already scoped to this session) and
        # use it as the source of truth. A structurally valid but never-
        # persisted Observation -- e.g. one fabricated for an experiment whose
        # security gates BLOCKED it -- must not be able to produce Evidence
        # (spec 3e: evidence only from a real ExperimentResult -> Observation).
        stored = ObservationStore(self._conn, self._sid).get(observation.observation_id)
        if stored is None:
            raise EvidenceLinkageError(
                f"observation_id={observation.observation_id!r} is not persisted in this "
                "session; evidence can only be derived from a stored Observation"
            )
        observation = stored

        if experiment is not None:
            if experiment.session_id != self._sid:
                raise EvidenceLinkageError("experiment does not belong to this session")
            if experiment.experiment_id != observation.experiment_id:
                raise EvidenceLinkageError(
                    "experiment.experiment_id does not match observation.experiment_id"
                )

        repro = {
            "action_type": observation.action_type,
            "target_ref": observation.target_ref,
            "result_ref": observation.result_ref,
            "executor": LabSimulatedExecutor.__name__,
            "idempotency_key": observation.idempotency_key,
        }
        if experiment is not None:
            repro["parameters"] = experiment.parameters
        reproducibility = redact(repro)

        quality, reasons = evaluate_quality(observation)

        eid = evidence_id_for(self._sid, observation.observation_id, observation.idempotency_key)
        now = utc_now_iso()
        basis = _integrity_basis(
            evidence_id=eid, session_id=self._sid, experiment_id=observation.experiment_id,
            observation_id=observation.observation_id, evidence_type=evidence_type,
            quality=quality.value, quality_reasons=reasons, reproducibility=reproducibility,
            idempotency_key=observation.idempotency_key, created_at=now,
        )
        integrity_hash = compute_integrity_hash(basis)

        cur = self._conn.execute(
            """INSERT OR IGNORE INTO evidence
               (evidence_id, session_id, experiment_id, observation_id, evidence_type,
                quality, quality_reasons, reproducibility, integrity_hash,
                idempotency_key, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (eid, self._sid, observation.experiment_id, observation.observation_id,
             evidence_type, quality.value, json.dumps(reasons), json.dumps(reproducibility),
             integrity_hash, observation.idempotency_key, now),
        )
        self._conn.commit()
        newly_inserted = cur.rowcount == 1

        # Re-read by idempotency_key (not by eid): detects a genuine
        # collision explicitly instead of a silently missing/wrong row.
        existing = self.by_idempotency_key(observation.idempotency_key)
        if existing is None:
            raise EvidencePersistenceError(
                f"evidence for idempotency_key={observation.idempotency_key!r} "
                "could not be created or found after insert"
            )
        if existing.observation_id != observation.observation_id:
            raise EvidenceLinkageError(
                f"idempotency_key {observation.idempotency_key!r} is already bound to "
                f"observation_id={existing.observation_id!r}, not {observation.observation_id!r}"
            )
        # evidence_type is deliberately NOT part of evidence_id_for: the table's
        # UNIQUE (session_id, idempotency_key) already allows only one evidence
        # row per observation, so a differing type cannot be stored alongside.
        # Fail loudly instead of silently returning a row of the wrong type.
        if existing.evidence_type != evidence_type:
            raise EvidenceLinkageError(
                f"observation {observation.observation_id!r} already has evidence of type "
                f"{existing.evidence_type!r}; refusing to return it as {evidence_type!r}"
            )

        self._link_graph(observation, existing)
        if newly_inserted:
            self._audit.record(Actor.SYSTEM, "evidence.created", self._sid,
                               {"evidence_id": existing.evidence_id,
                                "observation_id": observation.observation_id,
                                "quality": existing.quality.value})
        return existing

    def _link_graph(self, observation: Observation, evidence: Evidence) -> None:
        """Idempotent linkage into the existing Research Graph:
        EVIDENCE -DERIVED_FROM-> OBSERVATION. No graph schema change."""
        graph = ResearchGraph(self._conn, self._sid)
        obs_node = graph.add_node(NodeKind.OBSERVATION, observation.observation_id)
        ev_node = graph.add_node(NodeKind.EVIDENCE, evidence.evidence_id,
                                  attrs={"quality": evidence.quality.value})
        graph.add_edge(ev_node, EdgeKind.DERIVED_FROM, obs_node)

    # --- reads ----------------------------------------------------------------

    def get(self, evidence_id: str) -> Evidence | None:
        row = self._conn.execute(
            "SELECT * FROM evidence WHERE evidence_id=? AND session_id=?",
            (evidence_id, self._sid),
        ).fetchone()
        return self._from_row(row)

    def by_observation(self, observation_id: str) -> list[Evidence]:
        rows = self._conn.execute(
            "SELECT * FROM evidence WHERE session_id=? AND observation_id=? "
            "ORDER BY created_at ASC",
            (self._sid, observation_id),
        ).fetchall()
        return [self._from_row(r) for r in rows]  # type: ignore[misc]

    def by_idempotency_key(self, idempotency_key: str) -> Evidence | None:
        row = self._conn.execute(
            "SELECT * FROM evidence WHERE session_id=? AND idempotency_key=?",
            (self._sid, idempotency_key),
        ).fetchone()
        return self._from_row(row)

    def all(self) -> list[Evidence]:
        rows = self._conn.execute(
            "SELECT * FROM evidence WHERE session_id=? ORDER BY created_at ASC",
            (self._sid,),
        ).fetchall()
        return [self._from_row(r) for r in rows]  # type: ignore[misc]

    @staticmethod
    def _from_row(row: sqlite3.Row | None) -> Evidence | None:
        if row is None:
            return None
        return Evidence(
            evidence_id=row["evidence_id"], session_id=row["session_id"],
            experiment_id=row["experiment_id"], observation_id=row["observation_id"],
            evidence_type=row["evidence_type"], quality=EvidenceQuality(row["quality"]),
            quality_reasons=json.loads(row["quality_reasons"] or "[]"),
            reproducibility=json.loads(row["reproducibility"] or "{}"),
            integrity_hash=row["integrity_hash"], idempotency_key=row["idempotency_key"],
            created_at=row["created_at"],
        )
