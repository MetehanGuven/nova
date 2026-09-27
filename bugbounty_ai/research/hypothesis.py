"""Hypothesis model + engine (spec sections 20, 21; Phase 3c).

A hypothesis is a structured record. The engine can generate COMPETING candidate
hypotheses deterministically (no LLM this phase): one per plausible vulnerability
class for a given behavior, cross-linked as competitors so the system never locks
onto a single explanation (spec section 21; 3c/12).

model_confidence is stored when available but is NEVER evidence or truth
(3c/10): it is only a prioritization signal. It plays no part in confirming a
finding.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from enum import Enum

from ..core.actors import utc_now_iso
from ..core.redaction import redact

_NS = uuid.UUID("9f2c1a7b-5e64-4d2a-8b19-0c7d3e2f6a41")


class HypothesisStatus(str, Enum):
    PROPOSED = "PROPOSED"
    INVESTIGATING = "INVESTIGATING"
    SUPPORTED = "SUPPORTED"
    WEAKENED = "WEAKENED"
    REJECTED = "REJECTED"


_ALLOWED_H: dict[HypothesisStatus, set[HypothesisStatus]] = {
    HypothesisStatus.PROPOSED: {HypothesisStatus.INVESTIGATING, HypothesisStatus.REJECTED},
    HypothesisStatus.INVESTIGATING: {
        HypothesisStatus.SUPPORTED, HypothesisStatus.WEAKENED, HypothesisStatus.REJECTED},
    HypothesisStatus.SUPPORTED: {HypothesisStatus.WEAKENED, HypothesisStatus.REJECTED},
    HypothesisStatus.WEAKENED: {HypothesisStatus.INVESTIGATING, HypothesisStatus.REJECTED},
    HypothesisStatus.REJECTED: set(),
}


class InvalidHypothesisTransition(RuntimeError):
    pass


@dataclass
class Hypothesis:
    hypothesis_id: str
    session_id: str
    vuln_class: str
    statement: str
    target_ref: str | None = None
    reason: str | None = None
    expected_behavior: str | None = None
    unexpected_behavior: str | None = None
    supporting_refs: list[str] = field(default_factory=list)
    competing_refs: list[str] = field(default_factory=list)
    alternative_explanations: list[str] = field(default_factory=list)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    priority: int = 0
    risk: str | None = None
    model_confidence: float | None = None  # NEVER evidence (3c/10)
    parent_ref: str | None = None


def hypothesis_id_for(session_id: str, target_ref: str | None, vuln_class: str, statement: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{target_ref or '-'}|{vuln_class}|{statement}"))


class HypothesisStore:
    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id

    def create(self, h: Hypothesis) -> str:
        now = utc_now_iso()
        self._conn.execute(
            """INSERT OR IGNORE INTO hypotheses
               (hypothesis_id, session_id, target_ref, vuln_class, statement, reason,
                expected_behavior, unexpected_behavior, supporting_refs, competing_refs,
                alternative_explanations, status, priority, risk, model_confidence,
                parent_ref, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (h.hypothesis_id, self._sid, h.target_ref, h.vuln_class,
             redact({"s": h.statement})["s"], h.reason, h.expected_behavior,
             h.unexpected_behavior, json.dumps(h.supporting_refs),
             json.dumps(h.competing_refs), json.dumps(h.alternative_explanations),
             h.status.value, h.priority, h.risk, h.model_confidence, h.parent_ref, now, now),
        )
        self._conn.commit()
        return h.hypothesis_id

    def get(self, hypothesis_id: str) -> Hypothesis | None:
        row = self._conn.execute(
            "SELECT * FROM hypotheses WHERE hypothesis_id=? AND session_id=?",
            (hypothesis_id, self._sid),
        ).fetchone()
        if row is None:
            return None
        return Hypothesis(
            hypothesis_id=row["hypothesis_id"], session_id=row["session_id"],
            target_ref=row["target_ref"], vuln_class=row["vuln_class"],
            statement=row["statement"], reason=row["reason"],
            expected_behavior=row["expected_behavior"],
            unexpected_behavior=row["unexpected_behavior"],
            supporting_refs=json.loads(row["supporting_refs"] or "[]"),
            competing_refs=json.loads(row["competing_refs"] or "[]"),
            alternative_explanations=json.loads(row["alternative_explanations"] or "[]"),
            status=HypothesisStatus(row["status"]), priority=row["priority"],
            risk=row["risk"], model_confidence=row["model_confidence"],
            parent_ref=row["parent_ref"],
        )

    def all(self) -> list[Hypothesis]:
        rows = self._conn.execute(
            "SELECT hypothesis_id FROM hypotheses WHERE session_id=? ORDER BY created_at ASC",
            (self._sid,),
        ).fetchall()
        return [self.get(r["hypothesis_id"]) for r in rows]  # type: ignore[misc]

    def set_status(self, hypothesis_id: str, dst: HypothesisStatus) -> HypothesisStatus:
        cur = self.get(hypothesis_id)
        if cur is None:
            raise KeyError(hypothesis_id)
        if dst not in _ALLOWED_H.get(cur.status, set()):
            raise InvalidHypothesisTransition(f"{cur.status.value} -> {dst.value} not allowed")
        self._conn.execute(
            "UPDATE hypotheses SET status=?, updated_at=? WHERE hypothesis_id=? AND session_id=?",
            (dst.value, utc_now_iso(), hypothesis_id, self._sid),
        )
        self._conn.commit()
        return dst

    def set_competitors(self, hypothesis_id: str, competitor_ids: list[str]) -> None:
        self._conn.execute(
            "UPDATE hypotheses SET competing_refs=?, updated_at=? WHERE hypothesis_id=? AND session_id=?",
            (json.dumps(competitor_ids), utc_now_iso(), hypothesis_id, self._sid),
        )
        self._conn.commit()


class HypothesisEngine:
    """Deterministic competing-hypothesis generator (no LLM, 3c/11,12).

    Given a behavior and a set of candidate vulnerability classes, produce one
    hypothesis per class, all cross-linked as competitors. Same inputs => same
    hypotheses (ids are content-derived).
    """

    def __init__(self, store: HypothesisStore) -> None:
        self._store = store

    def generate_competing(
        self,
        *,
        session_id: str,
        target_ref: str | None,
        behavior: str,
        vuln_classes: list[str],
        priority: int = 0,
        model_confidences: dict[str, float] | None = None,
    ) -> list[Hypothesis]:
        # Deterministic order.
        classes = sorted(set(vuln_classes))
        made: list[Hypothesis] = []
        ids: list[str] = []
        for vc in classes:
            statement = f"{behavior} is explained by {vc}"
            hid = hypothesis_id_for(session_id, target_ref, vc, statement)
            ids.append(hid)
        for vc, hid in zip(classes, ids):
            statement = f"{behavior} is explained by {vc}"
            mc = (model_confidences or {}).get(vc)
            h = Hypothesis(
                hypothesis_id=hid, session_id=session_id, vuln_class=vc,
                statement=statement, target_ref=target_ref, reason=f"observed: {behavior}",
                competing_refs=[x for x in ids if x != hid],
                priority=priority, model_confidence=mc,
            )
            self._store.create(h)
            made.append(h)
        return made
