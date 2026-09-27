"""Deterministic analysis / critic (Phase 3f / F1).

Closes the research loop: a persisted Observation, backed by integrity-valid
Evidence, feeds back onto the Hypothesis it was produced for.

    Experiment -> Observation -> Evidence -> [critic] -> Hypothesis status
                                                      -> SUPPORTS / CONTRADICTS
                                                         / DISPROVES edge

Everything here is deterministic and derived from PERSISTED state only. There
is no LLM, no model provider, and model_confidence is never read: the critic
does not import it, and a hypothesis's stored confidence has no effect on any
decision below.

Deliberate boundaries:

* A supporting result is NOT a confirmed vulnerability. The critic never
  touches FindingGate, never sets independent_reproduction, and never produces
  HUMAN_VALIDATED. It only moves research state.
* Competing hypotheses are NOT adjusted. Each hypothesis is judged solely on
  the evidence produced for it; there is no "one won, reject the rest" rule.
* An unrecognised outcome changes nothing at all (fail closed).
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.actors import Actor
from ..persistence.audit import AuditLog
from .evidence import EvidenceQuality, EvidenceStore, effective_quality, verify_integrity
from .graph import EdgeKind, NodeKind, ResearchGraph
from .hypothesis import _ALLOWED_H, HypothesisStatus, HypothesisStore
from .observation import ObservationStore

# Executor outcome vocabulary (research/executor.py) mapped to a research
# meaning. An ALLOW-list: anything outside it is unrecognised and inconclusive,
# never optimistically treated as support.
SUPPORTING_OUTCOMES = frozenset({"access_differs"})
CONTRADICTING_OUTCOMES = frozenset({"no_difference"})
INCONCLUSIVE_OUTCOMES = frozenset({"unknown"})

# A single contradiction weakens a hypothesis; a second, independent one
# disproves it. Both are counted from durable CONTRADICTS edges, so
# re-processing the same evidence cannot inflate the count.
_DISPROOF_THRESHOLD = 2


class CriticLinkageError(ValueError):
    """The observation / evidence / hypothesis triple does not hold up: a
    missing or cross-session record, a mismatched link, or evidence that fails
    integrity or quality validation."""


@dataclass(frozen=True)
class CriticAssessment:
    hypothesis_id: str
    observation_id: str
    evidence_id: str
    outcome: str
    edge_kind: str | None          # None when inconclusive
    status_before: HypothesisStatus
    status_after: HypothesisStatus
    changed: bool                  # False on a replay or an inconclusive result


def _route(current: HypothesisStatus, target: HypothesisStatus) -> list[HypothesisStatus] | None:
    """Shortest legal path in the EXISTING hypothesis state machine.

    PROPOSED cannot jump straight to SUPPORTED, and WEAKENED cannot jump back
    to SUPPORTED, so both route through INVESTIGATING. Returns None when the
    target is unreachable (e.g. from terminal REJECTED) -- the caller then
    leaves the status alone rather than forcing it.
    """
    if current is target:
        return []
    if target in _ALLOWED_H.get(current, set()):
        return [target]
    via = HypothesisStatus.INVESTIGATING
    if via in _ALLOWED_H.get(current, set()) and target in _ALLOWED_H.get(via, set()):
        return [via, target]
    return None


class ResearchCritic:
    """Turns validated evidence into research-state feedback for one session."""

    def __init__(self, conn, session_id: str, audit: AuditLog | None = None) -> None:
        self._conn = conn
        self._sid = session_id
        self._graph = ResearchGraph(conn, session_id)
        self._hypotheses = HypothesisStore(conn, session_id)
        self._observations = ObservationStore(conn, session_id)
        self._evidence = EvidenceStore(conn, session_id)
        # Audit is an invariant, not opt-in (same rule as EvidenceStore).
        self._audit = audit if audit is not None else AuditLog(conn)

    # --- input resolution ---------------------------------------------------

    def _resolve(self, observation_id: str, evidence_id: str):
        """Re-read everything from durable, session-scoped state.

        Caller-supplied objects are never trusted: a fabricated Observation or
        Hypothesis proves nothing, and another session's records resolve to
        None here.
        """
        observation = self._observations.get(observation_id)
        if observation is None:
            raise CriticLinkageError(
                f"observation_id={observation_id!r} is not persisted in session {self._sid!r}")

        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            raise CriticLinkageError(
                f"evidence_id={evidence_id!r} is not persisted in session {self._sid!r}")
        if evidence.observation_id != observation.observation_id:
            raise CriticLinkageError("evidence does not derive from the given observation")
        if not verify_integrity(evidence):
            raise CriticLinkageError(
                f"evidence_id={evidence_id!r} failed integrity verification (tampered)")
        if effective_quality(evidence) is EvidenceQuality.INVALID:
            raise CriticLinkageError(
                f"evidence_id={evidence_id!r} has INVALID quality and cannot drive research state")

        if observation.hypothesis_id is None:
            raise CriticLinkageError("observation is not linked to a hypothesis")
        hypothesis = self._hypotheses.get(observation.hypothesis_id)
        if hypothesis is None:
            raise CriticLinkageError(
                f"hypothesis_id={observation.hypothesis_id!r} is not persisted in "
                f"session {self._sid!r}")
        return observation, evidence, hypothesis

    # --- assessment ---------------------------------------------------------

    def assess(self, observation_id: str, evidence_id: str) -> CriticAssessment:
        observation, evidence, hypothesis = self._resolve(observation_id, evidence_id)
        before = hypothesis.status

        if observation.outcome in SUPPORTING_OUTCOMES:
            edge, target = EdgeKind.SUPPORTS, HypothesisStatus.SUPPORTED
        elif observation.outcome in CONTRADICTING_OUTCOMES:
            edge, target = EdgeKind.CONTRADICTS, HypothesisStatus.WEAKENED
        else:
            # Unrecognised or explicitly inconclusive: record nothing, change
            # nothing. An unknown result is never read as support.
            return CriticAssessment(
                hypothesis_id=hypothesis.hypothesis_id, observation_id=observation_id,
                evidence_id=evidence_id, outcome=observation.outcome, edge_kind=None,
                status_before=before, status_after=before, changed=False)

        h_node = self._graph.add_node(NodeKind.HYPOTHESIS, hypothesis.hypothesis_id)
        e_node = self._graph.add_node(NodeKind.EVIDENCE, evidence.evidence_id)
        # Idempotent (uuid5 + INSERT OR IGNORE): the same evidence re-assessed
        # adds no second edge and cannot inflate the contradiction count.
        self._graph.add_edge(e_node, edge, h_node)
        self._link_experiment(hypothesis.hypothesis_id, observation.experiment_id, h_node)

        if edge is EdgeKind.CONTRADICTS:
            distinct = len(self._graph.neighbors(
                h_node, EdgeKind.CONTRADICTS, direction="in"))
            if distinct >= _DISPROOF_THRESHOLD:
                self._graph.add_edge(e_node, EdgeKind.DISPROVES, h_node)
                target = HypothesisStatus.REJECTED

        after = self._apply_status(hypothesis.hypothesis_id, before, target)
        changed = after is not before
        if changed:
            self._audit.record(
                Actor.SYSTEM, "research.critic.assessed", self._sid,
                {"hypothesis_id": hypothesis.hypothesis_id,
                 "observation_id": observation_id, "evidence_id": evidence_id,
                 "outcome": observation.outcome, "edge": edge.value,
                 "status_from": before.value, "status_to": after.value})
        return CriticAssessment(
            hypothesis_id=hypothesis.hypothesis_id, observation_id=observation_id,
            evidence_id=evidence_id, outcome=observation.outcome, edge_kind=edge.value,
            status_before=before, status_after=after, changed=changed)

    def _link_experiment(self, hypothesis_id: str, experiment_id: str, h_node: str) -> None:
        """HYPOTHESIS -TESTED_BY-> EXPERIMENT, so the chain stays traversable.
        Idempotent; the experiment node was created by the observation layer."""
        x_node = self._graph.add_node(NodeKind.EXPERIMENT, experiment_id)
        self._graph.add_edge(h_node, EdgeKind.TESTED_BY, x_node)

    def _apply_status(self, hypothesis_id: str, current: HypothesisStatus,
                      target: HypothesisStatus) -> HypothesisStatus:
        """Walk the existing state machine, or leave the status untouched."""
        route = _route(current, target)
        if not route:                       # already there, or unreachable
            return current
        status = current
        for step in route:
            status = self._hypotheses.set_status(hypothesis_id, step)
        return status
