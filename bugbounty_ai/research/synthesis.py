"""Finding synthesis + novelty / deduplication (Phase 3f / F5).

Turns a validated research chain into a Finding, and refuses to produce the
same logical finding twice.

    Hypothesis -> Experiment -> Observation -> Evidence -> Finding

Synthesis is a CONCLUSION mechanism, not an execution mechanism. It runs no
experiment, invokes no tool, opens no socket, calls no model, and changes no
authorization. It only reads durable state and writes a Finding.

What it deliberately does NOT do:

* It never confirms. A synthesized finding stops at VALIDATING; CONFIRMED
  still needs `independent_reproduction`, which only a HUMAN can assert via
  FindingStore.set_gate (H1/M1). "Hypothesis is SUPPORTED" is not a finding.
* It never produces HUMAN_VALIDATED, and never sets the human_validated flag.
* It never reads model_confidence -- not for eligibility, not for the
  fingerprint.
* It creates findings only through the hardened FindingStore API, so every
  Phase 3e gate still applies; there is no parallel weaker gate here.

Novelty is exact and explainable: a SHA-256 fingerprint over stable identity
fields, compared for equality. No embeddings, no similarity, no LLM judgement,
no probabilistic matching.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..core.actors import Actor
from ..persistence.audit import AuditLog
from .evidence import EvidenceQuality, EvidenceStore, effective_quality, verify_integrity
from .experiment import ExperimentStore
from .finding import (
    Finding,
    FindingGate,
    FindingStatus,
    FindingStore,
    compute_fingerprint,
    finding_id_for,
)
from .graph import EdgeKind, NodeKind, ResearchGraph
from .hypothesis import HypothesisStatus, HypothesisStore
from .observation import ObservationStore

# The lifecycle a synthesized finding is walked through. It stops one step
# below CONFIRMED on purpose: the remaining step is a human judgement.
_SYNTHESIS_PATH = (
    FindingStatus.HYPOTHESIS,
    FindingStatus.POSSIBLE,
    FindingStatus.INVESTIGATING,
    FindingStatus.VALIDATING,
)

# Hypothesis states that may not produce a finding. REJECTED is the only
# terminal state in the existing machine; the state machine is not changed.
INELIGIBLE_HYPOTHESIS_STATUSES = frozenset({HypothesisStatus.REJECTED})

# The data model carries no root-cause taxonomy and no impact classification,
# so compute_fingerprint's five dimensions are filled from what actually
# exists. Stated here rather than hidden in the call site.
FINGERPRINT_BASIS = {
    "root_cause_class": "hypothesis.vuln_class (the model's only causal label)",
    "endpoint_template": "observation.target_ref",
    "parameter": "sorted experiment parameter names, or '-' when there are none",
    "vuln_class": "hypothesis.vuln_class",
    "impact_class": "'-' -- the model has no impact classification to derive from",
}
_ABSENT = "-"


class SynthesisOutcome(str, Enum):
    NEW = "NEW"                # a finding was created
    EXISTING = "EXISTING"      # same fingerprint already present in this session
    INELIGIBLE = "INELIGIBLE"  # the chain does not support a finding


@dataclass(frozen=True)
class SynthesisResult:
    outcome: SynthesisOutcome
    finding_id: str | None = None
    fingerprint: str | None = None
    reasons: tuple[str, ...] = ()


class FindingSynthesizer:
    """Synthesizes findings for one session from persisted state only."""

    def __init__(self, conn, session_id: str, audit: AuditLog | None = None) -> None:
        self._conn = conn
        self._sid = session_id
        self._findings = FindingStore(conn, session_id)
        self._hypotheses = HypothesisStore(conn, session_id)
        self._observations = ObservationStore(conn, session_id)
        self._evidence = EvidenceStore(conn, session_id)
        self._experiments = ExperimentStore(conn, session_id)
        self._graph = ResearchGraph(conn, session_id)
        # Audit is an invariant, not opt-in (same rule as EvidenceStore).
        self._audit = audit if audit is not None else AuditLog(conn)

    # --- novelty ------------------------------------------------------------

    def find_existing_by_fingerprint(self, fingerprint: str) -> Finding | None:
        """Exact, session-scoped lookup. Another session's identical
        fingerprint is invisible here by construction."""
        row = self._conn.execute(
            "SELECT finding_id FROM findings WHERE session_id=? AND fingerprint=?",
            (self._sid, fingerprint),
        ).fetchone()
        return self._findings.get(row["finding_id"]) if row else None

    def fingerprint_for(self, hypothesis_id: str, observation_id: str) -> str | None:
        """Deterministic identity of the security condition, or None if the
        chain does not resolve. Built only from stable fields: no timestamps,
        no per-finding UUIDs, no audit sequence, no model_confidence."""
        hypothesis = self._hypotheses.get(hypothesis_id)
        observation = self._observations.get(observation_id)
        if hypothesis is None or observation is None:
            return None
        experiment = self._experiments.get(observation.experiment_id)
        params = _ABSENT
        if experiment is not None and experiment.parameters:
            params = ",".join(sorted(experiment.parameters))
        return compute_fingerprint(
            root_cause_class=hypothesis.vuln_class,
            endpoint_template=observation.target_ref or _ABSENT,
            parameter=params,
            vuln_class=hypothesis.vuln_class,
            impact_class=_ABSENT,
        )

    # --- eligibility --------------------------------------------------------

    def _eligible(self, hypothesis_id: str, observation_id: str, evidence_id: str):
        """Re-read every link from durable, session-scoped state.

        Caller-supplied objects are never authoritative: a fabricated
        observation or evidence resolves to None here, and another session's
        ids do too. Returns (records, reasons) with records None when
        ineligible.
        """
        reasons: list[str] = []

        hypothesis = self._hypotheses.get(hypothesis_id)
        if hypothesis is None:
            return None, ("hypothesis_not_in_session",)
        if hypothesis.status in INELIGIBLE_HYPOTHESIS_STATUSES:
            return None, (f"hypothesis_status={hypothesis.status.value}",)

        observation = self._observations.get(observation_id)
        if observation is None:
            return None, ("observation_not_in_session",)
        if observation.hypothesis_id != hypothesis.hypothesis_id:
            return None, ("observation_not_linked_to_hypothesis",)

        experiment = self._experiments.get(observation.experiment_id)
        if experiment is None:
            return None, ("experiment_not_in_session",)

        evidence = self._evidence.get(evidence_id)
        if evidence is None:
            return None, ("evidence_not_in_session",)
        if evidence.observation_id != observation.observation_id:
            return None, ("evidence_not_derived_from_observation",)
        if not verify_integrity(evidence):
            return None, ("evidence_integrity_failed",)
        if effective_quality(evidence) is EvidenceQuality.INVALID:
            return None, ("evidence_quality_invalid",)

        return (hypothesis, experiment, observation, evidence), tuple(reasons)

    # --- synthesis ----------------------------------------------------------

    def synthesize(self, *, hypothesis_id: str, observation_id: str,
                   evidence_id: str) -> SynthesisResult:
        records, reasons = self._eligible(hypothesis_id, observation_id, evidence_id)
        if records is None:
            return SynthesisResult(SynthesisOutcome.INELIGIBLE, reasons=reasons)
        hypothesis, experiment, observation, evidence = records

        fingerprint = self.fingerprint_for(hypothesis.hypothesis_id,
                                           observation.observation_id)
        assert fingerprint is not None  # both records resolved above

        # Exact-match novelty check. An existing finding is returned as-is:
        # never re-created, never re-statused, never weakened -- including a
        # finding that has since been rejected.
        existing = self.find_existing_by_fingerprint(fingerprint)
        if existing is not None:
            self._link_graph(existing.finding_id, hypothesis.hypothesis_id,
                             evidence.evidence_id)
            return SynthesisResult(SynthesisOutcome.EXISTING,
                                   finding_id=existing.finding_id,
                                   fingerprint=fingerprint,
                                   reasons=("fingerprint_already_present",))

        title = f"{hypothesis.vuln_class} on {observation.target_ref or _ABSENT}"
        finding_id = finding_id_for(self._sid, hypothesis.vuln_class,
                                    observation.target_ref, title)
        # Created through the hardened API: OBSERVED, no evidence refs, clean
        # gate. H1 refuses anything else.
        self._findings.create(Finding(
            finding_id=finding_id, session_id=self._sid, title=title,
            vuln_class=hypothesis.vuln_class, target_ref=observation.target_ref,
            hypothesis_ref=hypothesis.hypothesis_id,
        ))
        self._findings.set_fingerprint(finding_id, fingerprint)
        # add_evidence re-validates the reference against the evidence store.
        self._findings.add_evidence(finding_id, evidence.evidence_id)
        # novelty_checked is the one gate flag this engine legitimately owns;
        # it is unprivileged and says only "dedup ran". independent_reproduction
        # and human_validated are untouched and remain HUMAN-only.
        self._findings.set_gate(finding_id, FindingGate(novelty_checked=True))

        for step in _SYNTHESIS_PATH:
            self._findings.transition(finding_id, step)

        self._link_graph(finding_id, hypothesis.hypothesis_id, evidence.evidence_id)
        self._audit.record(
            Actor.SYSTEM, "finding.synthesized", self._sid,
            {"finding_id": finding_id, "fingerprint": fingerprint,
             "hypothesis_id": hypothesis.hypothesis_id,
             "evidence_id": evidence.evidence_id,
             "status": FindingStatus.VALIDATING.value})
        return SynthesisResult(SynthesisOutcome.NEW, finding_id=finding_id,
                               fingerprint=fingerprint)

    def _link_graph(self, finding_id: str, hypothesis_id: str, evidence_id: str) -> None:
        """FINDING -DERIVED_FROM-> HYPOTHESIS and EVIDENCE -SUPPORTS-> FINDING,
        both already in ALLOWED_EDGES. Idempotent: a duplicate synthesis adds
        no second edge."""
        f_node = self._graph.add_node(NodeKind.FINDING, finding_id)
        h_node = self._graph.add_node(NodeKind.HYPOTHESIS, hypothesis_id)
        e_node = self._graph.add_node(NodeKind.EVIDENCE, evidence_id)
        self._graph.add_edge(f_node, EdgeKind.DERIVED_FROM, h_node)
        self._graph.add_edge(e_node, EdgeKind.SUPPORTS, f_node)
