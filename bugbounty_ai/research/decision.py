"""Deterministic research prioritization & reasoning substrate (Step 16).

Answers ONE question, explainably: given everything durably known about this
session, which open research action should be attempted NEXT, and why?

    open hypotheses + discovery queue  ->  ResearchCandidate(s)
      ->  deterministic scheduling priority  ->  ResearchDecision
      ->  (the loop then hands the selection to the EXISTING planner/gates)

What this is NOT:

* NOT authorization. A high priority grants nothing: scope, approval, budget,
  the resource governor, emergency stop, gate clearance, the executor and the
  seven gates are all untouched here and remain the sole authority. "Investigate
  this first" never means "allowed to run".
* NOT a vulnerability severity. Priority is a SCHEDULING order ("why look here
  before there"), never a security conclusion. No endpoint type is treated as
  more vulnerable; nothing here reads or writes a finding, a severity or a CVSS.
* NOT model confidence. Everything is integer arithmetic over PERSISTED,
  session-scoped state, so the same logical state always yields the same order,
  independent of the (random) session id. `model_confidence` is never read.

The substrate reads the existing stores (discovery queue, hypotheses, graph,
experiments) and the existing `HypothesisPrioritizer` score. It writes nothing;
it constructs no executor, opens no socket and calls no model.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum

from .discovery_queue import DiscoveryQueue, ORIGIN_SAME, STATUS_QUEUED, canonical_url
from .experiment import InvalidActionType
from .graph import EdgeKind, NodeKind, ResearchGraph, node_id_for
from .hypothesis import (
    Hypothesis, HypothesisStatus, HypothesisStore, hypothesis_id_for)
from .planner import action_for_class, strategy_actions_for_class
from .prioritization import HypothesisPrioritizer, ScoreBreakdown

# --- crawl-candidate identity (shared with the loop) ------------------------
#
# A discovery candidate is backed by a PUBLIC_RESOURCE hypothesis whose id is
# derived deterministically from its URL. Kept HERE so the loop that seeds it
# and the scheduler that resolves it agree by construction (one definition).
CRAWL_CLASS = "PUBLIC_RESOURCE"


def candidate_statement(url: str) -> str:
    return f"{url} may expose a public resource"


def candidate_hypothesis_id(session_id: str, url: str) -> str:
    return hypothesis_id_for(session_id, url, CRAWL_CLASS, candidate_statement(url))


# --- lanes ------------------------------------------------------------------
LANE_DISCOVERY = "discovery"
LANE_HYPOTHESIS = "hypothesis"


# Only stable, non-secret request identity belongs in the duplicate key. These
# values are optional structured references in the existing redacted
# Experiment.parameters_ref; raw cookies, tokens, and credentials are never
# considered. Session identity is also included separately by the caller.
_REQUEST_METHOD_KEYS = ("http_method", "request_method", "method")
_REQUEST_PRINCIPAL_KEYS = (
    "account_ref", "account_id", "principal_ref", "principal_id",
    "identity_ref", "actor_ref",
)
_REQUEST_AUTH_CONTEXT_KEYS = (
    "auth_context_ref", "auth_session_ref", "session_context_ref",
)
_REQUEST_STATE_KEYS = (
    "resource_ref", "resource_id", "record_ref", "record_id",
    "object_ref", "object_id", "tenant_ref", "tenant_id", "role_ref",
    "state_ref", "state_version", "precondition_ref", "verification_ref",
    "verification_purpose",
)


def _context_values(parameters: dict, keys: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    """Stable, redacted-parameter identity; malformed values fail open."""
    values: list[tuple[str, str]] = []
    for key in keys:
        if key not in parameters:
            continue
        try:
            encoded = json.dumps(parameters[key], sort_keys=True,
                                 separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError):
            return (("__unkeyable_context__", key),)
        values.append((key, encoded))
    return tuple(values)


def _request_identity(session_id: str, target_ref: str | None,
                      action_type: str | None, parameters: dict | None = None):
    """Identity of an operation, not of the hypothesis that proposed it.

    Canonical target + typed action are refined by method, account/auth
    context, and object/state context when those structured fields are known.
    `observe.response` is a GET when no explicit method is stored. The
    hypothesis id is intentionally absent, so changing only that id cannot
    re-run the same request. A separately authorized verification experiment
    remains a new execution and is not filtered by this scheduler helper.
    """
    if not target_ref or not action_type:
        return None
    params = dict(parameters or {})
    method = next((params.get(key) for key in _REQUEST_METHOD_KEYS
                   if isinstance(params.get(key), str) and params.get(key).strip()), None)
    if method is None:
        method = "GET" if action_type == "observe.response" else f"TYPED:{action_type}"
    method = str(method).strip().upper()
    return (
        session_id,
        canonical_url(target_ref),
        action_type,
        method,
        _context_values(params, _REQUEST_PRINCIPAL_KEYS),
        _context_values(params, _REQUEST_AUTH_CONTEXT_KEYS),
        _context_values(params, _REQUEST_STATE_KEYS),
    )

# Discovery candidates are read-only observations of resources already reachable
# from the confirmed attack surface; seed hypotheses are speculative comparison
# experiments (often approval-gated). Expanding the confirmed surface first is a
# cheap, deterministic, breadth-first SCHEDULING policy -- expressed as a fixed
# lane bonus so the whole decision is one ordered list under one comparable key.
# It is not a claim that a discovered URL matters more; it orders WORK, not risk.
DISCOVERY_LANE_BONUS = 1_000_000


class ReasonCode(str, Enum):
    """Structured, typed reasons a candidate is ordered where it is. These are
    SCHEDULING rationales, never security conclusions."""
    SAME_ORIGIN = "same_origin"
    REACHABLE_FROM_SURFACE = "reachable_from_surface"
    FROM_ATTACK_SURFACE = "from_attack_surface"
    UNATTEMPTED = "unattempted"
    PRIOR_ATTEMPTS = "prior_attempts"
    NO_PRIOR_EVIDENCE = "no_prior_evidence"
    SUPPORTING_EVIDENCE = "supporting_evidence"
    CONTRADICTING_EVIDENCE = "contradicting_evidence"
    SHALLOW_DEPTH = "shallow_depth"
    DEEPER_IN_CRAWL = "deeper_in_crawl"
    OPEN_COMPETING_HYPOTHESES = "open_competing_hypotheses"
    ELIGIBLE_TYPED_ACTION = "eligible_typed_action"


class DecisionState(str, Enum):
    SELECTED = "selected"
    NO_CANDIDATES = "no_candidates"


@dataclass(frozen=True)
class PriorityInputs:
    """Every input to a candidate's scheduling priority, so an order can be
    explained by hand. Integers/bools only -- no floats, no model output."""
    lane: str
    priority: int
    depth: int
    discovery_order: int
    same_origin: bool
    unattempted: bool
    attempts: int
    evidence_signal: int
    information_gain: int
    action_type: str | None

    def as_dict(self) -> dict:
        return {
            "lane": self.lane, "priority": self.priority, "depth": self.depth,
            "discovery_order": self.discovery_order, "same_origin": self.same_origin,
            "unattempted": self.unattempted, "attempts": self.attempts,
            "evidence_signal": self.evidence_signal,
            "information_gain": self.information_gain,
            "action_type": self.action_type,
        }


@dataclass(frozen=True)
class ResearchCandidate:
    """One candidate research action, typed and JSON-safe. It carries WHERE the
    candidate came from and the deterministic inputs to its scheduling order --
    never a body, a secret, a severity or a confidence."""
    session_id: str
    hypothesis_id: str
    vuln_class: str
    kind: str                       # LANE_DISCOVERY | LANE_HYPOTHESIS
    status: str                     # hypothesis status value
    target_ref: str | None
    canonical_url: str | None
    source_artifact_id: str | None
    inputs: PriorityInputs
    reasons: tuple[str, ...]

    def sort_key(self) -> tuple:
        """Deterministic ordering: higher priority first, then the item-7 tie
        breakers -- depth, discovery order, then the canonical URL / target.
        Contains no session id or random value, so the same logical candidate
        set orders identically across sessions and processes."""
        return (-self.inputs.priority, self.inputs.depth,
                self.inputs.discovery_order,
                self.canonical_url or self.target_ref or "")

    def as_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id, "vuln_class": self.vuln_class,
            "kind": self.kind, "status": self.status,
            "canonical_url": self.canonical_url,
            "source_artifact_id": self.source_artifact_id,
            "inputs": self.inputs.as_dict(), "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ResearchDecision:
    """The next-action decision: the selected candidate, the full ordered list,
    the candidates excluded (attempted / rejected / no target) and the selected
    candidate's structured reasons. This is the substrate a future model would
    read; it is produced deterministically, with no model in the loop."""
    session_id: str
    state: str                                      # DecisionState value
    selected: ResearchCandidate | None
    ordered: tuple[ResearchCandidate, ...] = ()
    excluded: tuple[tuple[str, str], ...] = ()      # (hypothesis_id, reason)
    reason: tuple[str, ...] = ()                    # reasons for `selected`

    # Bounded metadata for the audit log: safe primitives only, no statement,
    # no body, no secret, and capped so one event stays small.
    def audit_details(self, *, max_ordered: int = 12) -> dict:
        sel = self.selected
        return {
            "state": self.state,
            "selected": sel.as_dict() if sel is not None else None,
            "reason": list(self.reason),
            "candidate_count": len(self.ordered),
            "ordered": [c.hypothesis_id for c in self.ordered[:max_ordered]],
            "excluded_count": len(self.excluded),
        }


def _reasons_for(inputs: PriorityInputs) -> tuple[str, ...]:
    """Deterministic structured reasons from the priority inputs alone."""
    out: list[str] = []
    if inputs.same_origin:
        out.append(ReasonCode.SAME_ORIGIN.value)
    if inputs.lane == LANE_DISCOVERY:
        out.append(ReasonCode.REACHABLE_FROM_SURFACE.value)
        out.append((ReasonCode.SHALLOW_DEPTH if inputs.depth <= 1
                    else ReasonCode.DEEPER_IN_CRAWL).value)
    else:
        out.append(ReasonCode.FROM_ATTACK_SURFACE.value)
    out.append((ReasonCode.UNATTEMPTED if inputs.unattempted
                else ReasonCode.PRIOR_ATTEMPTS).value)
    if inputs.evidence_signal > 0:
        out.append(ReasonCode.SUPPORTING_EVIDENCE.value)
    elif inputs.evidence_signal < 0:
        out.append(ReasonCode.CONTRADICTING_EVIDENCE.value)
    else:
        out.append(ReasonCode.NO_PRIOR_EVIDENCE.value)
    if inputs.information_gain > 0:
        out.append(ReasonCode.OPEN_COMPETING_HYPOTHESES.value)
    if inputs.action_type is not None:
        out.append(ReasonCode.ELIGIBLE_TYPED_ACTION.value)
    return tuple(out)


class ResearchScheduler:
    """Builds candidates from persisted state and returns a deterministic
    decision. Read-only: it opens no socket, spawns nothing, writes nothing and
    calls no model. It orders work; it authorizes nothing."""

    def __init__(self, conn, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id
        self._queue = DiscoveryQueue(conn, session_id)
        self._store = HypothesisStore(conn, session_id)
        self._prioritizer = HypothesisPrioritizer(conn, session_id)
        self._graph = ResearchGraph(conn, session_id)

    # --- inputs -------------------------------------------------------------

    def _attempts(self, hypothesis_id: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM experiments WHERE session_id=? AND hypothesis_id=?",
            (self._sid, hypothesis_id)).fetchone()
        return int(row["n"]) if row else 0

    def _action_type(self, vuln_class: str) -> str | None:
        try:
            return action_for_class(vuln_class)
        except InvalidActionType:
            return None

    def _score(self, h: Hypothesis) -> ScoreBreakdown:
        return self._prioritizer.score(h)

    def _completed_actions(self, hypothesis_id: str) -> set[str]:
        rows = self._conn.execute(
            "SELECT action_type FROM experiments WHERE session_id=? AND hypothesis_id=? AND status='COMPLETED'",
            (self._sid, hypothesis_id)).fetchall()
        return {r["action_type"] for r in rows}

    def _completed_target_actions(self) -> set[tuple]:
        """Return completed operation identities for this session.

        A hypothesis id alone cannot authorize repeating an identical request.
        The key includes session, canonical target, typed action, method, and
        any structured principal/auth/object/state references. If a completed
        row has an unparseable parameter record, its context does not match an
        uncontextualized candidate, so the scheduler does not suppress work on
        an assumption.
        """
        rows = self._conn.execute(
            """SELECT session_id, target_ref, action_type, parameters_ref FROM experiments
               WHERE session_id=? AND status='COMPLETED'""",
            (self._sid,)).fetchall()
        completed = set()
        for row in rows:
            try:
                parameters = json.loads(row["parameters_ref"] or "{}")
                if not isinstance(parameters, dict):
                    continue
            except (TypeError, ValueError):
                parameters = {"__unkeyable_context__": True}
            identity = _request_identity(
                row["session_id"], row["target_ref"], row["action_type"], parameters)
            if identity is not None:
                completed.add(identity)
        return completed

    def next_strategy_action(self, h: Hypothesis, attempted_actions: set[str] | None = None) -> str | None:
        completed = self._completed_actions(h.hypothesis_id)
        attempted_set = attempted_actions or set()
        for act in strategy_actions_for_class(h.vuln_class):
            if act not in completed and act not in attempted_set:
                return act
        return None

    def all_actions_completed(self, h: Hypothesis) -> bool:
        completed = self._completed_actions(h.hypothesis_id)
        actions = strategy_actions_for_class(h.vuln_class)
        return bool(actions) and all(act in completed for act in actions)

    def _discovery_candidate(self, h: Hypothesis, *, depth: int, order: int,
                             same_origin: bool, source_artifact_id: str | None,
                             canon: str, action_type: str | None = None) -> ResearchCandidate:
        score = self._score(h)
        attempts = self._attempts(h.hypothesis_id)
        chosen_action = action_type if action_type is not None else self._action_type(h.vuln_class)
        inputs = PriorityInputs(
            lane=LANE_DISCOVERY, priority=DISCOVERY_LANE_BONUS, depth=depth,
            discovery_order=order, same_origin=same_origin,
            unattempted=attempts == 0, attempts=attempts,
            evidence_signal=score.evidence_signal,
            information_gain=score.information_gain,
            action_type=chosen_action)
        return ResearchCandidate(
            session_id=self._sid, hypothesis_id=h.hypothesis_id,
            vuln_class=h.vuln_class, kind=LANE_DISCOVERY, status=h.status.value,
            target_ref=h.target_ref, canonical_url=canon,
            source_artifact_id=source_artifact_id, inputs=inputs,
            reasons=_reasons_for(inputs))

    def _hypothesis_candidate(self, h: Hypothesis,
                              score: ScoreBreakdown,
                              action_type: str | None = None) -> ResearchCandidate:
        attempts = self._attempts(h.hypothesis_id)
        chosen_action = action_type if action_type is not None else self._action_type(h.vuln_class)
        inputs = PriorityInputs(
            lane=LANE_HYPOTHESIS, priority=int(score.total), depth=0,
            discovery_order=0, same_origin=True, unattempted=attempts == 0,
            attempts=attempts, evidence_signal=score.evidence_signal,
            information_gain=score.information_gain,
            action_type=chosen_action)
        return ResearchCandidate(
            session_id=self._sid, hypothesis_id=h.hypothesis_id,
            vuln_class=h.vuln_class, kind=LANE_HYPOTHESIS, status=h.status.value,
            target_ref=h.target_ref,
            canonical_url=canonical_url(h.target_ref) if h.target_ref else None,
            source_artifact_id=None, inputs=inputs, reasons=_reasons_for(inputs))

    # --- decision -----------------------------------------------------------

    def candidates(self, attempted=frozenset(), *, multi_action: bool = False) -> list[ResearchCandidate]:
        """The open candidates, already in scheduling order.

        Lane A -- queued discovery candidates, taken in the queue's own
        deterministic (depth, insertion, url) order -- precedes Lane B, the
        remaining open hypotheses ranked by the existing prioritizer score. A
        hypothesis represented in Lane A is never duplicated into Lane B. Every
        candidate still faces the full gate pipeline downstream.

        When multi_action is True, candidates are evaluated against their deterministic
        strategy actions. If an action has already completed in this session, the next
        uncompleted strategy action is planned. A hypothesis whose strategy actions are
        all completed is omitted.
        """
        attempted_raw = set(attempted)
        attempted_hyps: set[str] = set()
        attempted_pairs: set[tuple[str, str]] = set()
        for item in attempted_raw:
            if isinstance(item, tuple) and len(item) == 2:
                attempted_pairs.add((item[0], item[1]))
            else:
                attempted_hyps.add(item)

        out: list[ResearchCandidate] = []
        seen: set[str] = set()
        completed_target_actions = self._completed_target_actions()
        seen_target_actions: set[tuple] = set()

        order = 0
        for cand in self._queue.all():
            if cand.status != STATUS_QUEUED:
                continue
            hid = candidate_hypothesis_id(self._sid, cand.url)
            h = self._store.get(hid)
            if (h is None or h.hypothesis_id in attempted_hyps
                    or h.status is HypothesisStatus.REJECTED or not h.target_ref):
                continue

            chosen_action = self._action_type(h.vuln_class)
            if multi_action:
                if self.all_actions_completed(h):
                    continue
                in_run_actions = {a for (hid_i, a) in attempted_pairs if hid_i == h.hypothesis_id}
                chosen_action = self.next_strategy_action(h, attempted_actions=in_run_actions)
                if chosen_action is None:
                    continue
            elif (h.hypothesis_id, chosen_action) in attempted_pairs:
                continue

            target_action = _request_identity(self._sid, h.target_ref, chosen_action)
            if target_action and (target_action in completed_target_actions
                                  or target_action in seen_target_actions):
                continue

            out.append(self._discovery_candidate(
                h, depth=cand.depth, order=order,
                same_origin=cand.origin == ORIGIN_SAME,
                source_artifact_id=cand.source_artifact_id, canon=cand.url,
                action_type=chosen_action))
            seen.add(h.hypothesis_id)
            if target_action:
                seen_target_actions.add(target_action)
            order += 1

        for ranked in self._prioritizer.rank().ranked:
            if ranked.hypothesis_id in attempted_hyps or ranked.hypothesis_id in seen:
                continue
            h = self._store.get(ranked.hypothesis_id)
            if (h is None or h.status is HypothesisStatus.REJECTED
                    or not h.target_ref):
                continue

            chosen_action = self._action_type(h.vuln_class)
            if multi_action:
                if self.all_actions_completed(h):
                    continue
                in_run_actions = {a for (hid_i, a) in attempted_pairs if hid_i == h.hypothesis_id}
                chosen_action = self.next_strategy_action(h, attempted_actions=in_run_actions)
                if chosen_action is None:
                    continue
            elif (h.hypothesis_id, chosen_action) in attempted_pairs:
                continue

            target_action = _request_identity(self._sid, h.target_ref, chosen_action)
            if target_action and (target_action in completed_target_actions
                                  or target_action in seen_target_actions):
                continue

            out.append(self._hypothesis_candidate(h, ranked.score, action_type=chosen_action))
            seen.add(h.hypothesis_id)
            if target_action:
                seen_target_actions.add(target_action)

        out.sort(key=lambda c: c.sort_key())
        return out

    def _excluded(self, attempted, *, multi_action: bool = False) -> list[tuple[str, str]]:
        """Open hypotheses NOT selectable, with a stable reason. Deterministic
        order (by hypothesis id)."""
        attempted_raw = set(attempted)
        attempted_hyps: set[str] = set()
        for item in attempted_raw:
            if isinstance(item, tuple) and len(item) == 2:
                attempted_hyps.add(item[0])
            else:
                attempted_hyps.add(item)

        rows: list[tuple[str, str]] = []
        for h in self._store.all():
            if h.status is HypothesisStatus.REJECTED:
                rows.append((h.hypothesis_id, "rejected"))
            elif not h.target_ref:
                rows.append((h.hypothesis_id, "no_target"))
            elif multi_action and self.all_actions_completed(h):
                rows.append((h.hypothesis_id, "all_actions_completed"))
            elif h.hypothesis_id in attempted_hyps:
                rows.append((h.hypothesis_id, "attempted"))
        rows.sort()
        return rows

    def decide(self, attempted=frozenset(), *, multi_action: bool = False) -> ResearchDecision:
        ordered = self.candidates(attempted, multi_action=multi_action)
        excluded = tuple(self._excluded(attempted, multi_action=multi_action))
        if not ordered:
            return ResearchDecision(
                session_id=self._sid, state=DecisionState.NO_CANDIDATES.value,
                selected=None, ordered=(), excluded=excluded, reason=())
        selected = ordered[0]
        return ResearchDecision(
            session_id=self._sid, state=DecisionState.SELECTED.value,
            selected=selected, ordered=tuple(ordered), excluded=excluded,
            reason=selected.reasons)
