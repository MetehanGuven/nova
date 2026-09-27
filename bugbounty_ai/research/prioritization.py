"""Deterministic hypothesis prioritization (Phase 3f / F2).

Answers one question: given everything durably known about this session, in
what order should the open hypotheses be investigated?

This is an ORDERING SIGNAL AND NOTHING ELSE. A high score grants no authority:
scope, authorization, approval, budget, the resource governor, emergency stop,
gate clearance, the executor and FindingGate are all untouched by this module
(it imports none of them beyond a read-only action-risk lookup). "High priority"
never means "allowed to run".

Everything is computed from PERSISTED, session-scoped state and with INTEGER
arithmetic only, so there is no floating-point drift: the same database always
yields the same order. model_confidence is never read.

Every component is explicit. Where the data model has no direct measurement,
the proxy used is named in SCORE_COMPONENTS below rather than buried in code.
"""
from __future__ import annotations

from dataclasses import dataclass

from .experiment import ActionRisk, risk_for_action
from .graph import EdgeKind, NodeKind, ResearchGraph, node_id_for
from .hypothesis import Hypothesis, HypothesisStatus, HypothesisStore

# --- explicit proxies -------------------------------------------------------
#
# The data model carries no impact/cost/information-gain measurements, so each
# is represented by a stated proxy over data that does exist. These are policy
# tables, not hidden heuristics.
SCORE_COMPONENTS = {
    "impact": "vulnerability class -> IMPACT_BY_CLASS tier",
    "information_gain": "unresolved competing hypotheses + alternative explanations",
    "evidence_signal": "durable SUPPORTS minus CONTRADICTS edges (written by the critic)",
    "cost": "experiments already spent on this hypothesis without resolving it",
    "risk": "risk tier of the typed action this class would plan (F3)",
}

# Impact tier per vulnerability class. Unknown classes get a documented
# mid-range default rather than an optimistic one.
IMPACT_BY_CLASS: dict[str, int] = {
    "ROLE_CONFUSION": 3,
    "TENANT_ISOLATION": 3,
    "BOLA": 2,
    "IDOR": 2,
    "OWNERSHIP_FAILURE": 2,
    "PUBLIC_RESOURCE": 1,
    "TEST_METHODOLOGY_ERROR": 0,
}
DEFAULT_IMPACT = 1

# Higher-risk actions need human approval, so they are slower to investigate:
# risk lowers the ordering score. It never blocks anything -- the approval gate
# does that, independently.
RISK_PENALTY: dict[ActionRisk, int] = {
    ActionRisk.LOW: 0,
    ActionRisk.MEDIUM: 1,
    ActionRisk.HIGH: 3,
}

# Integer weights. Kept small and explicit so a score can be read by hand.
W_IMPACT = 10
W_INFORMATION_GAIN = 6
W_EVIDENCE = 4
W_COST = 5
W_RISK = 3

# Caps keep one runaway input from dominating the order.
MAX_INFORMATION_GAIN = 4
MAX_COST = 4

# Statuses that are no longer worth planning new experiments for. REJECTED is
# the only terminal state in the existing machine; nothing else is excluded and
# the state machine itself is unchanged.
EXCLUDED_STATUSES = frozenset({HypothesisStatus.REJECTED})


@dataclass(frozen=True)
class ScoreBreakdown:
    """Every input to the score, so an ordering can be explained."""
    impact: int
    information_gain: int
    evidence_signal: int
    cost: int
    risk: int
    total: int

    def as_dict(self) -> dict[str, int]:
        return {"impact": self.impact, "information_gain": self.information_gain,
                "evidence_signal": self.evidence_signal, "cost": self.cost,
                "risk": self.risk, "total": self.total}


@dataclass(frozen=True)
class RankedHypothesis:
    hypothesis_id: str
    vuln_class: str
    status: HypothesisStatus
    score: ScoreBreakdown


@dataclass(frozen=True)
class Ranking:
    ranked: tuple[RankedHypothesis, ...] = ()
    excluded: tuple[tuple[str, str], ...] = ()   # (hypothesis_id, reason)

    @property
    def order(self) -> tuple[str, ...]:
        return tuple(r.hypothesis_id for r in self.ranked)


def _clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, value))


class HypothesisPrioritizer:
    """Ranks one session's persisted hypotheses. Read-only."""

    def __init__(self, conn, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id
        self._store = HypothesisStore(conn, session_id)
        self._graph = ResearchGraph(conn, session_id)

    # --- components ---------------------------------------------------------

    def _impact(self, h: Hypothesis) -> int:
        return IMPACT_BY_CLASS.get(h.vuln_class, DEFAULT_IMPACT)

    def _information_gain(self, h: Hypothesis) -> int:
        """How much uncertainty testing this would remove: a hypothesis with
        many live competitors and alternative explanations is worth resolving
        first. Competitors already REJECTED no longer count -- their
        uncertainty is gone."""
        live_competitors = 0
        for ref in h.competing_refs:
            competitor = self._store.get(ref)
            if competitor is not None and competitor.status is not HypothesisStatus.REJECTED:
                live_competitors += 1
        return _clamp(live_competitors + len(h.alternative_explanations),
                      0, MAX_INFORMATION_GAIN)

    def _evidence_signal(self, h: Hypothesis) -> int:
        """Durable evidence edges written by the critic (F1). Support raises,
        contradiction lowers. Reads the graph, never model output."""
        node = node_id_for(self._sid, NodeKind.HYPOTHESIS, h.hypothesis_id)
        if self._graph.get_node(node) is None:
            return 0
        supports = len(self._graph.neighbors(node, EdgeKind.SUPPORTS, direction="in"))
        contradicts = len(self._graph.neighbors(node, EdgeKind.CONTRADICTS, direction="in"))
        return supports - contradicts

    def _cost(self, h: Hypothesis) -> int:
        """Budget already spent on this hypothesis. Each experiment consumes a
        reserved call, so an unresolved hypothesis that has already had several
        experiments is an expensive place to keep digging."""
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM experiments WHERE session_id=? AND hypothesis_id=?",
            (self._sid, h.hypothesis_id),
        ).fetchone()
        return _clamp(row["n"] if row else 0, 0, MAX_COST)

    def _risk(self, h: Hypothesis) -> int:
        """Risk tier of the typed action this class would plan (F3). Unknown or
        unclassifiable actions fall back to the harshest penalty rather than a
        free pass."""
        from .planner import _ACTION_FOR_CLASS, _DEFAULT_ACTION

        action = _ACTION_FOR_CLASS.get(h.vuln_class, _DEFAULT_ACTION)
        try:
            return RISK_PENALTY[risk_for_action(action)]
        except Exception:  # noqa: BLE001 - unclassifiable action: never cheapen it
            return max(RISK_PENALTY.values())

    def score(self, h: Hypothesis) -> ScoreBreakdown:
        impact = self._impact(h)
        gain = self._information_gain(h)
        evidence = self._evidence_signal(h)
        cost = self._cost(h)
        risk = self._risk(h)
        total = (W_IMPACT * impact
                 + W_INFORMATION_GAIN * gain
                 + W_EVIDENCE * evidence
                 - W_COST * cost
                 - W_RISK * risk)
        return ScoreBreakdown(impact=impact, information_gain=gain,
                              evidence_signal=evidence, cost=cost, risk=risk,
                              total=total)

    # --- ranking ------------------------------------------------------------

    def rank(self) -> Ranking:
        """Order this session's hypotheses, highest score first.

        Reads persisted state only: a caller cannot rank a fabricated
        hypothesis, and another session's hypotheses are not visible here.
        Ties break on hypothesis_id, which is a content-derived uuid5, so the
        order is stable across runs and processes.
        """
        ranked: list[RankedHypothesis] = []
        excluded: list[tuple[str, str]] = []
        for h in self._store.all():
            if h.status in EXCLUDED_STATUSES:
                excluded.append((h.hypothesis_id, f"status={h.status.value}"))
                continue
            ranked.append(RankedHypothesis(
                hypothesis_id=h.hypothesis_id, vuln_class=h.vuln_class,
                status=h.status, score=self.score(h)))

        ranked.sort(key=lambda r: (-r.score.total, r.hypothesis_id))
        excluded.sort()
        return Ranking(ranked=tuple(ranked), excluded=tuple(excluded))
