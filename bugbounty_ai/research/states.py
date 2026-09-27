"""Research substate machine (Phase 3b).

The research substate is SEPARATE from the Phase-1 operational state (spec 3b/8).
Operational state answers "is the session running/paused/stopped"; the research
substate answers "where in the investigation are we". Transitions here are
deterministic and explicit; special states (AWAITING_APPROVAL / BLOCKED /
EXHAUSTED) are entered via dedicated safety operations, not the normal table.
"""
from __future__ import annotations

from enum import Enum


class ResearchSubstate(str, Enum):
    SCOPING = "SCOPING"
    MODELING = "MODELING"
    HYPOTHESIZING = "HYPOTHESIZING"
    PLANNING = "PLANNING"
    EXPERIMENTING = "EXPERIMENTING"
    ANALYZING = "ANALYZING"
    VALIDATING = "VALIDATING"
    CONSOLIDATING = "CONSOLIDATING"
    # Special states
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    BLOCKED = "BLOCKED"
    EXHAUSTED = "EXHAUSTED"


# The eight pipeline states in which normal research work happens.
ACTIVE_SUBSTATES = frozenset({
    ResearchSubstate.SCOPING,
    ResearchSubstate.MODELING,
    ResearchSubstate.HYPOTHESIZING,
    ResearchSubstate.PLANNING,
    ResearchSubstate.EXPERIMENTING,
    ResearchSubstate.ANALYZING,
    ResearchSubstate.VALIDATING,
    ResearchSubstate.CONSOLIDATING,
})

SPECIAL_SUBSTATES = frozenset({
    ResearchSubstate.AWAITING_APPROVAL,
    ResearchSubstate.BLOCKED,
    ResearchSubstate.EXHAUSTED,
})

# Normal forward/loop transitions between active substates.
ALLOWED_SUB: dict[ResearchSubstate, set[ResearchSubstate]] = {
    ResearchSubstate.SCOPING: {ResearchSubstate.MODELING},
    ResearchSubstate.MODELING: {ResearchSubstate.HYPOTHESIZING},
    ResearchSubstate.HYPOTHESIZING: {ResearchSubstate.PLANNING},
    ResearchSubstate.PLANNING: {ResearchSubstate.EXPERIMENTING},
    ResearchSubstate.EXPERIMENTING: {ResearchSubstate.ANALYZING},
    ResearchSubstate.ANALYZING: {ResearchSubstate.HYPOTHESIZING, ResearchSubstate.VALIDATING},
    ResearchSubstate.VALIDATING: {ResearchSubstate.CONSOLIDATING, ResearchSubstate.EXPERIMENTING},
    ResearchSubstate.CONSOLIDATING: {ResearchSubstate.HYPOTHESIZING},
    # EXHAUSTED may still finalize findings.
    ResearchSubstate.EXHAUSTED: {ResearchSubstate.CONSOLIDATING},
}


def can_advance(src: ResearchSubstate, dst: ResearchSubstate) -> bool:
    return dst in ALLOWED_SUB.get(src, set())
