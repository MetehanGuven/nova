"""Session states and the allowed transition table (spec section 8).

Transitions are deterministic and explicit. Anything not in the table is
rejected. EMERGENCY_STOP is special: it is reachable from ANY live state and
is handled outside this table by the state machine, because it must work even
when everything else is wedged (spec section 51).

Recovery deliberately lands in PAUSED, never RUNNING: old state is never
blindly trusted, so a human must explicitly resume (spec sections 8, 9).
"""
from __future__ import annotations

from enum import Enum


class SessionState(str, Enum):
    CREATED = "CREATED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    STOPPING = "STOPPING"
    STOPPED = "STOPPED"
    EMERGENCY_STOPPED = "EMERGENCY_STOPPED"
    RECOVERING = "RECOVERING"
    FAILED = "FAILED"


# States from which normal work is no longer scheduled.
TERMINAL_STATES = {SessionState.STOPPED, SessionState.EMERGENCY_STOPPED}

# Normal (non-emergency) transitions: from -> set of allowed targets.
ALLOWED: dict[SessionState, set[SessionState]] = {
    SessionState.CREATED: {SessionState.RUNNING, SessionState.FAILED},
    SessionState.RUNNING: {
        SessionState.PAUSED,
        SessionState.STOPPING,
        SessionState.FAILED,
    },
    SessionState.PAUSED: {
        SessionState.RUNNING,
        SessionState.STOPPING,
        SessionState.RECOVERING,
        SessionState.FAILED,
    },
    SessionState.STOPPING: {SessionState.STOPPED, SessionState.FAILED},
    SessionState.STOPPED: {SessionState.RECOVERING},
    SessionState.EMERGENCY_STOPPED: {SessionState.RECOVERING},
    SessionState.FAILED: {SessionState.RECOVERING},
    SessionState.RECOVERING: {SessionState.PAUSED, SessionState.FAILED},
}

# Emergency stop may be requested from any of these.
EMERGENCY_SOURCES = {
    SessionState.CREATED,
    SessionState.RUNNING,
    SessionState.PAUSED,
    SessionState.STOPPING,
    SessionState.RECOVERING,
    SessionState.FAILED,
}


def can_transition(src: SessionState, dst: SessionState) -> bool:
    return dst in ALLOWED.get(src, set())
