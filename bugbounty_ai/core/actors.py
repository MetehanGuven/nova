"""Who caused an event. The audit log must always attribute an action to an
actor. The control plane (HUMAN / SYSTEM) is deliberately separate from any
model, because per the spec the LLM must never hold control-plane authority.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum


class Actor(str, Enum):
    # Final authority. Emergency stop / approvals originate here.
    HUMAN = "HUMAN"
    # Deterministic control plane (state machine, scheduler, recovery).
    SYSTEM = "SYSTEM"
    # The reasoning provider. Has NO control-plane authority by design.
    MODEL = "MODEL"
    # A registered capability executing under policy (not used by this layer,
    # reserved so audit records stay stable across phases).
    TOOL = "TOOL"


def utc_now_iso() -> str:
    """ISO-8601 UTC timestamp with 'Z'. Deterministic, sortable, tz-explicit."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
