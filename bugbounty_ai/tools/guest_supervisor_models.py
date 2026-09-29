"""Remote Job Models and Lifecycle Machine (Step 34B).

Defines the authoritative remote job state machine, identity models,
and transition validation for in-guest supervised execution.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RemoteJobState(str, Enum):
    CREATED = "CREATED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    TERMINATING = "TERMINATING"
    TERMINATED = "TERMINATED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    LOST = "LOST"
    UNCONFIRMED_TERMINATION = "UNCONFIRMED_TERMINATION"


TERMINAL_STATES = frozenset({
    RemoteJobState.TERMINATED,
    RemoteJobState.COMPLETED,
    RemoteJobState.FAILED,
    RemoteJobState.LOST,
    RemoteJobState.UNCONFIRMED_TERMINATION,
})

ALLOWED_JOB_TRANSITIONS: dict[RemoteJobState, set[RemoteJobState]] = {
    RemoteJobState.CREATED: {RemoteJobState.STARTING, RemoteJobState.FAILED},
    RemoteJobState.STARTING: {RemoteJobState.RUNNING, RemoteJobState.FAILED, RemoteJobState.CANCEL_REQUESTED, RemoteJobState.TERMINATING, RemoteJobState.TERMINATED, RemoteJobState.LOST},
    RemoteJobState.RUNNING: {
        RemoteJobState.COMPLETED,
        RemoteJobState.FAILED,
        RemoteJobState.CANCEL_REQUESTED,
        RemoteJobState.TERMINATING,
        RemoteJobState.TERMINATED,
        RemoteJobState.LOST,
        RemoteJobState.UNCONFIRMED_TERMINATION,
    },
    RemoteJobState.CANCEL_REQUESTED: {
        RemoteJobState.TERMINATING,
        RemoteJobState.TERMINATED,
        RemoteJobState.COMPLETED,
        RemoteJobState.FAILED,
        RemoteJobState.LOST,
        RemoteJobState.UNCONFIRMED_TERMINATION,
    },
    RemoteJobState.TERMINATING: {
        RemoteJobState.TERMINATED,
        RemoteJobState.UNCONFIRMED_TERMINATION,
        RemoteJobState.LOST,
    },
    RemoteJobState.TERMINATED: set(),
    RemoteJobState.COMPLETED: set(),
    RemoteJobState.FAILED: set(),
    RemoteJobState.LOST: set(),
    RemoteJobState.UNCONFIRMED_TERMINATION: set(),
}


class InvalidJobTransitionError(RuntimeError):
    """Attempted an illegal transition in the remote job state machine."""


def validate_job_transition(current: RemoteJobState, target: RemoteJobState) -> None:
    if current == target:
        return
    allowed = ALLOWED_JOB_TRANSITIONS.get(current, set())
    if target not in allowed:
        raise InvalidJobTransitionError(
            f"Invalid remote job transition: {current.value} -> {target.value}"
        )


@dataclass(frozen=True)
class RemoteJobRecord:
    """Authoritative remote job record matching database schema."""
    job_id: str
    session_id: str
    experiment_id: str
    tool_id: str
    guest_identity: str
    command_contract_id: str
    policy_hash: str
    state: RemoteJobState
    created_at: str
    updated_at: str
    guest_boot_id: str | None = None
    pid: int | None = None
    process_group_id: int | None = None
    process_start_time: int | None = None
    completed_at: str | None = None
    cancel_reason: str | None = None
    version: int = 1


@dataclass(frozen=True)
class GuestArtifactManifest:
    """Authoritative specification for deployed in-guest artifacts."""
    artifact_name: str
    artifact_version: str
    expected_sha256: str
    expected_path: str
    command_contract_id: str


@dataclass(frozen=True)
class ArtifactVerificationResult:
    """Result of runtime or deployment artifact integrity check."""
    artifact_name: str
    expected_sha256: str
    actual_sha256: str
    matched: bool
    verified_at: str
