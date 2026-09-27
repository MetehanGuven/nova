"""Typed guest-action execution boundary (Phase 6.6) -- mapping only, no I/O.

This is the layer that will one day let a channel run PREDEFINED, typed security
actions in the guest -- and nothing else. It exists to make arbitrary command
execution structurally impossible, not merely discouraged.

Separation of concerns (each piece does exactly one thing):

  * action validation      -> F3 `validate_action_type` (single source of truth)
  * action -> operation     -> `GuestActionMapper`, a FIXED code-defined table
  * typed operation object  -> `GuestOperation` (no command/argv/script field)
  * transport               -> `GuestOperationTransport` (typed `execute`, never
                               a generic command runner); default fails closed

Why no command can enter the system:

  * `GuestOperation` has NO command, argv, script, shell, env or payload field.
    A model may SELECT an existing typed action; it can never DEFINE the guest
    command, because there is nowhere to put one.
  * The action -> operation table is a module constant. It is derived from F3's
    own allowlist and cannot be extended at runtime or by any input.
  * This module imports no subprocess, socket, ssh or shell primitive, and does
    no I/O. Execution stays disabled: the only production transport refuses.
"""
from __future__ import annotations

import abc
import re
from dataclasses import dataclass, field
from enum import Enum

from ..research.experiment import (
    ALLOWED_ACTION_TYPES,
    ActionRisk,
    risk_for_action,
    validate_action_type,
)
from .kali_channel import ChannelResult, ControlChannelClosedError


class UnsupportedGuestActionError(ValueError):
    """A validated F3 action has no guest-operation mapping, or an operation was
    built inconsistently. Fail closed -- there is no default operation."""


class GuestOperationKind(str, Enum):
    """The fixed set of guest operations. Code-defined; there is no way to add a
    kind at runtime, and none maps to a shell.

    The first four are one-per-F3-action (target operations). The last is a
    NON-target, credential-free, read-only self-observation of the guest
    environment -- deliberately not an F3 target action and not produced by
    GuestActionMapper (see Phase 6.7): it is the only operation with a real
    vmrun path, because it needs no guest credentials."""
    OBSERVE_RESPONSE = "OBSERVE_RESPONSE"
    COMPARE_RESOURCE_ACCESS = "COMPARE_RESOURCE_ACCESS"
    PROBE_PARAMETER = "PROBE_PARAMETER"
    COMPARE_ROLE_ACCESS = "COMPARE_ROLE_ACCESS"
    OBSERVE_GUEST_ENVIRONMENT = "OBSERVE_GUEST_ENVIRONMENT"
    # Phase 6.19B: a NON-target, read-only environment probe asking only "which
    # OS user is this guest running as?". Like the kind above it is not an F3
    # target action and is never produced by GuestActionMapper.
    OBSERVE_GUEST_IDENTITY = "OBSERVE_GUEST_IDENTITY"


# The single, deterministic, code-defined mapping. Keys are exactly F3's
# allowlist (asserted below), so every supported action has one operation and no
# unsupported action can be mapped.
_ACTION_TO_OPERATION: dict[str, GuestOperationKind] = {
    "observe.response": GuestOperationKind.OBSERVE_RESPONSE,
    "compare.resource_access": GuestOperationKind.COMPARE_RESOURCE_ACCESS,
    "probe.parameter": GuestOperationKind.PROBE_PARAMETER,
    "compare.role_access": GuestOperationKind.COMPARE_ROLE_ACCESS,
}
assert set(_ACTION_TO_OPERATION).issubset(ALLOWED_ACTION_TYPES), (
    "guest-operation mapping must cover F3 action allowlist")


@dataclass(frozen=True)
class GuestOperation:
    """A typed, already-gated intent to run ONE predefined operation.

    Structured identifiers and pre-approved parameters only. There is
    deliberately no command, argv, script, shell, env or payload field: this
    object cannot carry executable text. `kind` and `risk` are consistency-
    checked against F3, so a hand-built operation cannot disagree with the
    action it claims to be.
    """
    kind: GuestOperationKind
    action_type: str
    risk: ActionRisk
    session_id: str
    experiment_id: str
    target_ref: str | None = None
    parameters: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        validate_action_type(self.action_type)
        expected = _ACTION_TO_OPERATION.get(self.action_type)
        if expected is None:
            raise UnsupportedGuestActionError(
                f"no guest operation for action {self.action_type!r}")
        if self.kind is not expected:
            raise UnsupportedGuestActionError(
                f"operation kind {self.kind!r} does not match action "
                f"{self.action_type!r} (expected {expected!r})")
        if self.risk is not risk_for_action(self.action_type):
            raise UnsupportedGuestActionError(
                "operation risk does not match F3 risk for the action")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise UnsupportedGuestActionError("session_id is required and non-empty")
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise UnsupportedGuestActionError("experiment_id is required and non-empty")
        if self.target_ref is not None and (
                not isinstance(self.target_ref, str) or not self.target_ref.strip()):
            raise UnsupportedGuestActionError(
                "target_ref, when provided, must be a non-empty string")
        for pair in self.parameters:
            if (not isinstance(pair, tuple) or len(pair) != 2
                    or not isinstance(pair[0], str) or not isinstance(pair[1], str)):
                raise UnsupportedGuestActionError(
                    "parameters must be a tuple of (str, str) pairs")


@dataclass(frozen=True)
class GuestEnvironmentOperation:
    """A typed, credential-free, read-only guest self-observation.

    This is NOT an F3 target action: it has no target_ref, no parameters, no
    command and cannot scan anything. It carries only the fixed kind and the
    owning session, so there is nothing model-controlled to interpolate. It is
    the one operation Phase 6.7 gives a real vmrun path, precisely because it
    needs no guest credentials.
    """
    session_id: str
    kind: GuestOperationKind = GuestOperationKind.OBSERVE_GUEST_ENVIRONMENT

    def __post_init__(self) -> None:
        if self.kind is not GuestOperationKind.OBSERVE_GUEST_ENVIRONMENT:
            raise UnsupportedGuestActionError(
                "GuestEnvironmentOperation kind is fixed to OBSERVE_GUEST_ENVIRONMENT")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise UnsupportedGuestActionError("session_id is required and non-empty")


@dataclass(frozen=True)
class GuestIdentityOperation:
    """A typed, read-only request for the guest's OS identity (Phase 6.19B).

    NOT an F3 target action: no target_ref, no parameters, no command, no
    argument slots. It carries only the fixed kind plus the owning session and
    experiment, so there is nothing model- or target-controlled that could reach
    the command line.
    """
    session_id: str
    experiment_id: str
    kind: GuestOperationKind = GuestOperationKind.OBSERVE_GUEST_IDENTITY

    def __post_init__(self) -> None:
        if self.kind is not GuestOperationKind.OBSERVE_GUEST_IDENTITY:
            raise UnsupportedGuestActionError(
                "GuestIdentityOperation kind is fixed to OBSERVE_GUEST_IDENTITY")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise UnsupportedGuestActionError("session_id is required and non-empty")
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise UnsupportedGuestActionError("experiment_id is required and non-empty")


# A guest OS username: a short, strict POSIX-ish identifier. Anything else is
# refused, so arbitrary guest stdout can never become an "observation".
# \A/\Z, not ^/$: Python's "$" also matches just BEFORE a trailing newline,
# which would let "metehan\n" pass as a username (found in Phase 6.19C).
_USERNAME = re.compile(r"\A[A-Za-z0-9._][A-Za-z0-9._-]{0,63}\Z")


class InvalidGuestIdentity(UnsupportedGuestActionError):
    """The guest returned something that is not a plausible username. Fail
    closed rather than capturing arbitrary output."""


def validate_guest_username(value: object) -> str:
    """The single guest-username validator: a whole, bounded, POSIX-style token.
    Shared by every typed guest result so the rule can never drift."""
    if not isinstance(value, str) or not _USERNAME.match(value):
        raise InvalidGuestIdentity("guest identity is not a valid username")
    return value


@dataclass(frozen=True)
class GuestIdentityObservation:
    """Bounded, typed ENVIRONMENT metadata -- deliberately NOT a research
    Observation and NOT Evidence-eligible.

    It says which OS user the controlled guest runs as. It carries no security
    outcome, no target behaviour and no credential, so nothing downstream can
    turn it into Evidence, a Finding or hypothesis support on its own.
    """
    session_id: str
    experiment_id: str
    username: str
    kind: GuestOperationKind = GuestOperationKind.OBSERVE_GUEST_IDENTITY

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise UnsupportedGuestActionError("session_id is required and non-empty")
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise UnsupportedGuestActionError("experiment_id is required and non-empty")
        validate_guest_username(self.username)
        if self.kind is not GuestOperationKind.OBSERVE_GUEST_IDENTITY:
            raise UnsupportedGuestActionError("kind is fixed to OBSERVE_GUEST_IDENTITY")


class GuestActionMapper:
    """Deterministically maps a validated F3 action to a typed GuestOperation.

    The model's only influence is choosing WHICH existing action; the operation
    kind, its risk and the absence of any command are all decided here in code.
    """

    def to_operation(self, action_type: str, *, session_id: str, experiment_id: str,
                     target_ref: str | None = None,
                     parameters: dict[str, str] | None = None) -> GuestOperation:
        validate_action_type(action_type)  # unknown action fails closed here
        kind = _ACTION_TO_OPERATION.get(action_type)
        if kind is None:  # defence in depth; the allowlist assertion guarantees this
            raise UnsupportedGuestActionError(
                f"no guest operation for action {action_type!r}")
        params: tuple[tuple[str, str], ...] = ()
        if parameters is not None:
            for key, value in parameters.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    raise UnsupportedGuestActionError(
                        "parameters must map str -> str")
            params = tuple(sorted(parameters.items()))
        return GuestOperation(
            kind=kind, action_type=action_type, risk=risk_for_action(action_type),
            session_id=session_id, experiment_id=experiment_id,
            target_ref=target_ref, parameters=params)


class GuestOperationTransport(abc.ABC):
    """Carries a typed GuestOperation toward the guest. One typed method; there
    is no `run(command)` / `exec(str)` / `shell(str)` on this interface."""

    @abc.abstractmethod
    def execute(self, operation: GuestOperation) -> ChannelResult:
        ...


class FailClosedGuestTransport(GuestOperationTransport):
    """The default, safe transport: refuses every typed operation, does no I/O.
    This is what keeps guest execution disabled in this phase."""

    def execute(self, operation: GuestOperation) -> ChannelResult:
        if not isinstance(operation, GuestOperation):
            raise UnsupportedGuestActionError(
                f"execute requires a GuestOperation; got {type(operation).__name__}")
        raise ControlChannelClosedError(
            "guest operation execution is disabled in this phase; no command "
            "runs in the guest")
