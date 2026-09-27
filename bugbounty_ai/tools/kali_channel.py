"""Kali control-channel SEAM (Phase 6.4) -- interface + null impl, zero I/O.

The channel is the ONLY place a future phase will let anything cross the
host<->guest boundary. Introducing the seam now, empty, lets that phase land a
real channel without touching the executor, the gates or the boundary -- exactly
how Phase 6.2 introduced the executor skeleton.

The surface is deliberately tiny and fully typed:

* One operation, `dispatch(ChannelRequest) -> ChannelResult`. No `run`, no
  `exec`, no `shell`, no `argv`, no `script`.
* `ChannelRequest` carries IDENTIFIERS and a validated F3 action type only. It
  has NO command string, NO argument list, NO callable and NO free-text payload,
  so model output can never be turned into a shell command through this type.
* No credential/secret field exists anywhere in this module.

This module performs no I/O and imports no subprocess, socket, ssh, requests,
urllib, os or shell primitive. `NullControlChannel` refuses every call, fail
closed, so the seam is inert until a real, separately-approved channel replaces
it.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass

from ..research.experiment import validate_action_type


class ControlChannelError(RuntimeError):
    """Base for every channel refusal/failure. A subclass of RuntimeError so
    callers can catch the whole family in one place."""


class ControlChannelClosedError(ControlChannelError):
    """The channel is not open for communication. The null channel raises this
    for every dispatch, and a real channel would raise it before connecting."""


class ChannelRequestError(ValueError):
    """The request metadata does not validate: unknown/invalid action type or a
    missing required identifier. Fail closed -- an invalid request cannot be
    constructed."""


class UnsafeChannelError(TypeError):
    """A caller tried to supply something that is not a KaliControlChannel
    (a callable, a look-alike, an arbitrary object). The channel is not
    caller-pluggable with dynamic handlers."""


@dataclass(frozen=True)
class ChannelRequest:
    """A typed, already-gated execution intent crossing toward the guest.

    Identifiers and a validated action type only. There is deliberately no
    command, argv, script, env or callable field: nothing here can carry an
    executable string, so this type cannot become an arbitrary-execution API.
    """
    session_id: str
    experiment_id: str
    action_type: str
    target_ref: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ChannelRequestError("session_id is required and non-empty")
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise ChannelRequestError("experiment_id is required and non-empty")
        # F3 stays the single authority on what an action even is.
        validate_action_type(self.action_type)
        if self.target_ref is not None and (
                not isinstance(self.target_ref, str) or not self.target_ref.strip()):
            raise ChannelRequestError(
                "target_ref, when provided, must be a non-empty string")


@dataclass(frozen=True)
class ChannelResult:
    """What a channel would return for a dispatched request. Typed and small;
    the null channel never produces one (it refuses before returning)."""
    outcome: str
    detail: str


class KaliControlChannel(abc.ABC):
    """The narrow host<->guest seam. One typed operation, and it grants nothing
    on its own: a real channel still sits downstream of every gate."""

    @abc.abstractmethod
    def dispatch(self, request: ChannelRequest) -> ChannelResult:
        """Carry an already-gated, typed intent to the guest and return a typed
        result. Implementations must NOT accept or build a command string."""
        ...


class NullControlChannel(KaliControlChannel):
    """The default, safe channel: refuses every dispatch, does no I/O, holds no
    connection, client or secret. It is what keeps the seam inert."""

    def dispatch(self, request: ChannelRequest) -> ChannelResult:
        # Validate the request type for a clear failure, then refuse -- before
        # anything could reach a socket, a subprocess or the guest.
        if not isinstance(request, ChannelRequest):
            raise ChannelRequestError(
                "dispatch requires a ChannelRequest; got "
                f"{type(request).__name__}")
        raise ControlChannelClosedError(
            "NullControlChannel refuses all communication: no Kali channel is "
            "enabled in this phase and no I/O is performed")
