"""Guest credential abstraction (Phase 6.8) -- typed, fail-closed, no I/O.

A future phase will need a guest credential (VMware Tools -gu/-gp) to run an
in-guest program. This module designs the ONLY shape such a credential may take,
so that a secret can never leak into pipeline state, audit, evidence, logs or a
result. It implements NO real source: the only provider here refuses.

Design rules enforced structurally, not by convention:

* The secret never travels as pipeline data. `GuestCredentialRequest` -- the
  thing the pipeline may carry -- names WHICH credential is needed and for what
  purpose. It has no secret field.
* The secret is only ever handed to a tightly-scoped consumer callback via
  `GuestCredentialProvider.use(request, consumer)`. It is never RETURNED up the
  stack, so it cannot be assigned into an Experiment, an ExecutionRequest, a
  GuestOperation, an audit detail or a ChannelResult.
* `GuestCredential` is leak-resistant by construction: its repr/str/format are
  redacted, and it refuses to be pickled or deep-copied, so it cannot be
  serialised into a checkpoint. The secret is readable only through the
  explicit, greppable `reveal()` method, intended solely for the credential
  boundary.
* Arbitrary injection fails closed: a consuming boundary must be handed a real
  `GuestCredentialProvider` (type-checked), never a raw string, dict or
  callable, and the default provider yields nothing.

This module imports no os, subprocess, socket, ssh or keychain primitive and
performs no I/O whatsoever.
"""
from __future__ import annotations

import abc
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import TypeVar

from ..core.redaction import REDACTED

T = TypeVar("T")


class CredentialError(RuntimeError):
    """Base for credential failures."""


class CredentialUnavailableError(CredentialError):
    """No credential could be provided. The null/default provider always raises
    this: fail closed, never fail open."""


class UnsafeCredentialProviderError(TypeError):
    """Something that is not a GuestCredentialProvider was offered where a
    provider is required. Credentials are not caller-pluggable with arbitrary
    objects, callables or strings."""


class CredentialPurpose(str, Enum):
    """Why a credential is needed. Fixed vocabulary; the only purpose in this
    phase is running a statically-defined program in the guest."""
    GUEST_PROGRAM_EXECUTION = "guest_program_execution"


@dataclass(frozen=True)
class GuestCredentialRequest:
    """What the pipeline may carry: a NAME for a needed credential, never the
    credential. No secret, username or password field exists here."""
    session_id: str
    purpose: CredentialPurpose = CredentialPurpose.GUEST_PROGRAM_EXECUTION

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise CredentialError("session_id is required and non-empty")
        if not isinstance(self.purpose, CredentialPurpose):
            raise CredentialError("purpose must be a CredentialPurpose")


class GuestCredential:
    """A leak-resistant holder for a resolved secret.

    Not a dataclass (dataclasses auto-generate a field-dumping repr). The secret
    is private, the repr/str/format are redacted, and pickling/copying are
    refused so it can never be serialised into a checkpoint or audit record.
    """

    __slots__ = ("_username", "_secret")

    def __init__(self, *, username: str, secret: str) -> None:
        if not isinstance(username, str) or not username.strip():
            raise CredentialError("username is required and non-empty")
        if not isinstance(secret, str) or secret == "":
            raise CredentialError("secret is required and non-empty")
        self._username = username
        self._secret = secret

    @property
    def username(self) -> str:
        return self._username

    def reveal(self) -> str:
        """Return the raw secret. The ONE intended reader is the credential
        boundary that builds the vmrun -gu/-gp argv; never log this value."""
        return self._secret

    # --- leak resistance ----------------------------------------------------

    def __repr__(self) -> str:
        return f"GuestCredential(username={self._username!r}, secret={REDACTED})"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return self.__repr__()

    def __reduce__(self):  # blocks pickle
        raise CredentialError("GuestCredential must not be serialised")

    def __getstate__(self):  # blocks pickle/copy
        raise CredentialError("GuestCredential must not be serialised")

    def __copy__(self):
        raise CredentialError("GuestCredential must not be copied")

    def __deepcopy__(self, memo):
        raise CredentialError("GuestCredential must not be copied")


class GuestCredentialProvider(abc.ABC):
    """Resolves a credential and hands it ONLY to a scoped consumer.

    `use` never returns the credential; it returns whatever the consumer
    returns. Implementations must not persist or log the secret.
    """

    @abc.abstractmethod
    def use(self, request: GuestCredentialRequest,
            consumer: Callable[[GuestCredential], T]) -> T:
        ...


class NullCredentialProvider(GuestCredentialProvider):
    """The default, safe provider: no credential source is configured, so every
    request fails closed. The consumer is never invoked."""

    def use(self, request: GuestCredentialRequest,
            consumer: Callable[[GuestCredential], T]) -> T:
        if not isinstance(request, GuestCredentialRequest):
            raise CredentialError(
                f"use requires a GuestCredentialRequest; got {type(request).__name__}")
        if not callable(consumer):
            raise CredentialError("consumer must be callable")
        raise CredentialUnavailableError(
            "no guest credential source is configured; refusing (fail closed)")


def require_provider(obj: object) -> GuestCredentialProvider:
    """Fail-closed guard for the future credential boundary: only a real
    GuestCredentialProvider is accepted -- never a string, dict or callable."""
    if not isinstance(obj, GuestCredentialProvider):
        raise UnsafeCredentialProviderError(
            "a GuestCredentialProvider instance is required; arbitrary objects, "
            "callables or strings cannot supply credentials")
    return obj
