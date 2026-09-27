"""Typed guest execution PREPARATION pipeline (Phase 6.11) -- no execution.

Composes the pieces that already exist into one fail-closed, immutable object
that describes what a future guest execution WOULD run -- and runs nothing:

    GuestOperation
      -> static guest_program_allowlist (program selection + strict argv DATA)
      -> VmrunCredentialBoundary (scoped credential -> ephemeral argv fragment)
      -> PreparedGuestExecution (immutable, leak-resistant)
      -> [NO EXECUTION]

It is purely compositional. It introduces no new credential mechanism, no
program selection of its own, and no command runner. It imports no subprocess,
os, socket, vmrun or ssh primitive and performs no I/O, no DB write and no audit
write.

Safety properties carried by construction:

* Program and argv STRUCTURE come only from the static allowlist; the caller
  supplies neither an executable, argv, flags, interpreter, shell nor
  environment. Parameter VALUES are validated by the allowlist's strict schema.
* Credentials are obtained only through the existing VmrunCredentialBoundary,
  and only when `prepare()` is explicitly called -- never at import,
  construction, readiness or program resolution. The default NullCredential
  provider makes `prepare()` fail closed.
* The preparation object never stores a raw password, a GuestCredential, the
  provider or any callable. If it carries the ephemeral CredentialArgvFragment,
  that object keeps its own leak-resistant, immutable behaviour, and the secret
  is reachable only through the explicit `reveal_credential_argv()`.
"""
from __future__ import annotations

from ..core.redaction import REDACTED
from .guest_actions import GuestIdentityOperation, GuestOperation, GuestOperationKind
from .guest_credentials import CredentialError, GuestCredentialRequest
from .guest_program_allowlist import build_argv
from .vmrun_credential_boundary import CredentialArgvFragment, VmrunCredentialBoundary


class GuestPreparationError(ValueError):
    """The preparation inputs did not validate (wrong types, or the wrong kind
    of credential boundary). Fail closed."""


class PreparedGuestExecution:
    """Immutable, leak-resistant description of a future guest execution.

    Holds only non-secret metadata plus the ephemeral credential argv fragment.
    No provider, no GuestCredential, no callable, no shell, no environment, no
    arbitrary executable. Not a dataclass, so no field-dumping repr can leak the
    fragment.
    """

    __slots__ = ("_session_id", "_experiment_id", "_kind", "_program_argv",
                 "_credential_fragment")

    def __init__(self, *, session_id: str, experiment_id: str,
                 kind: GuestOperationKind, program_argv: tuple[str, ...],
                 credential_fragment: CredentialArgvFragment) -> None:
        if not isinstance(credential_fragment, CredentialArgvFragment):
            raise GuestPreparationError("credential_fragment must be a CredentialArgvFragment")
        object.__setattr__(self, "_session_id", session_id)
        object.__setattr__(self, "_experiment_id", experiment_id)
        object.__setattr__(self, "_kind", kind)
        object.__setattr__(self, "_program_argv", tuple(program_argv))
        object.__setattr__(self, "_credential_fragment", credential_fragment)

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def experiment_id(self) -> str:
        return self._experiment_id

    @property
    def kind(self) -> GuestOperationKind:
        return self._kind

    def program_argv(self) -> list[str]:
        """The non-secret selected program + validated DATA arguments."""
        return list(self._program_argv)

    def reveal_credential_argv(self) -> list[str]:
        """The ephemeral credential argv fragment. The one intended reader is the
        future low-level vmrun adapter; never log this value."""
        return self._credential_fragment.reveal_argv()

    # --- immutability + leak resistance -------------------------------------

    def __setattr__(self, key: str, value: object) -> None:
        raise AttributeError("PreparedGuestExecution is immutable")

    def __delattr__(self, key: str) -> None:
        raise AttributeError("PreparedGuestExecution is immutable")

    def __repr__(self) -> str:
        return (f"PreparedGuestExecution(kind={self._kind.value}, "
                f"session_id={self._session_id!r}, "
                f"program_argv={list(self._program_argv)!r}, credential={REDACTED})")

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return self.__repr__()

    def __reduce__(self):
        raise CredentialError("PreparedGuestExecution must not be serialised")

    def __getstate__(self):
        raise CredentialError("PreparedGuestExecution must not be serialised")

    def __copy__(self):
        raise CredentialError("PreparedGuestExecution must not be copied")

    def __deepcopy__(self, memo):
        raise CredentialError("PreparedGuestExecution must not be copied")


class GuestExecutionPreparer:
    """Builds a PreparedGuestExecution from a typed GuestOperation. Holds the
    credential boundary (not the provider directly); acquires credentials only
    inside `prepare()`."""

    def __init__(self, credential_boundary: VmrunCredentialBoundary) -> None:
        if not isinstance(credential_boundary, VmrunCredentialBoundary):
            raise GuestPreparationError(
                "credential_boundary must be a VmrunCredentialBoundary")
        self._boundary = credential_boundary

    def prepare(self, operation: GuestOperation) -> PreparedGuestExecution:
        """Select the static program, validate argv DATA, acquire the credential
        argv fragment through the existing boundary, and package it -- fail
        closed at every step. Executes nothing."""
        if not isinstance(operation, GuestOperation):
            raise GuestPreparationError(
                f"prepare requires a GuestOperation; got {type(operation).__name__}")

        # 1-2) Program selection + strict typed argv DATA (allowlist owns this;
        # unknown kind / invalid parameters fail closed here).
        resolved = build_argv(operation.kind, dict(operation.parameters))

        # 3) Credential ONLY through the existing boundary. Null provider raises
        # here (fail closed) before any preparation object is built.
        request = GuestCredentialRequest(session_id=operation.session_id)
        fragment = self._boundary.build_credential_argv(request)

        # 4) Immutable, leak-resistant packaging. No execution.
        return PreparedGuestExecution(
            session_id=operation.session_id, experiment_id=operation.experiment_id,
            kind=operation.kind, program_argv=resolved.argv,
            credential_fragment=fragment)

    def prepare_identity(self, operation: GuestIdentityOperation) -> PreparedGuestExecution:
        """Same pipeline for the typed, argument-less guest identity probe.

        Reuses the static allowlist and the existing credential boundary; it
        simply has no parameters to validate, because the operation carries none.
        Executes nothing.
        """
        if not isinstance(operation, GuestIdentityOperation):
            raise GuestPreparationError(
                f"prepare_identity requires a GuestIdentityOperation; got "
                f"{type(operation).__name__}")
        resolved = build_argv(operation.kind)          # no parameters, by design
        request = GuestCredentialRequest(session_id=operation.session_id)
        fragment = self._boundary.build_credential_argv(request)
        return PreparedGuestExecution(
            session_id=operation.session_id, experiment_id=operation.experiment_id,
            kind=operation.kind, program_argv=resolved.argv,
            credential_fragment=fragment)
