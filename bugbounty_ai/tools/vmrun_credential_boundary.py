"""Typed vmrun credential boundary SKELETON (Phase 6.9) -- no I/O, fail-closed.

The one job of this module: turn a resolved guest credential into the *ephemeral*
`["-gu", user, "-gp", password]` argv fragment a future low-level vmrun adapter
will need -- and nothing else. It runs no subprocess, calls no vmrun, adds no
runProgramInGuest/runScriptInGuest, and does not touch scope, approval, budget,
resource, execution, VM lifecycle or networking.

How it stays safe:

* The credential is obtained ONLY through the scoped-consumer API
  (`provider.use(request, consumer)`). The boundary never sees a raw secret
  outside that callback and never returns a `GuestCredential`.
* `-gu` and `-gp` are module constants generated here, never supplied by a
  caller or a model. The username/password come only from the provider's
  `GuestCredential`; nothing model-controlled can reach the argv.
* The default `NullCredentialProvider` makes every call fail closed: no argv is
  built with fake/empty/default credentials.
* The returned `CredentialArgvFragment` is leak-resistant like `GuestCredential`:
  immutable, redacted repr/str/format, and refuses pickling/copying so it cannot
  be serialised into a checkpoint, audit record or log.
"""
from __future__ import annotations

from ..core.redaction import REDACTED
from .guest_credentials import (
    CredentialError,
    GuestCredential,
    GuestCredentialProvider,
    GuestCredentialRequest,
    require_provider,
)

# Boundary-generated constants. NOT caller/model input.
_GU_FLAG = "-gu"
_GP_FLAG = "-gp"


class CredentialArgvFragment:
    """An ephemeral, immutable, leak-resistant carrier for the credential argv
    fragment. The raw fragment is readable only through the explicit, greppable
    `reveal_argv()`; everything else is redacted."""

    __slots__ = ("_argv",)

    def __init__(self, argv: tuple[str, ...]) -> None:
        object.__setattr__(self, "_argv", tuple(argv))

    @classmethod
    def _from_credential(cls, credential: GuestCredential) -> "CredentialArgvFragment":
        # The ONLY place the fragment is built. Flags are constants; user/secret
        # come from the provider-supplied credential, never from a caller.
        return cls((_GU_FLAG, credential.username, _GP_FLAG, credential.reveal()))

    def reveal_argv(self) -> list[str]:
        """Return a fresh copy of the argv fragment for the future vmrun adapter.
        The one intended reader; never log this value."""
        return list(self._argv)

    def __len__(self) -> int:
        return len(self._argv)

    # --- immutability + leak resistance -------------------------------------

    def __setattr__(self, key: str, value: object) -> None:
        raise AttributeError("CredentialArgvFragment is immutable")

    def __delattr__(self, key: str) -> None:
        raise AttributeError("CredentialArgvFragment is immutable")

    def __repr__(self) -> str:
        return f"CredentialArgvFragment(['-gu', {REDACTED}, '-gp', {REDACTED}])"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return self.__repr__()

    def __reduce__(self):
        raise CredentialError("CredentialArgvFragment must not be serialised")

    def __getstate__(self):
        raise CredentialError("CredentialArgvFragment must not be serialised")

    def __copy__(self):
        raise CredentialError("CredentialArgvFragment must not be copied")

    def __deepcopy__(self, memo):
        raise CredentialError("CredentialArgvFragment must not be copied")


class VmrunCredentialBoundary:
    """Builds the credential argv fragment from a provider, fail-closed.

    Does exactly one thing. It performs no action selection, no scope/approval/
    budget/resource checks, no execution, no VM lifecycle and no networking.
    """

    def __init__(self, provider: GuestCredentialProvider) -> None:
        # Fail-closed injection guard. No provider access happens here: this only
        # type-checks the provider, it never calls `use`.
        self._provider = require_provider(provider)

    def build_credential_argv(self, request: GuestCredentialRequest) -> CredentialArgvFragment:
        """Resolve the credential via the scoped-consumer API and return only the
        ephemeral argv fragment. With the Null provider this raises
        CredentialUnavailableError before any argv is built."""
        if not isinstance(request, GuestCredentialRequest):
            raise CredentialError(
                "build_credential_argv requires a GuestCredentialRequest; got "
                f"{type(request).__name__}")
        return self._provider.use(request, self._consume)

    @staticmethod
    def _consume(credential: GuestCredential) -> CredentialArgvFragment:
        if not isinstance(credential, GuestCredential):
            raise CredentialError("provider must supply a GuestCredential")
        return CredentialArgvFragment._from_credential(credential)
