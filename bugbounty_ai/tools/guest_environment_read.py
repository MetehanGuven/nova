"""Typed guest ENVIRONMENT read boundary (Phase 6.19H) -- read-only, narrow.

The one production path for `vmrun readVariable <vmx> guestEnv USER`, verified
against the real lab in Phase 6.19G. It reads a single, code-fixed environment
variable and returns typed metadata. It runs no guest program, copies no file,
opens no shell and installs nothing in the guest.

What is fixed in code and therefore not choosable by a caller or a model:

* the subcommand -- a separate allowlist containing only `readVariable`, kept
  apart from the credential-free channel allowlist (checkToolsState /
  getGuestIPAddress) so a credentialed read can never be confused with them;
* the scope -- `guestEnv` only. `guestVar` and `runtimeConfig` are not
  representable: the enum has no such member;
* the variable -- `USER` only, as an enum member, never a free string.

`GuestEnvironmentValue` is ENVIRONMENT METADATA, not a research Observation.
There is deliberately no conversion to Observation/Evidence/Finding here, and
it carries no `outcome`, so the Phase 6.19A classifier treats it as
"no security observation" wherever it is seen.

Credential handling is unchanged: the existing MacOSKeychainCredentialProvider
-> GuestCredential -> VmrunCredentialBoundary chain supplies the `-gu/-gp`
fragment, which is used only inside the argv and never stored, logged, or put
into the result or an exception.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .guest_actions import validate_guest_username
from .guest_credentials import GuestCredentialRequest
from .vmrun_credential_boundary import VmrunCredentialBoundary
from .vmware_kali_channel import VMwareChannelConfig

# A SEPARATE allowlist: these require guest credentials, unlike the channel's
# credential-free read-only subcommands. `writeVariable` is deliberately absent.
_VMRUN_GUEST_READ_SUBCOMMANDS = frozenset({"readVariable"})
_READ_VARIABLE = "readVariable"

_DEFAULT_TIMEOUT_S = 15
_MAX_TIMEOUT_S = 300
_MAX_OUTPUT_BYTES = 4096


class GuestEnvironmentReadError(RuntimeError):
    """The read did not satisfy the fixed contract. Fail closed."""


class GuestEnvironmentConfigError(GuestEnvironmentReadError):
    """Reader configuration/types did not validate."""


class CredentialLeakDetected(GuestEnvironmentReadError):
    """The guest credential appeared where it structurally must not (stderr).
    The result is refused rather than returned or scrubbed."""


class GuestEnvironmentScope(str, Enum):
    """Only the guest environment. `guestVar` and `runtimeConfig` are not
    members, so they cannot be selected, spelled or injected."""
    GUEST_ENV = "guestEnv"


class GuestEnvironmentVariable(str, Enum):
    """The code-fixed set of readable variables. Exactly one, for now."""
    USER = "USER"


@dataclass(frozen=True)
class GuestEnvironmentRead:
    """A typed request to read ONE allowlisted guest environment variable.

    `variable` is an enum member, never a free string, and the scope is fixed.
    There is no command, argv, executable or scope field a caller could set.
    """
    session_id: str
    experiment_id: str
    variable: GuestEnvironmentVariable = GuestEnvironmentVariable.USER

    @property
    def scope(self) -> GuestEnvironmentScope:
        return GuestEnvironmentScope.GUEST_ENV        # fixed in code

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise GuestEnvironmentReadError("session_id is required and non-empty")
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise GuestEnvironmentReadError("experiment_id is required and non-empty")
        if not isinstance(self.variable, GuestEnvironmentVariable):
            raise GuestEnvironmentReadError(
                "variable must be a GuestEnvironmentVariable member")


@dataclass(frozen=True)
class GuestEnvironmentValue:
    """Bounded, typed ENVIRONMENT metadata -- NOT a research Observation.

    It carries no security outcome and no credential. Nothing here converts it
    into an Observation, Evidence, a Finding or hypothesis support.
    """
    session_id: str
    experiment_id: str
    variable: GuestEnvironmentVariable
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise GuestEnvironmentReadError("session_id is required and non-empty")
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise GuestEnvironmentReadError("experiment_id is required and non-empty")
        if not isinstance(self.variable, GuestEnvironmentVariable):
            raise GuestEnvironmentReadError(
                "variable must be a GuestEnvironmentVariable member")
        if self.variable is GuestEnvironmentVariable.USER:
            # Reuse the single shared guest-username validator: whole token,
            # bounded, no whitespace, no control characters.
            validate_guest_username(self.value)
        else:  # pragma: no cover - unreachable while USER is the only member
            raise GuestEnvironmentReadError("no validator for this variable")


def _normalise(raw: str) -> str:
    """Remove AT MOST ONE trailing line terminator. No other whitespace
    handling, no splitting, no searching."""
    if raw.endswith("\r\n"):
        return raw[:-2]
    if raw.endswith("\n"):
        return raw[:-1]
    return raw


class GuestEnvironmentReader:
    """Performs the one allowlisted credentialed read through the existing
    subprocess boundary. Fail-closed by default: without an injected runner it
    executes nothing."""

    def __init__(self, *, config: VMwareChannelConfig,
                 credential_boundary: VmrunCredentialBoundary,
                 runner=None, timeout_s: int = _DEFAULT_TIMEOUT_S,
                 max_output_bytes: int = _MAX_OUTPUT_BYTES) -> None:
        from .vmrun_program_adapter import NullVmrunSubprocessRunner, VmrunSubprocessRunner

        if not isinstance(config, VMwareChannelConfig):
            raise GuestEnvironmentConfigError("config must be a VMwareChannelConfig")
        if not isinstance(credential_boundary, VmrunCredentialBoundary):
            raise GuestEnvironmentConfigError(
                "credential_boundary must be a VmrunCredentialBoundary")
        if runner is None:
            runner = NullVmrunSubprocessRunner()
        if not isinstance(runner, VmrunSubprocessRunner):
            raise GuestEnvironmentConfigError("runner must be a VmrunSubprocessRunner")
        if type(timeout_s) is not int or not (0 < timeout_s <= _MAX_TIMEOUT_S):
            raise GuestEnvironmentConfigError("timeout_s must be a finite int in (0, 300]")
        if type(max_output_bytes) is not int or not (0 < max_output_bytes <= _MAX_OUTPUT_BYTES):
            raise GuestEnvironmentConfigError("max_output_bytes out of range")
        self._config = config
        self._boundary = credential_boundary
        self._runner = runner
        self._timeout_s = timeout_s
        self._max_output_bytes = max_output_bytes

    def read(self, operation: GuestEnvironmentRead) -> GuestEnvironmentValue:
        """Read one allowlisted variable and return typed metadata."""
        if not isinstance(operation, GuestEnvironmentRead):
            raise GuestEnvironmentReadError(
                f"read requires a GuestEnvironmentRead; got {type(operation).__name__}")
        if _READ_VARIABLE not in _VMRUN_GUEST_READ_SUBCOMMANDS:  # pragma: no cover
            raise GuestEnvironmentReadError("subcommand is not allowlisted")

        credential = self._boundary.build_credential_argv(
            GuestCredentialRequest(session_id=operation.session_id)).reveal_argv()
        if (len(credential) != 4 or credential[0] != "-gu" or credential[2] != "-gp"):
            raise GuestEnvironmentReadError("credential argv fragment is malformed")
        secret = credential[3]

        # Auth flags MUST precede the command (vmrun requirement, Phase 6.18A).
        argv = [self._config.vmrun_path, *credential, _READ_VARIABLE,
                self._config.vmx_path, operation.scope.value, operation.variable.value]
        try:
            outcome = self._runner.run(argv, timeout_s=self._timeout_s)
        finally:
            del argv, credential          # drop the secret-bearing argv at once

        try:
            if outcome.timed_out:
                raise GuestEnvironmentReadError("guest environment read timed out")
            if outcome.exit_code != 0:
                # Never echo output into the error.
                raise GuestEnvironmentReadError(
                    f"guest environment read failed (exit {outcome.exit_code})")

            stdout = outcome.stdout or ""
            stderr = outcome.stderr or ""
            if len(stdout) > self._max_output_bytes:
                raise GuestEnvironmentReadError("guest output exceeded the bound")

            # Structurally the secret only ever lives in argv, never in output.
            # If it shows up in STDERR, something echoed it: refuse outright.
            # STDOUT is deliberately NOT checked this way -- for `guestEnv USER`
            # the value legitimately equals the account name, and if the
            # operator's password happens to equal it too (seen in Phase 6.19G),
            # substring-matching would destroy a valid result rather than
            # protect anything. The secret is never placed in the result either
            # way: only the validated variable value is.
            if secret and secret in stderr:
                raise CredentialLeakDetected(
                    "guest credential appeared in stderr; refusing the result")

            value = _normalise(stdout)
            return GuestEnvironmentValue(
                session_id=operation.session_id, experiment_id=operation.experiment_id,
                variable=operation.variable, value=value)
        finally:
            del secret
