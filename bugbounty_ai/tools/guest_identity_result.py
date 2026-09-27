"""Guest identity RESULT adapter (Phase 6.19C) -- pure transformation, no I/O.

Converts the bounded result of the ONE fixed `whoami` execution into a typed
`GuestIdentityObservation`, and refuses everything else. It executes nothing,
spawns no subprocess, calls no vmrun, touches no Keychain and reaches no network:
it only inspects an already-produced `VmrunProgramResult`.

The stdout contract is deliberately narrow. `whoami` prints exactly one username
followed by a single newline, so this adapter:

* removes AT MOST ONE trailing newline (the transport-level line terminator) --
  it does not strip arbitrary whitespace;
* then requires the remainder to be a whole, valid POSIX-style username
  (validated by GuestIdentityObservation itself).

It never searches, splits, tokenises or regex-scans for a username inside other
text, and never reads stderr or the exit code to infer identity. `metehan\\n` and
`metehan` are accepted; `metehan\\nextra`, `user: metehan`, `metehan other`,
whitespace-padded values and empty output are all rejected.
"""
from __future__ import annotations

from collections.abc import Sequence

from .guest_actions import GuestIdentityObservation, GuestIdentityOperation, GuestOperationKind
from .guest_program_allowlist import resolve_program

# Single source of truth: the executable the static allowlist assigns to this
# operation. Never hardcoded a second time.
EXPECTED_EXECUTABLE = resolve_program(GuestOperationKind.OBSERVE_GUEST_IDENTITY).executable
EXPECTED_ARGV: tuple[str, ...] = (EXPECTED_EXECUTABLE,)


class GuestIdentityResultError(ValueError):
    """The result does not satisfy the fixed identity-operation contract:
    wrong kind, wrong session/experiment, wrong executable or arguments, a
    failed run, or truncated output. Fail closed."""


def _normalise_stdout(raw: str) -> str:
    """Remove at most ONE trailing newline. No other whitespace handling."""
    if raw.endswith("\r\n"):
        return raw[:-2]
    if raw.endswith("\n"):
        return raw[:-1]
    return raw


def adapt_identity_result(result, *, operation: GuestIdentityOperation,
                          program_argv: Sequence[str]) -> GuestIdentityObservation:
    """Transform a successful fixed-`whoami` result into typed environment
    metadata. Raises rather than guessing."""
    # Import here so this module stays free of an import cycle with the adapter.
    from .vmrun_program_adapter import VmrunProgramResult

    if not isinstance(result, VmrunProgramResult):
        raise GuestIdentityResultError(
            f"expected a VmrunProgramResult; got {type(result).__name__}")
    if not isinstance(operation, GuestIdentityOperation):
        raise GuestIdentityResultError(
            f"expected a GuestIdentityOperation; got {type(operation).__name__}")

    # The result must belong to THIS typed operation.
    if result.kind is not GuestOperationKind.OBSERVE_GUEST_IDENTITY:
        raise GuestIdentityResultError("result is not an identity operation result")
    if result.session_id != operation.session_id:
        raise GuestIdentityResultError("result session does not match the operation")
    if result.experiment_id != operation.experiment_id:
        raise GuestIdentityResultError("result experiment does not match the operation")

    # Executable identity + "no arguments", checked against the static allowlist.
    if tuple(program_argv) != EXPECTED_ARGV:
        raise GuestIdentityResultError(
            "identity results are only accepted for the fixed, argument-less "
            "allowlisted executable")

    # A failed run establishes nothing. Identity is never inferred from the exit
    # code -- a zero exit is merely a precondition for looking at stdout at all.
    if result.timed_out or not result.success or result.exit_code != 0:
        raise GuestIdentityResultError("identity probe did not complete successfully")

    # Output must be complete, not truncated by the adapter's output bound.
    if result.stdout_bytes != len(result.stdout_preview or ""):
        raise GuestIdentityResultError("guest output was truncated; refusing to interpret")

    # stderr is NEVER consulted for identity.
    username = _normalise_stdout(result.stdout_preview or "")

    # GuestIdentityObservation validates the username itself (whole-token,
    # bounded, POSIX-style) and raises InvalidGuestIdentity otherwise.
    return GuestIdentityObservation(
        session_id=operation.session_id, experiment_id=operation.experiment_id,
        username=username)
