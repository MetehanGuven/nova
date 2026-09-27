"""Static guest program / argument allowlist (Phase 6.10) -- selection only.

Defines, in code, the ONLY programs and argument shapes a future VMware guest
execution may ever use -- and executes nothing. It is a typed program-SELECTION
boundary, independent of scope, authorization, approval, budget, resource,
credentials, VM lifecycle and networking. It is not wired to any execution path.

Why arbitrary execution is structurally impossible here:

* The executable path and the argument STRUCTURE are code-defined per operation
  kind. A caller supplies neither: `build_argv` takes only a GuestOperationKind
  and a typed parameter dict (pure DATA), never an executable, argv, shell
  string, interpreter or environment.
* Parameter VALUES are validated by a strict allowlist of characters (not a
  generic shell-escaper). Anything with shell metacharacters, separators,
  substitutions, whitespace, control characters or a leading '-' (option
  injection) is rejected, as are unexpected/missing parameter names.
* The programs registered here are harmless internal PLACEHOLDERS ("noop-*"),
  not real security tools. No nmap/ffuf/curl/sqlmap/bash/python/etc. appears.
* The allowlist is a private dict exposed only as a read-only mapping, so it
  cannot be mutated at runtime.

This module imports no subprocess, os, socket, ssh or vmrun API and does no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType

from .guest_actions import GuestOperationKind


class GuestProgramError(ValueError):
    """Base for allowlist failures."""


class UnknownGuestProgramError(GuestProgramError):
    """The operation kind is not in the static allowlist, or is not a
    GuestOperationKind at all. Fail closed."""


class ParameterRejected(GuestProgramError):
    """A parameter name/count/type/value did not satisfy the strict schema."""


# Strict value allowlist: must start alphanumeric (blocks leading '-' option
# injection and empty values), then a small safe set. This rejects spaces, shell
# metacharacters, separators, substitutions, quotes, slashes, newlines and other
# control characters -- all fail closed.
# \A/\Z so a trailing newline cannot slip into an argv element.
_SAFE_VALUE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:@-]*\Z")
_MAX_VALUE_LEN = 256


@dataclass(frozen=True)
class _Slot:
    """A typed placeholder in an argv template, filled from a named parameter."""
    name: str


@dataclass(frozen=True)
class GuestProgramSpec:
    """An immutable approved program specification.

    `executable` and `argv_template` are fixed in code. `slots` names the typed
    parameter values the template expects -- and nothing else may be supplied.
    """
    kind: GuestOperationKind
    executable: str
    argv_template: tuple[object, ...]          # literal str tokens and _Slot()s
    slots: tuple[_Slot, ...] = ()

    @property
    def slot_names(self) -> tuple[str, ...]:
        return tuple(s.name for s in self.slots)


@dataclass(frozen=True)
class ResolvedGuestArgv:
    """An immutable, fully-resolved argv for a selected program. Still not a
    permission to run: nothing in this module executes it."""
    kind: GuestOperationKind
    argv: tuple[str, ...]

    def as_list(self) -> list[str]:
        return list(self.argv)


# Harmless, internal placeholder programs -- NOT real tools, and never executed.
_ALLOWLIST: dict[GuestOperationKind, GuestProgramSpec] = {
    GuestOperationKind.OBSERVE_RESPONSE: GuestProgramSpec(
        # Phase 6.16: the one safe, harmless, zero-argument real guest program
        # used to prove the controlled execution chain end-to-end. /bin/true
        # changes nothing, opens nothing, reads nothing -- it only exits 0. Its
        # path is static and allowlisted; a caller/model cannot choose it.
        kind=GuestOperationKind.OBSERVE_RESPONSE,
        executable="/bin/true",
        argv_template=(),
    ),
    GuestOperationKind.COMPARE_RESOURCE_ACCESS: GuestProgramSpec(
        kind=GuestOperationKind.COMPARE_RESOURCE_ACCESS,
        executable="/opt/nova-lab/noop-compare-resource",
        argv_template=("--resource", _Slot("resource_id")),
        slots=(_Slot("resource_id"),),
    ),
    GuestOperationKind.PROBE_PARAMETER: GuestProgramSpec(
        kind=GuestOperationKind.PROBE_PARAMETER,
        executable="/opt/nova-lab/noop-probe",
        argv_template=("--param", _Slot("parameter_name")),
        slots=(_Slot("parameter_name"),),
    ),
    GuestOperationKind.COMPARE_ROLE_ACCESS: GuestProgramSpec(
        kind=GuestOperationKind.COMPARE_ROLE_ACCESS,
        executable="/opt/nova-lab/noop-compare-role",
        argv_template=("--role", _Slot("role_id")),
        slots=(_Slot("role_id"),),
    ),
    GuestOperationKind.OBSERVE_GUEST_IDENTITY: GuestProgramSpec(
        # Phase 6.19B: the first real read-only guest tool. `whoami` reports the
        # guest's own OS user; it touches no target, opens no socket and takes
        # NO arguments -- there are no slots, so nothing model- or
        # target-derived can ever reach its command line.
        kind=GuestOperationKind.OBSERVE_GUEST_IDENTITY,
        executable="/usr/bin/whoami",
        argv_template=(),
    ),
}

# Read-only view: the allowlist cannot be extended or replaced at runtime.
ALLOWLIST: MappingProxyType[GuestOperationKind, GuestProgramSpec] = MappingProxyType(_ALLOWLIST)


def resolve_program(kind: GuestOperationKind) -> GuestProgramSpec:
    """Return the static spec for a kind, or fail closed. A non-kind or an
    unmapped kind (e.g. OBSERVE_GUEST_ENVIRONMENT, which runs no guest program)
    is rejected."""
    if not isinstance(kind, GuestOperationKind):
        raise UnknownGuestProgramError(
            f"expected a GuestOperationKind; got {type(kind).__name__}")
    spec = _ALLOWLIST.get(kind)
    if spec is None:
        raise UnknownGuestProgramError(f"no allowlisted guest program for {kind!r}")
    return spec


def _validate_value(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ParameterRejected(f"parameter {name!r} must be a string")
    if len(value) > _MAX_VALUE_LEN:
        raise ParameterRejected(f"parameter {name!r} exceeds the length limit")
    if not _SAFE_VALUE.match(value):
        # Do not echo the offending value: it may be hostile, and keeping it out
        # of the message avoids any log/exception injection surface.
        raise ParameterRejected(f"parameter {name!r} contains disallowed characters")
    return value


def build_argv(kind: GuestOperationKind,
               parameters: dict[str, str] | None = None) -> ResolvedGuestArgv:
    """Resolve the static program and fill its typed slots with validated DATA.

    The caller supplies only `parameters` (name -> value); the executable and
    argument structure come entirely from the static spec. Unknown/missing
    parameter names, wrong counts, wrong types and unsafe values all fail closed.
    """
    spec = resolve_program(kind)
    params = dict(parameters or {})

    provided = set(params)
    expected = set(spec.slot_names)
    if provided != expected:
        raise ParameterRejected(
            f"parameters {sorted(provided)} do not match the required slots "
            f"{sorted(expected)} for {kind.value}")

    argv: list[str] = [spec.executable]
    for token in spec.argv_template:
        if isinstance(token, _Slot):
            argv.append(_validate_value(token.name, params[token.name]))
        else:
            argv.append(token)                 # code-defined literal (e.g. a flag)
    return ResolvedGuestArgv(kind=kind, argv=tuple(argv))
