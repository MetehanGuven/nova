"""Inbound typed commands from an untrusted UI (MVP step 1).

Every command is a frozen dataclass validated at construction: an invalid
command cannot exist. This is where UI input stops being untrusted TEXT and
becomes a typed request -- and nothing more. It is deliberately NOT where
security is decided: the engine re-validates everything independently
(ScopeGuard / ProgramPolicy for scope, the F3 action allowlist, the guest
program allowlist, the seven gates). Passing validation here grants nothing.

Structurally impossible through this boundary:

* a shell command, executable, argv, interpreter or environment -- no field
  exists for one;
* a vmx path, vmrun path, credential, password or API key -- likewise absent;
* a database connection or any callable;
* a backend chosen by raw string: `parse_backend` maps only "lab"/"kali" onto
  the existing ExecutionBackend enum and fails closed on anything else.

`target` and `scope` are validated only for SHAPE here. They never reach an
executor: the service turns them into the engine's typed ProgramPolicy /
ScopeRule objects, which remain the only scope authority. `objective` is human
text for display and is never interpreted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..tools.execution_backend import ExecutionBackend

# Bounds. Generous enough for real use, small enough that a UI cannot push
# unbounded text into the engine or the audit log.
MAX_TARGET_LEN = 2048         # a full URL, not just a host token
MAX_SCOPE_LEN = 253
MAX_OBJECTIVE_LEN = 2000
MAX_SESSION_ID_LEN = 128

# \A/\Z (never ^/$): "$" also matches just before a trailing newline, which
# would let "example.com\n" through (the Phase 6.19C anchor bug).
# A host/pattern token: no whitespace, no shell metacharacters, no control
# characters, and no leading '-' (option-injection shape).
_HOST_TOKEN = re.compile(r"\A[A-Za-z0-9*][A-Za-z0-9._:\-]{0,252}\Z")
_SESSION_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:@\-]{0,127}\Z")


class CommandValidationError(ValueError):
    """The UI supplied something this boundary will not turn into a command.
    Fail closed: no partially-valid command object is ever produced."""


def _require_text(name: str, value: object, *, max_len: int) -> str:
    if not isinstance(value, str):
        raise CommandValidationError(f"{name} must be a string")
    if not value.strip():
        raise CommandValidationError(f"{name} must not be empty")
    if len(value) > max_len:
        raise CommandValidationError(f"{name} exceeds {max_len} characters")
    # Control characters (including newlines/tabs) are never legitimate here and
    # would corrupt logs, audit records and argv-shaped values downstream.
    if any(ch < " " or ch == "\x7f" for ch in value):
        raise CommandValidationError(f"{name} contains control characters")
    return value


def _require_host_token(name: str, value: object, *, max_len: int) -> str:
    text = _require_text(name, value, max_len=max_len)
    if not _HOST_TOKEN.match(text):
        # Do not echo the offending value back: it is untrusted input.
        raise CommandValidationError(f"{name} is not a valid host/scope token")
    return text


def validate_session_id(value: object) -> str:
    """A session identifier the UI may reference. Shape only -- whether the
    session exists, and whether the caller may touch it, stays with the engine's
    own session isolation."""
    if not isinstance(value, str) or not value.strip():
        raise CommandValidationError("session_id must be a non-empty string")
    if len(value) > MAX_SESSION_ID_LEN:
        raise CommandValidationError("session_id is too long")
    if not _SESSION_ID.match(value):
        raise CommandValidationError("session_id has an invalid format")
    return value


# http/https/system are the only schemes a research target may carry. Everything else
# is refused rather than parsed -- a target is a place to look, never a way to
# reach a local file, a mail client or another arbitrary protocol.
_ALLOWED_TARGET_SCHEMES = ("http", "https", "system")
# A bare host (no scheme, no port). Reused for the host part of a URL too.
_HOST_ONLY = re.compile(r"\A[A-Za-z0-9*][A-Za-z0-9._-]{0,252}\Z")


@dataclass(frozen=True)
class ParsedTarget:
    """A research target decomposed into its parts. Pure description -- it grants
    no authorization; ProgramPolicy + ScopeRules + the seven gates still decide
    whether anything may be fetched."""
    scheme: str          # "http" | "https" | "system"
    host: str
    port: int | None
    path: str            # begins with "/", fragment dropped, query preserved
    raw: str

    @property
    def url(self) -> str:
        netloc = f"{self.host}:{self.port}" if self.port is not None else self.host
        return f"{self.scheme}://{netloc}{self.path}"


def parse_target(value: object) -> ParsedTarget:
    """Parse a user target into typed parts, or fail closed.

    Accepts an http/https/system URL (scheme, host, port and path are preserved) or a
    bare host / host:port token (defaults to http and path "/"). Refuses every
    other scheme (javascript:, data:, file:, blob:, ftp:, mailto:, tel:, ...),
    whitespace, control characters, and a malformed host or port. It makes NO
    authorization decision -- parsing "http://10.0.0.1/" does not make 10.0.0.1
    in scope.
    """
    text = _require_text("target", value, max_len=MAX_TARGET_LEN)
    if any(ch.isspace() for ch in text):
        raise CommandValidationError("target must not contain whitespace")

    lowered = text.lower()
    if lowered.startswith("http://") or lowered.startswith("https://") or lowered.startswith("system://"):
        try:
            parts = urlsplit(text)
            port = parts.port           # raises ValueError on a bad port
        except ValueError:
            raise CommandValidationError("target has an invalid port") from None
        host = parts.hostname
        if not host or not _HOST_ONLY.match(host):
            raise CommandValidationError("target has an invalid host")
        if port is not None and not (1 <= port <= 65535):
            raise CommandValidationError("target port is out of range")
        path = parts.path or "/"
        if parts.query:                 # keep the query; a fragment is dropped
            path = f"{path}?{parts.query}"
        return ParsedTarget(scheme=parts.scheme.lower(), host=host.lower(),
                            port=port, path=path, raw=text)

    if "://" in text:
        raise CommandValidationError(
            "target scheme is not supported; use http:// or https://")

    # No "://". A "word:rest" where rest is not a pure port is a scheme like
    # javascript:/data:/mailto: -- refused. "host:port" (rest all digits) is a
    # bare token and is accepted.
    if ":" in text:
        head, _, rest = text.partition(":")
        if not rest.isdigit():
            raise CommandValidationError(
                "target scheme is not supported; use http:// or https://")
        port_val = int(rest)
        if not (1 <= port_val <= 65535):
            raise CommandValidationError("target port is out of range")
        if not _HOST_ONLY.match(head):
            raise CommandValidationError("target has an invalid host")
        return ParsedTarget(scheme="http", host=head.lower(), port=port_val,
                            path="/", raw=text)

    if not _HOST_ONLY.match(text):
        raise CommandValidationError("target is not a valid host or URL")
    return ParsedTarget(scheme="http", host=text.lower(), port=None,
                        path="/", raw=text)


def parse_backend(value: object) -> ExecutionBackend:
    """Map an inbound JSON value onto the EXISTING typed backend enum.

    Only the exact members are accepted. Anything else -- another string, an
    enum look-alike, None, a number -- fails closed. There is no default and no
    fallback: a UI that sends nonsense gets a refusal, not LAB by accident.
    """
    if isinstance(value, ExecutionBackend):
        return value
    if not isinstance(value, str):
        raise CommandValidationError("backend must be 'lab' or 'kali'")
    try:
        return ExecutionBackend(value)
    except ValueError:
        raise CommandValidationError("backend must be 'lab' or 'kali'") from None


@dataclass(frozen=True)
class CreateResearch:
    """Start a new research session. Carries description only -- no execution
    parameters, no tool choice, no credential."""
    target: str
    objective: str
    scope: str
    backend: ExecutionBackend = ExecutionBackend.LAB

    def __post_init__(self) -> None:
        # target may be a full http/https URL or a bare host token; parse_target
        # validates it and rejects unsupported schemes. The raw string is kept
        # (the service re-parses it when building the research spec at start).
        parse_target(self.target)
        object.__setattr__(self, "target",
                           _require_text("target", self.target,
                                         max_len=MAX_TARGET_LEN))
        object.__setattr__(self, "scope",
                           _require_host_token("scope", self.scope,
                                               max_len=MAX_SCOPE_LEN))
        object.__setattr__(self, "objective",
                           _require_text("objective", self.objective,
                                         max_len=MAX_OBJECTIVE_LEN))
        if not isinstance(self.backend, ExecutionBackend):
            raise CommandValidationError(
                "backend must be an ExecutionBackend member; use parse_backend()")

    @classmethod
    def from_input(cls, *, target: object, objective: object, scope: object,
                   backend: object = "lab") -> "CreateResearch":
        """Build from raw, untrusted UI values (e.g. decoded JSON)."""
        return cls(target=target, objective=objective, scope=scope,   # type: ignore[arg-type]
                   backend=parse_backend(backend))


@dataclass(frozen=True)
class StartResearch:
    session_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "session_id", validate_session_id(self.session_id))


@dataclass(frozen=True)
class StopResearch:
    session_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "session_id", validate_session_id(self.session_id))


@dataclass(frozen=True)
class EmergencyStop:
    """Engage the EXISTING emergency stop. Carries no override, no force flag
    and no reason supplied by the UI beyond the session it targets."""
    session_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "session_id", validate_session_id(self.session_id))
