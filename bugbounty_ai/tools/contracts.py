"""Controlled Tool Contract & Types (Step 28) -- control plane only.

Provides typed, deterministic, and bounded contracts for tool requests and results:

    ToolRequest -> Contract Validation -> ExecutionBoundary -> 7 Gates -> Runner -> ToolResult

Non-negotiable architectural boundaries:
- AI advisory, deterministic control authoritative.
- AI has zero execution authority and cannot choose tools, alter contracts, or bypass gates.
- ToolRequest is immutable (frozen) and carries typed identifiers and bounded parameters only.
- Arbitrary command strings, shell invocations, and executable paths are strictly rejected.
- Direct execution without ExecutionBoundary is impossible (ExecutionBoundaryRequiredError).
- This module imports nothing that can execute code, touch sockets, run subprocesses, or access networks.
"""
from __future__ import annotations

import types
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from ..research.experiment import (
    ALLOWED_ACTION_TYPES,
    InvalidActionType,
    validate_action_type,
)

_NS = uuid.UUID("3c8e4f1a-7b2d-4e9f-8a0b-1c2d3e4f5a6b")

# Ceiling limits for bounded contract enforcement
MAX_PARAM_COUNT = 10
MAX_PARAM_VALUE_LEN = 2048
MAX_OUTPUT_BYTES = 1024 * 1024  # 1 MiB ceiling
MAX_METADATA_ITEMS = 50

# Banned keywords in parameters (arbitrary command / script / browser smuggling guard)
BANNED_PARAMETER_KEYS: frozenset[str] = frozenset({
    "command", "cmd", "shell", "exec", "argv", "script", "bash",
    "sh", "powershell", "eval", "system", "spawn", "code", "run",
    "javascript", "cdp_command", "browser_args", "evaluate", "execute_script",
    "execute_async_script", "raw_http", "cookies", "headers", "proxy",
})

BANNED_COMMAND_PREFIXES: tuple[str, ...] = (
    "/bin/", "/usr/bin/", "/usr/local/bin/", "sh ", "sh -c", "bash ", "bash -c",
    "cmd.exe", "powershell", "nc ", "nc -e", "netcat", "rm -rf", "curl ", "wget ",
    "javascript:", "data:", "file:", "chrome:", "about:",
)


# --- Error Taxonomy ---------------------------------------------------------

class ToolContractError(Exception):
    """Base exception for all tool contract and adapter boundary violations."""


class UnsupportedToolError(ToolContractError):
    """Tool identity is unknown, unregistered, or unsupported."""


class UnsupportedActionError(ToolContractError):
    """Action type is unknown, unallowlisted, or not supported by the tool."""


class MalformedRequestError(ToolContractError):
    """Request structure is invalid: missing required fields, unknown parameter keys,
    illegal values, or control characters."""


class InvalidContractError(ToolContractError):
    """Contract specification is internally inconsistent or capability mismatch."""


class ExecutionBoundaryRequiredError(ToolContractError):
    """Direct execution without ExecutionBoundary and gate pipeline is strictly forbidden."""


class ExecutionRejectedError(ToolContractError):
    """Execution intent was rejected by the boundary or downstream gate pipeline."""


class BoundedOutputExceededError(ToolContractError):
    """Output payload or metadata exceeds hard size or byte ceilings."""


# --- Tool Identity ----------------------------------------------------------

class ToolIdentity(str, Enum):
    """Canonical tool identities. Declaring an identity grants no execution authority."""
    HTTP_OBSERVER = "http_observer"
    LAB_OBSERVER = "lab.observer"
    LAB_PARAMETER_PROBE = "lab.parameter-probe"
    LAB_RESOURCE_COMPARE = "lab.resource-compare"
    LAB_ROLE_COMPARE = "lab.role-compare"
    KALI = "kali"
    BURP = "burp"
    BROWSER = "browser"
    LAB_SIMULATOR = "lab_simulator"


BROWSER_ACTION_ALLOWED_PARAMETERS: dict[str, frozenset[str]] = {
    "browser.observe": frozenset({"url", "timeout_s", "max_response_bytes"}),
    "browser.navigate": frozenset({"target_ref", "url", "timeout_s"}),
    "browser.form_input": frozenset({"field", "value", "form_selector", "action_url", "submit", "timeout_s"}),
    "browser.click": frozenset({"selector", "destination_url", "href", "timeout_s"}),
    "browser.screenshot": frozenset({"label", "timeout_s", "full_page"}),
}


# Allowed parameter keys per allowlisted action type
ACTION_ALLOWED_PARAMETERS: dict[str, frozenset[str]] = {
    "observe.response": frozenset({"method", "url", "timeout_s", "max_response_bytes"}),
    "probe.parameter": frozenset({"param_name", "param_value", "probe_type"}),
    "compare.resource_access": frozenset({"resource_a", "resource_b", "comparator"}),
    "compare.role_access": frozenset({"role_a", "role_b", "endpoint"}),
    **BROWSER_ACTION_ALLOWED_PARAMETERS,
}


def request_id_for(session_id: str, experiment_id: str, tool_id: str, action_type: str) -> str:
    """Deterministic request identity for correlation and tracing only.
    Does NOT replace experiment_id or idempotency_key."""
    return str(uuid.uuid5(_NS, f"{session_id}|{experiment_id}|{tool_id}|{action_type}"))


# --- Typed Tool Request -----------------------------------------------------

@dataclass(frozen=True)
class ToolRequest:
    """A strictly typed, bounded, and immutable execution intent.

    Carries identifiers and typed parameters only. Cannot carry overrides,
    shell commands, or execution authorities.
    """
    session_id: str
    experiment_id: str
    hypothesis_id: str
    action_type: str
    target_ref: str
    tool_id: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    request_id: str = ""

    def __post_init__(self) -> None:
        # Validate required string identifiers
        for name, val in (
            ("session_id", self.session_id),
            ("experiment_id", self.experiment_id),
            ("hypothesis_id", self.hypothesis_id),
            ("action_type", self.action_type),
            ("target_ref", self.target_ref),
            ("tool_id", self.tool_id),
        ):
            if not isinstance(val, str) or not val.strip():
                raise MalformedRequestError(f"field {name!r} must be a non-empty string")

        # Validate action type via F3 single source of truth or browser action allowlist
        try:
            validate_action_type(self.action_type)
        except InvalidActionType as exc:
            if self.action_type not in BROWSER_ACTION_ALLOWED_PARAMETERS:
                raise UnsupportedActionError(f"action_type {self.action_type!r} is unsupported") from exc

        # Validate target_ref URL/identifier
        if any(ch < " " or ch == "\x7f" for ch in self.target_ref):
            raise MalformedRequestError("target_ref contains illegal control characters")
        if " " in self.target_ref:
            raise MalformedRequestError("target_ref contains whitespace")
        if "://" in self.target_ref:
            lowered = self.target_ref.lower()
            if not (lowered.startswith("http://") or lowered.startswith("https://")):
                raise MalformedRequestError(f"target_ref scheme must be http:// or https://: {self.target_ref!r}")

        # Validate parameters dictionary
        if not isinstance(self.parameters, (dict, types.MappingProxyType)):
            raise MalformedRequestError("parameters must be a mapping")

        if "_policy_hash" in self.parameters:
            raise MalformedRequestError("tool request parameters must not contain reserved security field '_policy_hash'")

        if len(self.parameters) > MAX_PARAM_COUNT:
            raise MalformedRequestError(
                f"parameter count ({len(self.parameters)}) exceeds limit of {MAX_PARAM_COUNT}"
            )

        allowed_keys = ACTION_ALLOWED_PARAMETERS.get(self.action_type, frozenset())
        for key, val in self.parameters.items():
            if not isinstance(key, str):
                raise MalformedRequestError(f"parameter key {key!r} must be a string")
            if key in BANNED_PARAMETER_KEYS:
                raise MalformedRequestError(f"arbitrary command parameter {key!r} is strictly rejected")
            if key not in allowed_keys:
                raise MalformedRequestError(
                    f"unknown parameter {key!r} for action {self.action_type!r}; allowed: {sorted(allowed_keys)}"
                )

            # Primitive types only
            if not (isinstance(val, (str, int, float, bool)) or val is None):
                raise MalformedRequestError(
                    f"parameter {key!r} has invalid non-primitive type: {type(val).__name__}"
                )

            if isinstance(val, str):
                if len(val) > MAX_PARAM_VALUE_LEN:
                    raise MalformedRequestError(
                        f"parameter {key!r} length ({len(val)}) exceeds maximum of {MAX_PARAM_VALUE_LEN}"
                    )
                # Check for executable or raw shell smuggling in parameter value
                lowered_val = val.lower().strip()
                if any(lowered_val.startswith(p) for p in BANNED_COMMAND_PREFIXES):
                    raise MalformedRequestError(
                        f"parameter {key!r} contains forbidden command or executable path: {val!r}"
                    )

        # Target consistency check: parameter 'url' must match authoritative target_ref
        if "url" in self.parameters and self.parameters["url"] != self.target_ref:
            raise MalformedRequestError(
                f"parameter 'url' ({self.parameters['url']!r}) must match authoritative target_ref ({self.target_ref!r})"
            )

        # Enforce immutability: wrap parameters in MappingProxyType
        object.__setattr__(self, "parameters", types.MappingProxyType(dict(self.parameters)))

        # Derive or verify deterministic request_id
        expected_id = request_id_for(
            self.session_id, self.experiment_id, self.tool_id, self.action_type
        )
        if self.request_id and self.request_id != expected_id:
            raise MalformedRequestError(
                f"request_id {self.request_id!r} does not match canonical deterministic id {expected_id!r}"
            )
        if not self.request_id:
            object.__setattr__(self, "request_id", expected_id)


# --- Typed Tool Result ------------------------------------------------------

@dataclass(frozen=True)
class ToolResult:
    """A strictly typed, bounded, and immutable execution result."""
    request_id: str
    tool_id: str
    action_type: str
    status: str
    output_metadata: Mapping[str, Any] = field(default_factory=dict)
    observation_payload: Mapping[str, Any] | None = None
    error_code: str | None = None
    observation_id: str | None = None
    evidence_id: str | None = None
    experiment_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str) or not self.request_id:
            raise MalformedRequestError("request_id must be a non-empty string")
        if not isinstance(self.tool_id, str) or not self.tool_id:
            raise MalformedRequestError("tool_id must be a non-empty string")
        if not isinstance(self.action_type, str) or not self.action_type:
            raise MalformedRequestError("action_type must be a non-empty string")
        if not isinstance(self.status, str) or not self.status:
            raise MalformedRequestError("status must be a non-empty string")

        # Bound metadata
        if not isinstance(self.output_metadata, (dict, types.MappingProxyType)):
            raise MalformedRequestError("output_metadata must be a mapping")
        if len(self.output_metadata) > MAX_METADATA_ITEMS:
            raise BoundedOutputExceededError(f"output_metadata item count exceeds {MAX_METADATA_ITEMS}")

        # Byte size bound check
        meta_repr_bytes = len(str(self.output_metadata).encode("utf-8"))
        obs_repr_bytes = len(str(self.observation_payload).encode("utf-8")) if self.observation_payload else 0
        if meta_repr_bytes + obs_repr_bytes > MAX_OUTPUT_BYTES:
            raise BoundedOutputExceededError(
                f"total result size ({meta_repr_bytes + obs_repr_bytes} bytes) exceeds limit of {MAX_OUTPUT_BYTES}"
            )

        # Enforce immutability
        object.__setattr__(self, "output_metadata", types.MappingProxyType(dict(self.output_metadata)))
        if self.observation_payload is not None:
            if not isinstance(self.observation_payload, (dict, types.MappingProxyType)):
                raise MalformedRequestError("observation_payload must be a mapping")
            object.__setattr__(self, "observation_payload", types.MappingProxyType(dict(self.observation_payload)))


# --- Validation Helper ------------------------------------------------------

def validate_tool_request(request: ToolRequest, registry: Any = None) -> None:
    """Validate a ToolRequest against contract rules and optionally against ToolRegistry.
    Preserves existing ToolRegistry as the sole authoritative registry."""
    if not isinstance(request, ToolRequest):
        raise MalformedRequestError("request must be an instance of ToolRequest")

    if request.parameters and "_policy_hash" in request.parameters:
        raise MalformedRequestError("tool request parameters must not contain reserved security field '_policy_hash'")

    if registry is not None:
        try:
            definition = registry.get(request.tool_id)
        except Exception as exc:
            raise UnsupportedToolError(f"tool {request.tool_id!r} is not registered") from exc

        if request.action_type not in definition.action_types:
            raise UnsupportedActionError(
                f"tool {definition.name!r} does not support action {request.action_type!r}"
            )
