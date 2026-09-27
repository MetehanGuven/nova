"""Typed Tool Registry (Phase 4.1) -- control plane only.

Answers exactly one question: "what tool is registered, and what does it claim
to support?" It never answers "run this now". There is no execute/run/invoke
method anywhere in this module, and it imports nothing that could reach a
socket, a subprocess or a shell.

A registration is a DESCRIPTION, never a permission:

    capability  != authorization
    action type != permission to execute
    registration != scope, approval, budget, resource or emergency clearance

Risk is the load-bearing part. A tool cannot *declare* its risk -- there is no
risk field to set. `effective_risk` is COMPUTED from the tool's declared action
types through F3's `ACTION_RISK`, taking the highest, so a tool exposing
compare.role_access is HIGH no matter what its metadata says. Unknown action
types and unknown capabilities fail closed.

Free text (name, description) is DATA. Nothing here parses it; only typed,
validated fields affect behaviour.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, replace
from enum import Enum

from ..core.redaction import redact
from .execution_backend import ExecutionBackend
from ..research.experiment import (
    ActionRisk,
    InvalidActionType,
    requires_human_approval,
    risk_for_action,
    validate_action_type,
)

_NS = uuid.UUID("5c4b3a29-1807-4e6d-9f5a-2b1c0d9e8f77")


class ToolCapability(str, Enum):
    """What a tool knows how to do. Coarser than an action type: a capability
    covers the actions it may legitimately represent (see CAPABILITY_ACTIONS).
    Declaring a capability grants nothing."""
    READ_ONLY_OBSERVATION = "READ_ONLY_OBSERVATION"
    PARAMETER_PROBING = "PARAMETER_PROBING"
    RESOURCE_COMPARISON = "RESOURCE_COMPARISON"
    ROLE_COMPARISON = "ROLE_COMPARISON"


# Which F3 action types each capability may cover. A declared action must be
# covered by a declared capability, so metadata cannot smuggle in an action the
# tool never claimed the ability to perform.
CAPABILITY_ACTIONS: dict[ToolCapability, frozenset[str]] = {
    ToolCapability.READ_ONLY_OBSERVATION: frozenset({"observe.response"}),
    ToolCapability.PARAMETER_PROBING: frozenset({"probe.parameter"}),
    ToolCapability.RESOURCE_COMPARISON: frozenset({"compare.resource_access"}),
    ToolCapability.ROLE_COMPARISON: frozenset({"compare.role_access"}),
}


class InvalidToolDefinition(ValueError):
    """A definition failed deterministic validation: unknown capability,
    unknown action type, an action not covered by any declared capability, or
    missing identity fields."""


class ConflictingToolError(ValueError):
    """The same tool identity is already registered with different metadata.
    Fail closed: the existing definition is never silently replaced."""


class UnknownToolError(KeyError):
    pass


def tool_id_for(name: str, version: str) -> str:
    """Deterministic identity rule: a tool IS its (name, version). No random
    UUIDs -- the same registered tool always resolves to the same id."""
    return str(uuid.uuid5(_NS, f"{name}|{version}"))


@dataclass(frozen=True)
class ToolDefinition:
    """Immutable metadata. Frozen, with frozenset collections, so a caller
    cannot mutate a registered tool's identity, capabilities, actions -- and
    therefore its risk -- through a shared reference."""
    name: str
    version: str
    capabilities: frozenset[ToolCapability]
    action_types: frozenset[str]
    description: str = ""
    # Which execution backends this tool may run behind. Metadata, not a
    # permission: naming a non-LAB backend here does not enable that backend's
    # executor -- that still needs its own validated config and all seven gates.
    # Defaults to LAB, the only backend the current tools run behind.
    supported_backends: frozenset[ExecutionBackend] = frozenset({ExecutionBackend.LAB})

    @property
    def tool_id(self) -> str:
        return tool_id_for(self.name, self.version)

    @property
    def effective_risk(self) -> ActionRisk:
        """Highest risk among declared actions, straight from F3. Computed, not
        stored: there is no field a definition could use to claim a lower one."""
        order = (ActionRisk.LOW, ActionRisk.MEDIUM, ActionRisk.HIGH)
        worst = ActionRisk.LOW
        for action in self.action_types:
            risk = risk_for_action(action)
            if order.index(risk) > order.index(worst):
                worst = risk
        return worst

    @property
    def requires_human_approval(self) -> bool:
        """Derived from F3's own rule applied to the effective risk."""
        return any(requires_human_approval(a) for a in self.action_types)

    @property
    def read_only(self) -> bool:
        """True when every declared capability is passive observation. Derived
        from the capabilities, never a field a tool could set to look harmless
        while declaring an active action."""
        return bool(self.capabilities) and all(
            c is ToolCapability.READ_ONLY_OBSERVATION for c in self.capabilities)

    @property
    def sorted_action_types(self) -> tuple[str, ...]:
        return tuple(sorted(self.action_types))

    @property
    def sorted_backends(self) -> tuple[ExecutionBackend, ...]:
        return tuple(sorted(self.supported_backends, key=lambda b: b.value))

    @property
    def sorted_capabilities(self) -> tuple[ToolCapability, ...]:
        return tuple(sorted(self.capabilities, key=lambda c: c.value))


@dataclass(frozen=True)
class ActionResolution:
    """What the control plane can say about (tool, action) -- still not a
    permission to run anything."""
    tool_id: str
    action_type: str
    risk: ActionRisk
    requires_human_approval: bool


def validate(definition: ToolDefinition) -> ToolDefinition:
    """Deterministic validation. Returns a redacted copy safe to store.

    Fails closed on: empty identity, no capabilities, no actions, unknown
    capability, unknown action type, or an action not covered by any declared
    capability.
    """
    if not definition.name or not definition.version:
        raise InvalidToolDefinition("name and version are required for tool identity")
    if not definition.capabilities:
        raise InvalidToolDefinition(f"tool {definition.name!r} declares no capabilities")
    if not definition.action_types:
        raise InvalidToolDefinition(f"tool {definition.name!r} declares no action types")
    if not definition.supported_backends:
        raise InvalidToolDefinition(
            f"tool {definition.name!r} declares no supported backends")
    for backend in definition.supported_backends:
        if not isinstance(backend, ExecutionBackend):
            raise InvalidToolDefinition(f"unknown execution backend: {backend!r}")

    for capability in definition.capabilities:
        if not isinstance(capability, ToolCapability) or capability not in CAPABILITY_ACTIONS:
            raise InvalidToolDefinition(f"unknown capability: {capability!r}")

    covered: set[str] = set()
    for capability in definition.capabilities:
        covered |= CAPABILITY_ACTIONS[capability]

    for action in definition.action_types:
        # F3 remains the single source of truth for what an action even is.
        validate_action_type(action)
        if action not in covered:
            raise InvalidToolDefinition(
                f"action {action!r} is not covered by any declared capability "
                f"{sorted(c.value for c in definition.capabilities)}"
            )

    # Free text is data; redact it before it is stored anywhere.
    return replace(definition, description=redact({"d": definition.description})["d"])


class ToolRegistry:
    """In-memory, deterministic registry of tool metadata.

    Not persisted: a tool definition is configuration, not research history,
    and nothing in the current architecture needs it to survive a restart.
    Mixing control-plane config into the research database would also blur the
    line this phase exists to draw. No module-level singleton either -- callers
    own their registry instance.
    """

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, definition: ToolDefinition) -> ToolDefinition:
        """Validate and store. Re-registering an identical definition is an
        idempotent no-op; the same identity with different metadata is refused
        rather than silently replacing what is already there."""
        checked = validate(definition)
        existing = self._tools.get(checked.tool_id)
        if existing is not None:
            if existing != checked:
                raise ConflictingToolError(
                    f"tool_id {checked.tool_id!r} ({checked.name} {checked.version}) is "
                    "already registered with different metadata; unregister it explicitly "
                    "to replace it"
                )
            return existing
        self._tools[checked.tool_id] = checked
        return checked

    def unregister(self, tool_id: str) -> None:
        """Explicit removal -- the only way to replace a conflicting entry."""
        if tool_id not in self._tools:
            raise UnknownToolError(tool_id)
        del self._tools[tool_id]

    def get(self, tool_id: str) -> ToolDefinition:
        try:
            return self._tools[tool_id]
        except KeyError as exc:
            raise UnknownToolError(tool_id) from exc

    def all(self) -> list[ToolDefinition]:
        """Stable order by tool_id, so listings are deterministic."""
        return sorted(self._tools.values(), key=lambda t: t.tool_id)

    def supporting(self, action_type: str) -> list[ToolDefinition]:
        """Registered tools that CLAIM to represent this action. Claiming it
        is not permission to perform it -- the experiment gate pipeline decides
        that, per session, per target."""
        validate_action_type(action_type)
        return [t for t in self.all() if action_type in t.action_types]

    def resolve_action(self, tool_id: str, action_type: str) -> ActionResolution:
        """Metadata lookup only. Raises for an unknown tool, an unknown action,
        or an action this tool does not support."""
        definition = self.get(tool_id)
        validate_action_type(action_type)
        if action_type not in definition.action_types:
            raise InvalidActionType(
                f"tool {definition.name!r} does not support action {action_type!r}")
        return ActionResolution(
            tool_id=definition.tool_id, action_type=action_type,
            risk=risk_for_action(action_type),
            requires_human_approval=requires_human_approval(action_type),
        )


def default_lab_registry() -> ToolRegistry:
    """A fresh registry with one LAB tool per capability.

    Fixed configuration, not a selection strategy: exactly one registered tool
    can represent each allowlisted action, so tool choice is determined, not
    inferred. Returns a NEW registry every call -- no module-level singleton
    and no shared mutable state between sessions.
    """
    registry = ToolRegistry()
    for name, capability in (
        ("lab.observer", ToolCapability.READ_ONLY_OBSERVATION),
        ("lab.parameter-probe", ToolCapability.PARAMETER_PROBING),
        ("lab.resource-compare", ToolCapability.RESOURCE_COMPARISON),
        ("lab.role-compare", ToolCapability.ROLE_COMPARISON),
    ):
        registry.register(ToolDefinition(
            name=name, version="1.0",
            capabilities=frozenset({capability}),
            action_types=frozenset(CAPABILITY_ACTIONS[capability]),
            supported_backends=frozenset({ExecutionBackend.LAB}),
            description=f"LAB-only {capability.value.lower().replace('_', ' ')}"))
    return registry


def default_coordinated_registry() -> ToolRegistry:
    """A fresh registry with default LAB tools, plus Kali, Burp, and Browser.

    Step 32: Unifies all four controlled execution tool definitions in a single
    authoritative registry for multi-tool research coordination.
    """
    from .browser_adapter import register_browser_tool
    from .burp_adapter import register_burp_tool
    from .kali_adapter import register_kali_tool

    registry = default_lab_registry()
    register_browser_tool(registry)
    register_burp_tool(registry)
    register_kali_tool(registry)
    return registry


