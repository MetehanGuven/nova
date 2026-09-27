"""Research tool orchestration (Step 9) -- planning only, never execution.

Formalises the decision the research loop already made inline -- "for this
research step, which registered tool, and why" -- as a typed, deterministic,
fail-closed value. It answers three questions and stops:

    hypothesis -> which typed action?         (the planner's own mapping)
              -> which tool provides it?       (deterministic capability match)
              -> what would that experiment be? (a read-only ExperimentPlan)

It is the ORCHESTRATION seam, not a second authority. By construction it:

* runs no command, opens no socket, spawns no subprocess, drives no browser;
* holds no database connection, writes nothing, and reads no credential;
* decides no scope, approval, budget, resource or emergency state -- those stay
  in ExperimentRunner's seven gates, downstream of anything here;
* invents no action -- `validate_action_type` (F3) is the only vocabulary, and
  an unknown action, an unknown capability or an unsupported backend is
  refused, never defaulted to something permissive;
* never raises a tool's risk or lowers it: risk and approval come straight from
  F3, and a plan preview can only ever require MORE approval, never less.

A `ToolSelection` is not permission to run: it is metadata about a match. The
loop still hands the chosen tool to the existing adapter -> boundary -> runner
pipeline, where every gate decides whether anything executes at all.

No LLM, no scoring, no `model_confidence`: selection is deterministic capability
matching, and `reason` is a fixed template, not generated text.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..tools.execution_backend import ExecutionBackend
from ..tools.registry import CAPABILITY_ACTIONS, ToolDefinition, ToolRegistry
from .experiment import (
    ActionRisk,
    InvalidActionType,
    requires_human_approval,
    risk_for_action,
    validate_action_type,
)
from .hypothesis import Hypothesis
from .planner import action_for_class, approval_required_for


class OrchestrationError(RuntimeError):
    """Base class for a refused orchestration decision. Fail closed."""


class NoToolForActionError(OrchestrationError):
    """No registered tool provides the required action at all."""


class UnsupportedBackendError(OrchestrationError):
    """A tool provides the action, but none supports the requested backend."""


# Deterministic, human-readable descriptions per allowlisted action. Fixed
# strings keyed by the F3 action vocabulary -- never model-generated text, and
# never derived from untrusted input. Missing keys fall back to the action name
# so a new allowlisted action degrades safely instead of raising.
_WHAT: dict[str, str] = {
    "observe.response": "Observe the response the target returns.",
    "compare.resource_access": "Compare access to two resources of the same role.",
    "compare.role_access": "Compare access across a privilege boundary.",
    "probe.parameter": "Probe a single parameter with a crafted value.",
}
_EXPECTED: dict[str, str] = {
    "observe.response": "Response status and header metadata.",
    "compare.resource_access": "Whether access differs between the two resources.",
    "compare.role_access": "Whether a lower-privileged role reaches a protected resource.",
    "probe.parameter": "How the target responds to the altered parameter.",
}


@dataclass(frozen=True)
class ToolSelection:
    """A resolved (tool, action) match. Pure metadata -- no callable, no target,
    no authorization, and therefore no permission to run anything.

    `reason` is deterministic: the same registry and action always produce the
    same string. `matched_capabilities` are the capability VALUES the chosen
    tool declares that cover this action, sorted for stability.
    """
    tool_id: str
    tool_name: str
    action_type: str
    matched_capabilities: tuple[str, ...]
    risk_level: ActionRisk
    requires_approval: bool
    read_only: bool
    reason: str


@dataclass(frozen=True)
class ExperimentPlan:
    """A read-only preview of the experiment a hypothesis warrants.

    Separates the concerns the spec calls WHY / WHAT / WITH_WHAT /
    EXPECTED_OBSERVATION / RISK / APPROVAL. It is a projection, not a second
    domain model: it persists nothing and grants nothing. The authoritative
    Experiment is still built by `ExperimentPlanner` through the adapter, and
    this preview reaches the same action and the same (or stricter) approval.
    """
    hypothesis_id: str
    vuln_class: str
    target_ref: str | None
    action_type: str
    why: str
    what: str
    with_what: str                 # the selected tool's name
    expected_observation: str
    risk_level: ActionRisk
    approval: str                  # "REQUIRED" | "NOT_REQUIRED"
    selection: ToolSelection


@dataclass(frozen=True)
class PlanBlocked:
    """Why a hypothesis could not be planned. A typed, fail-closed outcome the
    loop records instead of silently doing nothing. Carries no command, no
    secret and no raw exception -- only a stable reason code and the action."""
    hypothesis_id: str
    reason_code: str               # e.g. no_registered_tool, unsupported_backend
    action_type: str
    detail: str = ""


class ToolSelector:
    """Deterministic capability matching over a ToolRegistry.

    Selection is: F3-validate the action, take the registered tools that claim
    it (registry order is sorted by tool_id), keep those that support the
    backend, and pick the first. No inference, no scoring, no model.
    """

    def __init__(
        self,
        registry: ToolRegistry,
        *,
        backend: ExecutionBackend = ExecutionBackend.LAB,
        action_backends: Mapping[str, ExecutionBackend] | None = None,
        action_tools: Mapping[str, str] | None = None,
        backends: tuple[ExecutionBackend, ...] | None = None,
    ) -> None:
        if not isinstance(registry, ToolRegistry):
            raise OrchestrationError("a ToolRegistry is required")
        if not isinstance(backend, ExecutionBackend):
            raise OrchestrationError(
                "backend must be an ExecutionBackend member, not a raw value")
        self._registry = registry
        self._backend = backend

        # Step 32: optional deterministic per-action backend / tool routing
        if action_backends is not None:
            for act, b in action_backends.items():
                validate_action_type(act)
                if not isinstance(b, ExecutionBackend):
                    raise OrchestrationError(f"backend for {act!r} must be an ExecutionBackend member")
            self._action_backends: dict[str, ExecutionBackend] | None = dict(action_backends)
        else:
            self._action_backends = None

        if action_tools is not None:
            for act, tool_name in action_tools.items():
                validate_action_type(act)
                if not isinstance(tool_name, str) or not tool_name.strip():
                    raise OrchestrationError(f"tool name for {act!r} must be a non-empty string")
            self._action_tools: dict[str, str] | None = dict(action_tools)
        else:
            self._action_tools = None

        if backends is not None:
            for b in backends:
                if not isinstance(b, ExecutionBackend):
                    raise OrchestrationError("backends entries must be ExecutionBackend members")
            self._backends: tuple[ExecutionBackend, ...] | None = tuple(backends)
        else:
            self._backends = None

    @property
    def backend(self) -> ExecutionBackend:
        return self._backend

    def select(
        self,
        action_type: str,
        *,
        backend: ExecutionBackend | None = None,
        tool_id: str | None = None,
    ) -> ToolSelection:
        """Return the tool for an action, or fail closed.

        Raises InvalidActionType (F3) for an unknown action, NoToolForActionError
        when nothing provides it, and UnsupportedBackendError when a provider
        exists but none supports the requested backend.
        """
        validate_action_type(action_type)                     # F3 is the vocabulary
        candidates = self._registry.supporting(action_type)   # sorted by tool_id
        if not candidates:
            raise NoToolForActionError(
                f"no registered tool provides action {action_type!r}")

        # 1. Specific tool override / configured tool preference
        if tool_id is not None:
            eligible = [t for t in candidates if t.tool_id == tool_id or t.name == tool_id]
            if not eligible:
                raise NoToolForActionError(
                    f"registered tool {tool_id!r} does not provide action {action_type!r}")
        elif self._action_tools and action_type in self._action_tools:
            pref = self._action_tools[action_type]
            eligible = [t for t in candidates if t.tool_id == pref or t.name == pref]
            if not eligible:
                raise NoToolForActionError(
                    f"configured tool {pref!r} for action {action_type!r} does not provide it")
        else:
            # 2. Target backend determination (explicit arg -> per-action map -> backends list -> single backend)
            if backend is not None:
                target_backends = [backend]
            elif self._action_backends and action_type in self._action_backends:
                target_backends = [self._action_backends[action_type]]
            elif self._backends:
                target_backends = list(self._backends)
            else:
                target_backends = [self._backend]

            eligible = []
            for b in target_backends:
                matches = [t for t in candidates if b in t.supported_backends]
                if matches:
                    eligible = matches
                    break

            if not eligible:
                b_names = [b.value for b in target_backends]
                raise UnsupportedBackendError(
                    f"no registered tool for action {action_type!r} supports backend(s) {b_names!r}")

        chosen = eligible[0]                                   # deterministic
        matched = self._matched_capabilities(chosen, action_type)
        # Risk and approval come from F3, not from the tool's metadata: a tool
        # can never make a HIGH action look lower.
        risk = risk_for_action(action_type)
        approval = requires_human_approval(action_type)
        reason = (
            f"Selected {chosen.name!r} because it provides the required "
            f"{matched[0]} capability for action {action_type!r}."
        )
        return ToolSelection(
            tool_id=chosen.tool_id, tool_name=chosen.name, action_type=action_type,
            matched_capabilities=matched, risk_level=risk,
            requires_approval=approval, read_only=chosen.read_only, reason=reason)

    def _matched_capabilities(self, tool: ToolDefinition,
                              action_type: str) -> tuple[str, ...]:
        covering = {cap for cap, actions in CAPABILITY_ACTIONS.items()
                    if action_type in actions}
        matched = sorted(c.value for c in tool.capabilities if c in covering)
        if not matched:
            # The registry guarantees every declared action is covered by a
            # declared capability, so this is an internal inconsistency, not a
            # normal outcome. Fail closed rather than emit an empty match.
            raise OrchestrationError(
                f"tool {tool.name!r} claims action {action_type!r} with no covering "
                "capability")
        return tuple(matched)


class ResearchOrchestrator:
    """Turns a hypothesis into a tool selection and an experiment plan.

    Pure planning: it composes the planner's action mapping with the selector
    and returns a typed decision. It touches no database, no executor and no
    network, so it can be exercised in complete isolation.
    """

    def __init__(self, selector: ToolSelector) -> None:
        if not isinstance(selector, ToolSelector):
            raise OrchestrationError("a ToolSelector is required")
        self._selector = selector

    @property
    def backend(self) -> ExecutionBackend:
        return self._selector.backend

    def action_for(self, hypothesis: Hypothesis) -> str:
        """The typed action the planner will choose for this hypothesis."""
        return action_for_class(hypothesis.vuln_class)

    def select_tool(self, action_type: str) -> ToolSelection:
        return self._selector.select(action_type)

    def plan(self, hypothesis: Hypothesis, *,
             target_ref: str | None,
             action_type: str | None = None) -> ExperimentPlan | PlanBlocked:
        """Preview the experiment a hypothesis warrants, or say why it cannot.

        Deterministic and side-effect free. A refusal is returned as a typed
        `PlanBlocked`, never raised, so the caller can record it and move on.
        """
        if action_type is not None:
            try:
                action_type = validate_action_type(action_type)
            except InvalidActionType:
                return PlanBlocked(hypothesis.hypothesis_id, "invalid_action_type", action_type or "")
        else:
            try:
                action_type = self.action_for(hypothesis)
            except InvalidActionType:
                # The planner mapping yielded a non-allowlisted action -- a code
                # error, surfaced as a blocked plan rather than a crash.
                return PlanBlocked(hypothesis.hypothesis_id, "invalid_action_type", "")

        try:
            selection = self._selector.select(action_type)
        except InvalidActionType:
            return PlanBlocked(hypothesis.hypothesis_id, "invalid_action_type", action_type)
        except NoToolForActionError:
            return PlanBlocked(hypothesis.hypothesis_id, "no_registered_tool", action_type)
        except UnsupportedBackendError:
            return PlanBlocked(hypothesis.hypothesis_id, "unsupported_backend", action_type)

        approval = approval_required_for(hypothesis.vuln_class, action_type)
        return ExperimentPlan(
            hypothesis_id=hypothesis.hypothesis_id,
            vuln_class=hypothesis.vuln_class,
            target_ref=target_ref,
            action_type=action_type,
            why=(f"Hypothesis {hypothesis.vuln_class} needs evidence that a "
                 f"{action_type} action can confirm or weaken it."),
            what=_WHAT.get(action_type, f"Perform a {action_type} action."),
            with_what=selection.tool_name,
            expected_observation=_EXPECTED.get(action_type, "An observation."),
            risk_level=selection.risk_level,
            approval="REQUIRED" if approval else "NOT_REQUIRED",
            selection=selection)
