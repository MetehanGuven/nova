"""Controlled Browser Execution Adapter (Step 31).

Connects the controlled Browser execution backend (BrowserControlledExecutor) to Nova's
typed ToolContract and ExecutionAdapter layer. Follows the exact invariants established
in Steps 28, 29, and 30:

- AI advisory, deterministic control authoritative.
- AI has zero execution authority and cannot invoke browser automation directly.
- No generic execute/run/send/evaluate APIs: execution is strictly capability-specific.
- 7 Security Gates remain authoritative: Browser execution flows through
  ExecutionBoundary -> 7 Security Gates -> ExperimentRunner -> BrowserControlledExecutor.
- Real browser execution is default OFF (enabled=False).
- Localhost boundary: browser control bridge operates strictly on 127.0.0.1 / localhost.
- Target scope: LAB only. External targets fail closed in ScopeGuard at Gate 3.
- Sensitive cookies, authorization tokens, passwords never enter ToolRequest or ToolResult.
- Bounded output (1 MiB ceiling) and bounded timeouts.
"""
from __future__ import annotations

import types
from typing import Any, Mapping
import urllib.parse

from ..control.states import SessionState
from ..research.executor import ExecutorError, SimulatedResult
from ..research.experiment import ActionRisk, Experiment, ExperimentStatus
from .browser_executor import (
    BrowserConnectionSpec,
    BrowserControlledExecutor,
    BrowserExecutionConfig,
    BrowserExecutionError,
    BrowserExecutorNotEnabledError,
    BrowserReadinessResult,
    BrowserRequestInterceptor,
    BrowserSecurityError,
    BrowserScopeClickBlockedError,
    BrowserScopeFormBlockedError,
    BrowserScopeNavigationBlockedError,
    BrowserScopeRedirectBlockedError,
    BrowserScopeSubresourceBlockedError,
    BrowserTargetMismatchError,
    BrowserTransport,
    normalize_and_validate_browser_url,
    validate_browser_url,
)
from .contracts import (
    BANNED_PARAMETER_KEYS,
    ExecutionBoundaryRequiredError,
    ExecutionRejectedError,
    MalformedRequestError,
    MAX_OUTPUT_BYTES,
    MAX_PARAM_COUNT,
    MAX_PARAM_VALUE_LEN,
    ToolIdentity,
    ToolRequest,
    ToolResult,
    UnsupportedActionError,
    validate_tool_request,
)
from .execution_backend import ExecutionBackend


class BrowserControlledAdapter:
    """Controlled Browser Execution Adapter.

    Enforces the typed tool contract for browser interactions.
    Provides typed methods for each allowlisted browser capability.
    Contains zero generic execution methods (no evaluate, no execute_script, no shell).
    """

    def __init__(
        self,
        *,
        executor: BrowserControlledExecutor | None = None,
        machine: Any = None,
        session_id: str | None = None,
    ) -> None:
        self._executor = executor
        self._machine = machine
        self._session_id = session_id

    @property
    def is_enabled(self) -> bool:
        """True only if an executor is injected AND its feature flag is explicitly enabled."""
        if self._executor is None:
            return False
        return self._executor.real_execution_enabled

    @property
    def executor(self) -> BrowserControlledExecutor | None:
        return self._executor

    def _emergency_engaged(self) -> bool:
        """Check existing SessionMachine emergency and operational state."""
        if self._machine is None:
            return False
        try:
            if self._machine.kill_switch_engaged():
                return True
            state = self._machine.state
            if state is SessionState.EMERGENCY_STOPPED:
                return True
            if state is not SessionState.RUNNING:
                return True
        except Exception:
            return True
        return False

    # --- Capability-Specific Execution Operations (Section 4, 10, 11) --------

    def execute_observe_response(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled read-only observation in Browser."""
        return self._run_capability(request, frozenset({"observe.response", "browser.observe"}))

    def execute_navigation(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled navigation in Browser."""
        return self._run_capability(request, frozenset({"browser.navigate", "observe.response"}))

    def execute_form_interaction(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled form input interaction in Browser."""
        return self._run_capability(request, frozenset({"browser.form_input", "probe.parameter"}))

    def execute_click_interaction(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled click interaction in Browser."""
        return self._run_capability(request, frozenset({"browser.click", "compare.resource_access"}))

    def execute_screenshot_capture(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled screenshot capture in Browser."""
        return self._run_capability(request, frozenset({"browser.screenshot"}))

    def execute_parameter_probe(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled parameter probe in Browser."""
        return self._run_capability(request, frozenset({"probe.parameter", "browser.form_input"}))

    def execute_resource_comparison(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled resource comparison in Browser."""
        return self._run_capability(request, frozenset({"compare.resource_access", "browser.click"}))

    def execute_role_comparison(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled role comparison in Browser."""
        return self._run_capability(request, frozenset({"compare.role_access"}))

    def execute_request(self, request: ToolRequest) -> ToolResult:
        """Dispatch a typed ToolRequest to its capability-specific execution handler.

        Strictly allowlisted internal dispatcher. Accepts no raw scripts, no arbitrary commands.
        """
        if not isinstance(request, ToolRequest):
            raise MalformedRequestError("request must be an instance of ToolRequest")

        handlers = {
            "observe.response": self.execute_observe_response,
            "browser.observe": self.execute_observe_response,
            "browser.navigate": self.execute_navigation,
            "probe.parameter": self.execute_parameter_probe,
            "browser.form_input": self.execute_form_interaction,
            "compare.resource_access": self.execute_resource_comparison,
            "browser.click": self.execute_click_interaction,
            "browser.screenshot": self.execute_screenshot_capture,
            "compare.role_access": self.execute_role_comparison,
        }
        handler = handlers.get(request.action_type)
        if handler is None:
            raise UnsupportedActionError(f"action {request.action_type!r} is not supported by Browser adapter")
        return handler(request)

    def _run_capability(self, request: ToolRequest, expected_actions: frozenset[str]) -> ToolResult:
        if not isinstance(request, ToolRequest):
            raise MalformedRequestError("request must be an instance of ToolRequest")
        if request.action_type not in expected_actions:
            raise UnsupportedActionError(
                f"expected action in {sorted(expected_actions)}, got {request.action_type!r}"
            )
        if not self.is_enabled:
            raise BrowserExecutorNotEnabledError(
                "Browser execution is not enabled: requires enabled=True with validated config; performs no I/O"
            )
        if self._emergency_engaged():
            raise BrowserExecutionError("execution halted: emergency stop or non-running state is engaged")
        if self._session_id is not None and request.session_id != self._session_id:
            raise BrowserExecutionError(
                f"request session {request.session_id!r} does not match adapter session {self._session_id!r}"
            )

        # Validate URL scheme and parameters
        normalize_and_validate_browser_url(request.target_ref)

        params = dict(request.parameters or {})

        # Target consistency check: parameter 'url' must match authoritative target_ref
        if "url" in params and params["url"] != request.target_ref:
            raise BrowserTargetMismatchError(
                f"request url parameter {params['url']!r} does not match authoritative target_ref {request.target_ref!r}"
            )

        if len(params) > MAX_PARAM_COUNT:
            raise MalformedRequestError(
                f"parameter count ({len(params)}) exceeds limit of {MAX_PARAM_COUNT}"
            )
        for k, v in params.items():
            if not isinstance(k, str):
                raise MalformedRequestError(f"parameter key {k!r} must be a string")
            if k.lower() in BANNED_PARAMETER_KEYS:
                raise MalformedRequestError(f"arbitrary command or script parameter {k!r} is strictly rejected")
            if isinstance(v, str) and len(v) > MAX_PARAM_VALUE_LEN:
                raise MalformedRequestError(
                    f"parameter {k!r} length ({len(v)}) exceeds limit of {MAX_PARAM_VALUE_LEN}"
                )

        # Pre-flight destination scope checks via executor
        if self._executor is not None and hasattr(self._executor, "check_destination_scope"):
            self._executor.check_destination_scope(request.target_ref, action_type="navigation")
            if request.action_type in ("browser.form_input", "probe.parameter") and "action_url" in params and params["action_url"]:
                action_url = urllib.parse.urljoin(request.target_ref, str(params["action_url"]))
                self._executor.check_destination_scope(action_url, action_type="form")
            elif request.action_type in ("browser.click", "compare.resource_access"):
                dest = params.get("destination_url") or params.get("href")
                if dest:
                    dest_url = urllib.parse.urljoin(request.target_ref, str(dest))
                    self._executor.check_destination_scope(dest_url, action_type="click")

        # Build an internal Experiment representation to feed into BrowserControlledExecutor
        browser_actions = {
            "browser.navigate", "browser.observe", "browser.form_input",
            "browser.click", "browser.screenshot",
            "observe.response", "probe.parameter", "compare.resource_access", "compare.role_access",
        }
        exp_action = request.action_type if request.action_type in browser_actions else "observe.response"

        experiment = Experiment(
            experiment_id=request.experiment_id,
            session_id=request.session_id,
            hypothesis_id=request.hypothesis_id,
            target_ref=request.target_ref,
            action_type=exp_action,
            idempotency_key=f"idem|{request.session_id}|{request.hypothesis_id}|{request.action_type}|{request.target_ref}",
            parameters=params,
            planned_by="BrowserControlledAdapter",
            scope_ref=request.target_ref,
            authorization_source="browser",
            scope_version="1",
            policy_version="1",
            requires_approval=(request.action_type == "compare.role_access"),
            status=ExperimentStatus.EXECUTING,
        )

        assert self._executor is not None
        sim_result = self._executor.execute(experiment)

        return ToolResult(
            request_id=request.request_id,
            tool_id=request.tool_id,
            action_type=request.action_type,
            status="EXECUTED",
            output_metadata={
                "outcome": sim_result.outcome.value if hasattr(sim_result.outcome, "value") else str(sim_result.outcome),
                "detail": sim_result.detail,
                "observation_key": sim_result.observation_key,
            },
            experiment_id=request.experiment_id,
        )

    # --- Readiness Probe ----------------------------------------------------

    def check_readiness(self) -> BrowserReadinessResult:
        """Run the read-only environment probe against local Browser bridge."""
        if self._executor is None:
            raise BrowserExecutorNotEnabledError("no Browser executor configured")
        return self._executor.check_readiness()


def register_browser_tool(registry: Any) -> Any:
    """Register the controlled Browser tool in the authoritative ToolRegistry.

    Step 31: Connects ToolIdentity.BROWSER as a typed, capability-bounded definition
    supporting the BROWSER execution backend.
    """
    from .registry import ToolCapability, ToolDefinition
    definition = ToolDefinition(
        name=ToolIdentity.BROWSER.value,
        version="1.0",
        capabilities=frozenset({
            ToolCapability.READ_ONLY_OBSERVATION,
            ToolCapability.PARAMETER_PROBING,
            ToolCapability.RESOURCE_COMPARISON,
            ToolCapability.ROLE_COMPARISON,
        }),
        action_types=frozenset({
            "observe.response",
            "probe.parameter",
            "compare.resource_access",
            "compare.role_access",
        }),
        supported_backends=frozenset({ExecutionBackend.BROWSER}),
        description="Controlled Browser execution backend",
    )
    return registry.register(definition)


def default_browser_registry() -> Any:
    """A fresh registry with both default LAB tools and the controlled BROWSER tool registered."""
    from .registry import default_lab_registry
    registry = default_lab_registry()
    register_browser_tool(registry)
    return registry
