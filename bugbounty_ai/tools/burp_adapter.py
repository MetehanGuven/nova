"""Controlled Burp Execution Adapter (Step 30).

Bridges the typed Step 28 ToolContract layer to the BurpControlledExecutor backend:

    ToolRequest -> BurpControlledAdapter (typed capability dispatch)
                -> BurpControlledExecutor -> BurpTransport
                -> Localhost Burp Suite -> ToolResult

Non-negotiable architectural boundaries:
- AI advisory, deterministic control authoritative.
- AI has zero execution authority and cannot choose tools, execute arbitrary commands,
  supply raw HTTP text (e.g. `POST /... HTTP/1.1`), or bypass gates.
- Strict rejection of arbitrary shell and arbitrary HTTP execution.
- Execution is strictly capability-specific (execute_observe_response, execute_parameter_probe,
  execute_resource_comparison, execute_role_comparison).
- Real Burp execution is default OFF (enabled=False).
- Localhost boundary: Burp operates strictly on localhost / 127.0.0.1.
- Target scope: LAB only. External targets fail closed in ScopeGuard.
- Credentials / API keys never enter ToolRequest, ToolResult, AI context, or logs.
- Bounded output (1 MiB ceiling) and bounded timeouts.
"""
from __future__ import annotations

import types
from typing import Any, Mapping

from ..control.states import SessionState
from ..research.executor import ExecutorError, SimulatedResult
from ..research.experiment import ActionRisk, Experiment, ExperimentStatus
from .burp_executor import (
    BurpConnectionSpec,
    BurpControlledExecutor,
    BurpExecutionConfig,
    BurpExecutionError,
    BurpExecutorNotEnabledError,
    BurpReadinessResult,
    BurpTransport,
)
from .contracts import (
    BANNED_PARAMETER_KEYS,
    ExecutionBoundaryRequiredError,
    ExecutionRejectedError,
    MalformedRequestError,
    MAX_OUTPUT_BYTES,
    MAX_PARAM_COUNT,
    MAX_PARAM_VALUE_LEN,
    ToolContractError,
    ToolIdentity,
    ToolRequest,
    ToolResult,
    UnsupportedActionError,
    validate_tool_request,
)
from .execution_backend import ExecutionBackend


class BurpControlledAdapter:
    """Capability-specific controlled adapter for Burp Suite execution."""

    def __init__(
        self,
        *,
        config: BurpExecutionConfig | None = None,
        executor: BurpControlledExecutor | None = None,
        session_id: str | None = None,
        enabled: bool = False,
        machine: Any = None,
    ) -> None:
        if config is not None and not isinstance(config, BurpExecutionConfig):
            raise BurpExecutionError("config must be a BurpExecutionConfig")
        if executor is not None and not isinstance(executor, BurpControlledExecutor):
            raise BurpExecutionError("executor must be a BurpControlledExecutor")

        self._session_id = session_id or (config.session_id if config else None)
        self._enabled = enabled or (config.enabled if config else False)
        self._machine = machine

        if executor is not None:
            self._executor = executor
        elif config is not None:
            self._executor = BurpControlledExecutor(
                config=config,
                machine=machine,
            )
        else:
            self._executor = None

    @property
    def is_enabled(self) -> bool:
        return self._enabled and self._executor is not None and self._executor.real_execution_enabled

    @property
    def executor(self) -> BurpControlledExecutor | None:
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

    # --- Capability-Specific Execution Operations (Section 6 & 8) ------------

    def execute_observe_response(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled read-only observation in Burp."""
        return self._run_capability(request, "observe.response")

    def execute_parameter_probe(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled parameter probe in Burp."""
        return self._run_capability(request, "probe.parameter")

    def execute_resource_comparison(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled resource comparison in Burp."""
        return self._run_capability(request, "compare.resource_access")

    def execute_role_comparison(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled role comparison in Burp."""
        return self._run_capability(request, "compare.role_access")

    def execute_request(self, request: ToolRequest) -> ToolResult:
        """Dispatch a typed ToolRequest to its capability-specific execution handler."""
        if not isinstance(request, ToolRequest):
            raise MalformedRequestError("request must be an instance of ToolRequest")

        handlers = {
            "observe.response": self.execute_observe_response,
            "probe.parameter": self.execute_parameter_probe,
            "compare.resource_access": self.execute_resource_comparison,
            "compare.role_access": self.execute_role_comparison,
        }
        handler = handlers.get(request.action_type)
        if handler is None:
            raise UnsupportedActionError(f"action {request.action_type!r} is not supported by Burp adapter")
        return handler(request)

    def _run_capability(self, request: ToolRequest, expected_action: str) -> ToolResult:
        if not isinstance(request, ToolRequest):
            raise MalformedRequestError("request must be an instance of ToolRequest")
        if request.action_type != expected_action:
            raise UnsupportedActionError(
                f"expected action {expected_action!r}, got {request.action_type!r}"
            )
        if not self.is_enabled:
            raise BurpExecutorNotEnabledError(
                "Burp execution is not enabled: requires enabled=True with validated config; performs no I/O"
            )
        if self._emergency_engaged():
            raise BurpExecutionError("execution halted: emergency stop or non-running state is engaged")
        if self._session_id is not None and request.session_id != self._session_id:
            raise BurpExecutionError(
                f"request session {request.session_id!r} does not match adapter session {self._session_id!r}"
            )

        # Enforce parameter boundaries and ban arbitrary command/HTTP parameters
        params = dict(request.parameters or {})
        if len(params) > MAX_PARAM_COUNT:
            raise MalformedRequestError(
                f"parameter count ({len(params)}) exceeds limit of {MAX_PARAM_COUNT}"
            )
        for k, v in params.items():
            if not isinstance(k, str):
                raise MalformedRequestError(f"parameter key {k!r} must be a string")
            if k.lower() in BANNED_PARAMETER_KEYS:
                raise MalformedRequestError(f"arbitrary command parameter {k!r} is strictly rejected")
            if isinstance(v, str) and len(v) > MAX_PARAM_VALUE_LEN:
                raise MalformedRequestError(
                    f"parameter {k!r} length ({len(v)}) exceeds limit of {MAX_PARAM_VALUE_LEN}"
                )

        # Build an internal Experiment representation to feed into BurpControlledExecutor
        experiment = Experiment(
            experiment_id=request.experiment_id,
            session_id=request.session_id,
            hypothesis_id=request.hypothesis_id,
            target_ref=request.target_ref,
            action_type=request.action_type,
            idempotency_key=f"idem|{request.session_id}|{request.hypothesis_id}|{request.action_type}|{request.target_ref}",
            parameters=params,
            planned_by="BurpControlledAdapter",
            scope_ref=request.target_ref,
            authorization_source="burp",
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

    # --- Readiness Probe (Section 10) ---------------------------------------

    def check_readiness(self) -> BurpReadinessResult:
        """Run the read-only environment probe against local Burp Suite."""
        if self._executor is None:
            raise BurpExecutorNotEnabledError("no Burp executor configured")
        return self._executor.check_readiness()


def register_burp_tool(registry: Any) -> Any:
    """Register the controlled Burp tool in the authoritative ToolRegistry.

    Step 30: Connects ToolIdentity.BURP as a typed, capability-bounded definition
    supporting the BURP execution backend.
    """
    from .registry import ToolCapability, ToolDefinition
    definition = ToolDefinition(
        name=ToolIdentity.BURP.value,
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
        supported_backends=frozenset({ExecutionBackend.BURP}),
        description="Controlled Burp Suite execution backend",
    )
    return registry.register(definition)


def default_burp_registry() -> Any:
    """A fresh registry with both default LAB tools and the controlled BURP tool registered."""
    from .registry import default_lab_registry
    registry = default_lab_registry()
    register_burp_tool(registry)
    return registry
