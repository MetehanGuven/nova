"""Controlled Kali Execution Adapter (Step 29).

Bridges the typed Step 28 ToolContract layer to the KaliControlledExecutor backend:

    ToolRequest -> KaliControlledAdapter (typed capability dispatch)
                -> GuestActionMapper -> GuestExecutionPreparer
                -> VmrunProgramAdapter -> VMware / Kali Guest -> ToolResult

Non-negotiable architectural boundaries:
- AI advisory, deterministic control authoritative.
- AI has zero execution authority and cannot choose tools, execute arbitrary commands,
  specify executable paths, or bypass gates.
- Strict rejection of arbitrary shell execution (NO execute(command), shell(command), etc.).
- Execution is strictly capability-specific (execute_observe_response, execute_parameter_probe,
  execute_resource_comparison, execute_role_comparison).
- Real Kali execution is default OFF (enabled=False).
- Credentials never enter ToolRequest, ToolResult, AI context, or logs.
- Bounded output (1 MiB ceiling) and bounded timeouts.
"""
from __future__ import annotations

import types
from typing import Any, Mapping

from ..control.states import SessionState
from ..research.executor import ExecutorError, SimulatedResult
from ..research.experiment import Experiment, ExperimentStatus
from .contracts import (
    ExecutionBoundaryRequiredError,
    ExecutionRejectedError,
    MalformedRequestError,
    MAX_OUTPUT_BYTES,
    ToolContractError,
    ToolIdentity,
    ToolRequest,
    ToolResult,
    UnsupportedActionError,
    validate_tool_request,
)
from .execution_backend import KaliExecutionConfig
from .guest_actions import (
    GuestActionMapper,
    GuestIdentityObservation,
    GuestIdentityOperation,
    GuestOperation,
)
from .kali_executor import (
    KaliControlledExecutor,
    KaliExecutorNotEnabledError,
    KaliGuestExecutionError,
)


class KaliControlledAdapter:
    """Capability-specific controlled adapter for Kali Linux guest execution."""

    def __init__(
        self,
        *,
        config: KaliExecutionConfig | None = None,
        executor: KaliControlledExecutor | None = None,
        session_id: str | None = None,
        enabled: bool = False,
        machine: Any = None,
    ) -> None:
        if config is not None and not isinstance(config, KaliExecutionConfig):
            raise KaliGuestExecutionError("config must be a KaliExecutionConfig")
        if executor is not None and not isinstance(executor, KaliControlledExecutor):
            raise KaliGuestExecutionError("executor must be a KaliControlledExecutor")

        self._session_id = session_id or (config.session_id if config else None)
        self._enabled = enabled or (config.enabled if config else False)
        self._machine = machine

        if executor is not None:
            self._executor = executor
        elif config is not None:
            self._executor = KaliControlledExecutor(
                spec=config.spec,
                session_id=self._session_id,
                enabled=self._enabled,
                preparer=config.preparer,
                program_adapter=config.program_adapter,
                machine=machine,
            )
        else:
            self._executor = None

    @property
    def is_enabled(self) -> bool:
        return self._enabled and self._executor is not None and self._executor.real_execution_enabled

    @property
    def executor(self) -> KaliControlledExecutor | None:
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

    # --- Capability-Specific Execution Operations (Section 5) ----------------

    def execute_observe_response(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled read-only observation in the Kali guest."""
        return self._run_capability(request, "observe.response")

    def execute_parameter_probe(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled parameter probe in the Kali guest."""
        return self._run_capability(request, "probe.parameter")

    def execute_resource_comparison(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled resource comparison in the Kali guest."""
        return self._run_capability(request, "compare.resource_access")

    def execute_role_comparison(self, request: ToolRequest) -> ToolResult:
        """Execute a controlled role comparison in the Kali guest."""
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
            raise UnsupportedActionError(f"action {request.action_type!r} is not supported by Kali adapter")
        return handler(request)

    def _run_capability(self, request: ToolRequest, expected_action: str) -> ToolResult:
        if not isinstance(request, ToolRequest):
            raise MalformedRequestError("request must be an instance of ToolRequest")
        if request.action_type != expected_action:
            raise UnsupportedActionError(
                f"expected action {expected_action!r}, got {request.action_type!r}"
            )
        if not self.is_enabled:
            raise KaliExecutorNotEnabledError(
                "Kali execution is not enabled: requires enabled=True with injected dependencies; performs no I/O"
            )
        if self._emergency_engaged():
            raise KaliGuestExecutionError("execution halted: emergency stop or non-running state is engaged")
        if self._session_id is not None and request.session_id != self._session_id:
            raise KaliGuestExecutionError(
                f"request session {request.session_id!r} does not match adapter session {self._session_id!r}"
            )

        # Build an internal Experiment representation to feed into KaliControlledExecutor
        experiment = Experiment(
            experiment_id=request.experiment_id,
            session_id=request.session_id,
            hypothesis_id=request.hypothesis_id,
            target_ref=request.target_ref,
            action_type=request.action_type,
            idempotency_key=f"idem|{request.session_id}|{request.hypothesis_id}|{request.action_type}|{request.target_ref}",
            parameters=dict(request.parameters),
            planned_by="KaliControlledAdapter",
            scope_ref=request.target_ref,
            authorization_source="kali",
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

    # --- Guest Identity & Environment Probe (Section 8) ---------------------

    def observe_identity(self, session_id: str, experiment_id: str) -> GuestIdentityObservation:
        """Run the typed, argument-less guest identity probe (/usr/bin/whoami)."""
        if not self.is_enabled:
            raise KaliExecutorNotEnabledError("Kali execution is not enabled")
        if self._executor is None:
            raise KaliExecutorNotEnabledError("no Kali executor configured")
        operation = GuestIdentityOperation(session_id=session_id, experiment_id=experiment_id)
        return self._executor.observe_identity(operation)

    def verify_guest_identity(
        self, session_id: str, experiment_id: str, expected_username: str
    ) -> bool:
        """Verify that the guest username matches the expected identity. Fails closed on mismatch."""
        obs = self.observe_identity(session_id, experiment_id)
        if obs.username != expected_username:
            raise KaliGuestExecutionError(
                f"guest identity mismatch: expected {expected_username!r}, got {obs.username!r}"
            )
        return True


def register_kali_tool(registry: Any) -> Any:
    """Register the controlled Kali tool in the authoritative ToolRegistry.

    Step 29: Connects ToolIdentity.KALI as a typed, capability-bounded definition
    supporting the KALI execution backend.
    """
    from .execution_backend import ExecutionBackend
    from .registry import ToolCapability, ToolDefinition
    definition = ToolDefinition(
        name=ToolIdentity.KALI.value,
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
        supported_backends=frozenset({ExecutionBackend.KALI}),
        description="Controlled Kali VM execution backend",
    )
    return registry.register(definition)


def default_kali_registry() -> Any:
    """A fresh registry with both default LAB tools and the controlled KALI tool registered."""
    from .registry import default_lab_registry
    registry = default_lab_registry()
    register_kali_tool(registry)
    return registry

