"""Typed execution-backend selection (Phase 6.15) -- LAB default, Kali opt-in.

The ResearchLoop already routes every execution through the tool control plane
(registry -> adapter -> ExecutionRequest -> ExecutionBoundary -> ExperimentRunner
-> 7 gates -> executor). Which executor sits in that final slot is decided by the
ExperimentRunner the loop is given. This module is the ONLY sanctioned way to
choose that executor, so the choice stays typed and fail-closed:

* The backend is chosen with an `ExecutionBackend` enum -- never a free string
  like "kali", and never an arbitrary executor object handed in by a caller.
* The LAB backend is the default and builds the existing LabControlledToolExecutor.
* The KALI backend requires a fully-typed `KaliExecutionConfig` (spec, session_id,
  validated preparer, validated program adapter, explicit `enabled`). This module
  builds the KaliControlledExecutor from those pieces; it never accepts a
  pre-made executor, a command, an argv, a subprocess or a shell.

Selecting KALI grants nothing on its own: the executor it builds is still
fail-closed unless `enabled=True` AND both dependencies are present, and it still
sits behind all seven gates. This module opens no socket, spawns no process and
reads no credential.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from ..research.executor import ExperimentExecutor


class ExecutionBackendError(ValueError):
    """Backend selection or Kali configuration did not validate. Fail closed."""


class ExecutionBackend(str, Enum):
    """The only selectable execution backends. A raw string is not one of these
    (isinstance check below), so `"kali"` or `"burp"` cannot select a backend by itself."""
    LAB = "lab"
    KALI = "kali"
    BURP = "burp"
    BROWSER = "browser"
    COORDINATED = "coordinated"


@dataclass(frozen=True)
class KaliExecutionConfig:
    """Typed, frozen Kali backend configuration. Carries only the existing
    security contract's pieces -- no executor object, no command, no argv."""
    spec: object                 # KaliConnectionSpec (validated below)
    session_id: str
    preparer: object             # GuestExecutionPreparer (validated below)
    program_adapter: object      # VmrunProgramAdapter (validated below)
    enabled: bool = False

    def __post_init__(self) -> None:
        # Lazy imports keep this module free of an import cycle with the executor
        # and adapter modules.
        from .guest_execution_preparation import GuestExecutionPreparer
        from .kali_executor import KaliConnectionSpec
        from .vmrun_program_adapter import VmrunProgramAdapter

        if not isinstance(self.spec, KaliConnectionSpec):
            raise ExecutionBackendError("spec must be a KaliConnectionSpec")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ExecutionBackendError("session_id is required and non-empty")
        if not isinstance(self.preparer, GuestExecutionPreparer):
            raise ExecutionBackendError("preparer must be a GuestExecutionPreparer")
        if not isinstance(self.program_adapter, VmrunProgramAdapter):
            raise ExecutionBackendError("program_adapter must be a VmrunProgramAdapter")
        if not isinstance(self.enabled, bool):
            raise ExecutionBackendError("enabled must be a bool")


@dataclass(frozen=True)
class BurpExecutionConfig:
    """Typed, frozen Burp backend configuration (Step 30).
    Carries only the existing security contract's pieces -- no executor object,
    no raw HTTP, no arbitrary shell."""
    spec: object                 # BurpConnectionSpec (validated below)
    session_id: str
    transport: object | None = None  # BurpTransport (validated below)
    enabled: bool = False
    timeout_s: float = 5.0
    max_response_bytes: int = 1048576  # 1 MiB ceiling

    def __post_init__(self) -> None:
        from .burp_executor import BurpConnectionSpec, BurpTransport

        if not isinstance(self.spec, BurpConnectionSpec):
            raise ExecutionBackendError("spec must be a BurpConnectionSpec")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ExecutionBackendError("session_id is required and non-empty")
        if self.transport is not None and not isinstance(self.transport, BurpTransport):
            raise ExecutionBackendError("transport must be a BurpTransport instance")
        if not isinstance(self.enabled, bool):
            raise ExecutionBackendError("enabled must be a bool")
        if not isinstance(self.timeout_s, (int, float)) or self.timeout_s <= 0:
            raise ExecutionBackendError("timeout_s must be a positive number")
        if not isinstance(self.max_response_bytes, int) or self.max_response_bytes <= 0:
            raise ExecutionBackendError("max_response_bytes must be a positive int")


@dataclass(frozen=True)
class BrowserExecutionConfig:
    """Typed, frozen Browser backend configuration (Step 31).
    Carries only the existing security contract's pieces -- no executor object,
    no arbitrary scripts, no arbitrary commands."""
    spec: object                 # BrowserConnectionSpec (validated below)
    session_id: str
    transport: object | None = None  # BrowserTransport (validated below)
    enabled: bool = False
    timeout_s: float = 5.0
    max_response_bytes: int = 1048576  # 1 MiB ceiling
    max_dom_text_length: int = 2048
    max_redirects: int = 0
    follow_redirects: bool = False
    headless: bool = True
    scope_guard: object | None = None
    policy: object | None = None

    def __post_init__(self) -> None:
        from .browser_executor import BrowserConnectionSpec, BrowserTransport

        if not isinstance(self.spec, BrowserConnectionSpec):
            raise ExecutionBackendError("spec must be a BrowserConnectionSpec")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ExecutionBackendError("session_id is required and non-empty")
        if self.transport is not None and not isinstance(self.transport, BrowserTransport):
            raise ExecutionBackendError("transport must be a BrowserTransport instance")
        if not isinstance(self.enabled, bool):
            raise ExecutionBackendError("enabled must be a bool")
        if not isinstance(self.timeout_s, (int, float)) or self.timeout_s <= 0:
            raise ExecutionBackendError("timeout_s must be a positive number")
        if not isinstance(self.max_response_bytes, int) or self.max_response_bytes <= 0:
            raise ExecutionBackendError("max_response_bytes must be a positive int")
        if not isinstance(self.max_dom_text_length, int) or self.max_dom_text_length <= 0:
            raise ExecutionBackendError("max_dom_text_length must be a positive int")
        if not isinstance(self.max_redirects, int) or self.max_redirects < 0:
            raise ExecutionBackendError("max_redirects must be a non-negative int")
        if not isinstance(self.follow_redirects, bool):
            raise ExecutionBackendError("follow_redirects must be a bool")
        if not isinstance(self.headless, bool):
            raise ExecutionBackendError("headless must be a bool")


class CoordinatedExecutor(ExperimentExecutor):
    """Coordinates execution across multiple controlled backends (Browser, Burp, Kali, Lab).

    Dispatches an Experiment to the specific backend executor associated with its
    tool binding in `experiment_tool_bindings` and the ToolRegistry.

    Guarantees:
    - Zero execution authority of its own: sits strictly downstream of ExperimentRunner's 7 security gates.
    - Deterministic routing: resolves tool binding from SQLite experiment_tool_bindings.
    - Fail-closed semantics: if a tool binding is missing, if no executor is configured for the target backend,
      or if the target executor is disabled/not ready, execution is refused with a typed error (never a fake success).
    - Zero silent fallback: if Burp or Kali fails or is disabled, it never silently falls back to Lab or Browser.
    """

    def __init__(
        self,
        *,
        conn: sqlite3.Connection,
        session_id: str,
        registry: Any,
        executors: Mapping[ExecutionBackend, ExperimentExecutor],
        machine: Any = None,
    ) -> None:
        self._conn = conn
        self._session_id = session_id
        self._registry = registry
        self._executors = dict(executors)
        self._machine = machine
        self.dispatched_counts: dict[ExecutionBackend, int] = {b: 0 for b in executors}

    @property
    def executors(self) -> dict[ExecutionBackend, ExperimentExecutor]:
        return dict(self._executors)

    def execute(self, experiment: Any) -> Any:
        if experiment.session_id != self._session_id:
            raise ExecutionBackendError(
                f"experiment session {experiment.session_id!r} does not match coordinator session {self._session_id!r}"
            )

        # 1. Authoritative tool binding from database (fail closed if missing)
        cur = self._conn.execute(
            """SELECT tool_id, tool_name, action_type
               FROM experiment_tool_bindings
               WHERE session_id = ? AND experiment_id = ?""",
            (self._session_id, experiment.experiment_id),
        )
        row = cur.fetchone()
        if row is None:
            raise ExecutionBackendError(
                f"no tool binding found in session {self._session_id!r} for experiment {experiment.experiment_id!r}; refusing unverified dispatch"
            )

        tool_id = row[0] if isinstance(row, tuple) else row["tool_id"]
        tool_name = row[1] if isinstance(row, tuple) else row["tool_name"]
        binding_action = row[2] if isinstance(row, tuple) else row["action_type"]

        # 2. Invariant: Action in binding must match the experiment's action
        if binding_action != experiment.action_type:
            raise ExecutionBackendError(
                f"binding action_type {binding_action!r} does not match experiment {experiment.action_type!r}; refusing dispatch"
            )

        # 3. Invariant: ToolRegistry must resolve tool_id, tool_name must match, and action must be declared
        if self._registry is None:
            raise ExecutionBackendError(
                "ToolRegistry is required for CoordinatedExecutor verification; refusing dispatch"
            )

        try:
            tool_def = self._registry.get(tool_id)
        except Exception as exc:
            raise ExecutionBackendError(
                f"bound tool {tool_id!r} could not be resolved in ToolRegistry: {exc}; refusing dispatch"
            ) from exc

        if tool_def.name != tool_name:
            raise ExecutionBackendError(
                f"registered tool name {tool_def.name!r} does not match binding tool name {tool_name!r}; refusing dispatch"
            )

        if experiment.action_type not in tool_def.action_types:
            raise ExecutionBackendError(
                f"action {experiment.action_type!r} is not declared by registered tool {tool_def.name!r}; refusing dispatch"
            )

        # 4. Invariant: Target backend must be supported by the registered tool and configured in executors
        target_backend: ExecutionBackend | None = None
        for b in tool_def.supported_backends:
            if b in self._executors:
                target_backend = b
                break

        if target_backend is None:
            raise ExecutionBackendError(
                f"tool {tool_def.name!r} (supported: {tool_def.supported_backends!r}) has no executor configured in session; refusing silent fallback"
            )

        executor = self._executors.get(target_backend)
        if executor is None:
            raise ExecutionBackendError(
                f"no executor configured for required backend {target_backend.value!r}; refusing silent fallback"
            )

        self.dispatched_counts[target_backend] = self.dispatched_counts.get(target_backend, 0) + 1
        return executor.execute(experiment)


def build_executor(backend: ExecutionBackend, *, conn: sqlite3.Connection,
                   session_id: str,
                   kali_config: KaliExecutionConfig | None = None,
                   burp_config: BurpExecutionConfig | None = None,
                   browser_config: BrowserExecutionConfig | None = None,
                   web_discovery: bool = False,
                   transport: object | None = None,
                   registry: object | None = None,
                   executors: Mapping[ExecutionBackend, ExperimentExecutor] | None = None,
                   machine: object | None = None) -> ExperimentExecutor:
    """Return the executor for a backend. LAB is the safe default; KALI, BURP,
    and BROWSER require matching, fully-typed configs. Anything else fails closed.

    `web_discovery` (LAB only, opt-in, default OFF) composes the Step 10/11
    HttpObserverExecutor ON TOP of the LAB controlled executor: observe.response
    experiments bound to http_observer make a bounded read-only GET and run
    deterministic discovery, while every other action still runs through the
    existing LAB simulator (the fallback). It grants no new authority -- the
    seven gates and the scope gate still decide whether anything runs.
    """
    if not isinstance(backend, ExecutionBackend):
        raise ExecutionBackendError(
            "backend must be an ExecutionBackend member, not a raw value")

    if backend is ExecutionBackend.LAB:
        from .lab_executor import LabControlledToolExecutor
        lab = LabControlledToolExecutor(conn=conn, session_id=session_id)
        if not web_discovery:
            return lab
        # Opt-in: wrap the LAB executor with the read-only HTTP observer. Lazy
        # import avoids an import cycle (http_observer imports this module).
        from .http_observer import DEFAULT_LIMITS, LoopbackHttpTransport, HttpTransport
        from .http_observer_executor import HttpObserverExecutor
        real_transport = transport if isinstance(transport, HttpTransport) \
            else LoopbackHttpTransport()
        return HttpObserverExecutor(
            conn=conn, session_id=session_id, transport=real_transport,
            limits=DEFAULT_LIMITS, fallback=lab)

    if backend is ExecutionBackend.KALI:
        if not isinstance(kali_config, KaliExecutionConfig):
            raise ExecutionBackendError("Kali backend requires a KaliExecutionConfig")
        if kali_config.session_id != session_id:
            raise ExecutionBackendError(
                "Kali config session does not match the target session")
        from .kali_executor import KaliControlledExecutor
        return KaliControlledExecutor(
            spec=kali_config.spec, session_id=session_id, enabled=kali_config.enabled,
            preparer=kali_config.preparer, program_adapter=kali_config.program_adapter)

    if backend is ExecutionBackend.BURP:
        if not isinstance(burp_config, BurpExecutionConfig):
            raise ExecutionBackendError("Burp backend requires a BurpExecutionConfig")
        if burp_config.session_id != session_id:
            raise ExecutionBackendError(
                "Burp config session does not match the target session")
        from .burp_executor import BurpControlledExecutor
        return BurpControlledExecutor(config=burp_config, machine=machine)

    if backend is ExecutionBackend.BROWSER:
        if not isinstance(browser_config, BrowserExecutionConfig):
            raise ExecutionBackendError("Browser backend requires a BrowserExecutionConfig")
        if browser_config.session_id != session_id:
            raise ExecutionBackendError(
                "Browser config session does not match the target session")
        from .browser_executor import BrowserControlledExecutor
        return BrowserControlledExecutor(config=browser_config, conn=conn, machine=machine)

    if backend is ExecutionBackend.COORDINATED:
        from .registry import default_coordinated_registry
        reg = registry or default_coordinated_registry()
        coordinated_executors: dict[ExecutionBackend, ExperimentExecutor] = {}

        # 1. LAB executor (always available as safe baseline)
        from .lab_executor import LabControlledToolExecutor
        lab = LabControlledToolExecutor(conn=conn, session_id=session_id)
        coordinated_executors[ExecutionBackend.LAB] = lab

        # 2. Browser executor (if browser_config provided)
        if browser_config is not None:
            from .browser_executor import BrowserControlledExecutor
            coordinated_executors[ExecutionBackend.BROWSER] = BrowserControlledExecutor(
                config=browser_config, conn=conn, machine=machine
            )

        # 3. Burp executor (if burp_config provided)
        if burp_config is not None:
            from .burp_executor import BurpControlledExecutor
            coordinated_executors[ExecutionBackend.BURP] = BurpControlledExecutor(
                config=burp_config, machine=machine
            )

        # 4. Kali executor (if kali_config provided)
        if kali_config is not None:
            from .kali_executor import KaliControlledExecutor
            coordinated_executors[ExecutionBackend.KALI] = KaliControlledExecutor(
                spec=kali_config.spec,
                session_id=session_id,
                enabled=kali_config.enabled,
                preparer=kali_config.preparer,
                program_adapter=kali_config.program_adapter,
            )

        if executors is not None:
            coordinated_executors.update(executors)

        return CoordinatedExecutor(
            conn=conn,
            session_id=session_id,
            registry=reg,
            executors=coordinated_executors,
            machine=machine,
        )

    raise ExecutionBackendError(f"unsupported backend {backend!r}")
