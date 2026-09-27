"""Kali executor SKELETON (Phase 6.2) -- declarative only, still zero I/O.

This module reserves the real-executor slot without opening it. It exists so a
later, separately-approved phase can implement controlled Kali execution behind
the SAME abstraction the LAB executors already use -- and for no other reason.

Two hard invariants define this phase:

* The abstraction stays the EXISTING `ExperimentExecutor` ABC (research/executor).
  No new engine interface is introduced, so a second executor authority never
  comes into being. When real execution arrives it fills the same slot, still
  downstream of ExperimentRunner's seven gates.
* Nothing here performs I/O. This module imports no subprocess, socket, ssh,
  requests, urllib, importlib, os or shell primitive. It cannot build a command,
  a URL, an argument list, or a connection, and it holds no callable, handler or
  secret. `execute()` fails closed BEFORE anything could happen.

`KaliConnectionSpec` is pure, validated metadata: which hypervisor, which access
method, which network mode, which guest. It carries NO credentials, password,
API key or secret of any kind -- there is deliberately no field for one, so a
caller cannot smuggle a secret through this type.

VMware Fusion is the only hypervisor this project targets. UTM and VirtualBox
are NOT assumed anywhere; the allowlist below rejects them fail-closed.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..research.executor import ExecutorError, ExperimentExecutor, SimulatedResult
from ..research.experiment import Experiment
from .kali_channel import KaliControlChannel, NullControlChannel, UnsafeChannelError


class KaliConnectionSpecError(ValueError):
    """The connection metadata does not validate: an unsupported hypervisor,
    access method or network mode, or a missing required identifier. Fail
    closed -- an invalid spec can never be constructed."""


class KaliExecutorNotEnabledError(ExecutorError):
    """`execute()` was called while real execution is not fully enabled (the
    default). No I/O happens; the call is refused. A subclass of ExecutorError so
    existing runner/boundary handling catches it exactly like any other executor
    refusal."""


class KaliGuestExecutionError(ExecutorError):
    """A gated, enabled guest execution failed (session mismatch, unusable
    preparation, non-zero exit or timeout). Raised so the runner records the
    experiment as FAILED and produces NO observation or evidence -- a failed
    execution never becomes a fake success. Carries no credential or output."""


class Hypervisor(str, Enum):
    """Allowlisted hypervisors. Only VMware Fusion is supported; anything else
    (UTM, VirtualBox, ...) is not a value that can be selected."""
    VMWARE_FUSION = "vmware_fusion"


class KaliAccessMethod(str, Enum):
    """How Nova would reach the guest. Phase 6.2 accepts only UNCONFIGURED: no
    access path is wired, and none can be. Real methods (e.g. a gated guest
    control channel) are added only in a later phase, together with their
    gated, audited implementation -- never as bare metadata ahead of it."""
    UNCONFIGURED = "unconfigured"


class KaliNetworkMode(str, Enum):
    """Guest network posture. Restricted to isolating modes on purpose: the
    Kali guest must never become an unrestricted bridge from model output to the
    host or the wider network (CLAUDE.md §28). Bridged and NAT are therefore not
    selectable values."""
    HOST_ONLY = "host_only"
    ISOLATED = "isolated"


@dataclass(frozen=True)
class KaliConnectionSpec:
    """Immutable, secret-free connection metadata.

    Frozen so a validated spec cannot be mutated through a shared reference.
    Validation runs at construction: an invalid spec raises and never exists.
    """
    hypervisor: Hypervisor
    access_method: KaliAccessMethod
    network_mode: KaliNetworkMode
    guest_identifier: str
    guest_address: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.hypervisor, Hypervisor):
            raise KaliConnectionSpecError(
                f"unsupported hypervisor {self.hypervisor!r}; only "
                f"{Hypervisor.VMWARE_FUSION.value!r} is supported")
        if not isinstance(self.access_method, KaliAccessMethod):
            raise KaliConnectionSpecError(
                f"unsupported access_method {self.access_method!r}")
        if not isinstance(self.network_mode, KaliNetworkMode):
            raise KaliConnectionSpecError(
                f"unsupported network_mode {self.network_mode!r}")
        if not isinstance(self.guest_identifier, str) or not self.guest_identifier.strip():
            raise KaliConnectionSpecError("guest_identifier is required and non-empty")
        if self.guest_address is not None and (
                not isinstance(self.guest_address, str) or not self.guest_address.strip()):
            raise KaliConnectionSpecError(
                "guest_address, when provided, must be a non-empty string")


class KaliControlledExecutor(ExperimentExecutor):
    """The real-executor slot's Phase 6.2 skeleton: fully declarative, fails
    closed on every `execute()`.

    Constructed with a validated `KaliConnectionSpec` and a `KaliControlChannel`
    (defaulting to the refusing `NullControlChannel`). There is no handler map,
    no callable and no secret: the channel is type-checked, so a caller cannot
    inject a dynamic handler or a look-alike. The spec is provenance only; even
    a perfectly-formed spec and a real channel grant no permission to run,
    because this phase implements no execution at all.
    """

    def __init__(self, *, spec: KaliConnectionSpec,
                 channel: KaliControlChannel | None = None,
                 session_id: str | None = None, enabled: bool = False,
                 preparer=None, program_adapter=None, machine=None,
                 supervisor_client=None) -> None:
        if not isinstance(spec, KaliConnectionSpec):
            raise KaliConnectionSpecError(
                "KaliControlledExecutor requires a validated KaliConnectionSpec")
        if channel is None:
            channel = NullControlChannel()
        if not isinstance(channel, KaliControlChannel):
            raise UnsafeChannelError(
                "channel must be a KaliControlChannel; a callable or arbitrary "
                "object cannot be injected as a dynamic handler")
        # Real execution is opt-in: it needs enabled=True AND both injected
        # dependencies. Lazy imports here avoid an import cycle
        # (kali_executor <- vmware_kali_channel <- vmrun_program_adapter).
        if preparer is not None or program_adapter is not None:
            from .guest_execution_preparation import GuestExecutionPreparer
            from .vmrun_program_adapter import VmrunProgramAdapter
            if preparer is not None and not isinstance(preparer, GuestExecutionPreparer):
                raise KaliConnectionSpecError(
                    "preparer must be a GuestExecutionPreparer")
            if program_adapter is not None and not isinstance(program_adapter, VmrunProgramAdapter):
                raise KaliConnectionSpecError(
                    "program_adapter must be a VmrunProgramAdapter")
        self._spec = spec
        self._channel = channel
        self._session_id = session_id
        self._enabled = enabled is True
        self._preparer = preparer
        self._program_adapter = program_adapter
        # Optional SessionMachine, used ONLY to honour the existing emergency
        # stop on the non-experiment environment probes. No second stop
        # mechanism, and the 7-gate pipeline is unaffected.
        self._machine = machine
        self._supervisor_client = supervisor_client

    @property
    def supervisor_client(self):
        return self._supervisor_client

    @property
    def real_execution_enabled(self) -> bool:
        return self._enabled and self._preparer is not None and self._program_adapter is not None

    @property
    def spec(self) -> KaliConnectionSpec:
        return self._spec

    @property
    def channel(self) -> KaliControlChannel:
        return self._channel

    def execute(self, experiment: Experiment) -> SimulatedResult:
        """Run a gated guest execution, or fail closed.

        The runner calls this ONLY after all seven gates have passed (it is the
        executor stage). Even so, this stays fail-closed unless real execution
        was explicitly enabled with both injected dependencies. It never touches
        subprocess/os/shell/ssh itself: the single subprocess boundary lives in
        the injected VmrunProgramAdapter.

        Credential lookup happens here (inside the preparer) -- and therefore
        only after the gates -- never at construction or on a gate failure.
        """
        if not self.real_execution_enabled:
            raise KaliExecutorNotEnabledError(
                "Kali execution is not enabled: requires enabled=True with an "
                "injected preparer and program adapter; performs no I/O")

        # Session isolation: this executor only runs its own session's work.
        if self._session_id is not None and experiment.session_id != self._session_id:
            raise KaliGuestExecutionError(
                "experiment session does not match this executor's session")

        # Typed action only; map to a GuestOperation through the existing chain.
        from ..research.experiment import validate_action_type
        from .guest_actions import GuestActionMapper
        validate_action_type(experiment.action_type)
        operation = GuestActionMapper().to_operation(
            experiment.action_type, session_id=experiment.session_id,
            experiment_id=experiment.experiment_id, target_ref=experiment.target_ref,
            parameters=dict(experiment.parameters or {}))

        # Prepare (static program allowlist + credential boundary) then run
        # through the single subprocess boundary. Any failure raises -> the
        # runner records FAILED and creates no observation/evidence.
        prepared = self._preparer.prepare(operation)
        result = self._program_adapter.run_prepared(prepared)
        if result.timed_out or not result.success:
            raise KaliGuestExecutionError(
                f"guest execution failed (exit_code={result.exit_code}, "
                f"timed_out={result.timed_out})")

        # Honest outcome: the process completed, but a placeholder program
        # observes nothing about the target. That is NOT 'unknown' (an
        # inconclusive security observation) -- it is the absence of a security
        # observation, and the research layer must treat it as such.
        from ..research.execution_semantics import NO_OBSERVATION_OUTCOME
        return SimulatedResult(
            experiment_id=experiment.experiment_id,
            observation_key=f"obs-kali-{experiment.experiment_id}",
            outcome=NO_OBSERVATION_OUTCOME,
            detail="vmrun runProgramInGuest completed")

    # --- read-only environment probe (Phase 6.19B) --------------------------

    def _emergency_engaged(self) -> bool:
        """Reuse the existing kill switch / session state. No new mechanism."""
        if self._machine is None:
            return False
        from ..control.states import SessionState
        try:
            if self._machine.kill_switch_engaged():
                return True
            return self._machine.state is SessionState.EMERGENCY_STOPPED
        except Exception:  # noqa: BLE001 - an unreadable machine is not "healthy"
            return True

    def observe_identity(self, operation):
        """Run the typed, argument-less guest identity probe (/usr/bin/whoami).

        This is an ENVIRONMENT observation, not a research Observation: it is
        never persisted as one, never becomes Evidence and never supports a
        hypothesis. It reads exactly one bounded value -- the guest's own
        username -- and validates it; anything else fails closed rather than
        capturing arbitrary output.

        Fails closed on: not enabled, emergency stop, session mismatch, a
        non-zero/timed-out execution, or an implausible username.
        """
        from .guest_actions import GuestIdentityObservation, GuestIdentityOperation

        if not isinstance(operation, GuestIdentityOperation):
            raise KaliGuestExecutionError(
                f"observe_identity requires a GuestIdentityOperation; got "
                f"{type(operation).__name__}")
        if not self.real_execution_enabled:
            raise KaliExecutorNotEnabledError(
                "Kali execution is not enabled: requires enabled=True with an "
                "injected preparer and program adapter; performs no I/O")
        if self._emergency_engaged():
            raise KaliGuestExecutionError("emergency stop is engaged")
        if self._session_id is not None and operation.session_id != self._session_id:
            raise KaliGuestExecutionError(
                "operation session does not match this executor's session")

        prepared = self._preparer.prepare_identity(operation)
        result = self._program_adapter.run_prepared(prepared)
        if result.timed_out or not result.success:
            raise KaliGuestExecutionError(
                f"guest identity probe failed (exit_code={result.exit_code}, "
                f"timed_out={result.timed_out})")

        # Transformation is delegated to the typed result adapter (Phase 6.19C),
        # which re-checks the session, experiment, executable identity, empty
        # argument list, exit code and output bound before accepting a single
        # whole username token. It never parses arbitrary text.
        from .guest_identity_result import adapt_identity_result
        return adapt_identity_result(result, operation=operation,
                                     program_argv=prepared.program_argv())
