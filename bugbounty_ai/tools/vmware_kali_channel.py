"""VMware Fusion control channel (Phase 6.5) -- readiness/query only.

A VMware-Fusion-specific `KaliControlChannel`. It adds exactly the read-only
control operations a later phase will need and NOTHING that runs anything in the
guest:

    * resolve/validate the configured VMX (host-side path checks only)
    * check VMware Tools readiness   (vmrun checkToolsState)
    * obtain the guest IP            (vmrun getGuestIPAddress)

Hard boundaries for this phase:

* No guest command execution. `dispatch()` -- the KaliControlChannel execution
  surface -- still refuses fail-closed, exactly like NullControlChannel. This
  module invents no execution path.
* subprocess is isolated behind `VmrunAdapter` and used ONLY with a FIXED,
  allowlisted set of read-only vmrun subcommands, a list argv, and never
  shell=True. No model-generated string is ever an argument: arguments are the
  configured vmrun/vmx paths, chosen by the human operator, not by any model.
* The adapter is dependency-injected, so tests use a fake and never touch the
  host, VMware, or the network.
* Fail-closed config: hypervisor must be VMware Fusion; vmx and vmrun paths must
  be explicit; Tools must be ready before the channel is usable. There is NO
  credential/secret/password/token field anywhere, and no start/stop/reset/
  suspend, no network reconfiguration, no port forwarding, no SSH/VNC.
"""
from __future__ import annotations

import abc
import ipaddress
import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from .guest_actions import (
    GuestEnvironmentOperation,
    GuestOperation,
    GuestOperationTransport,
)
from .kali_channel import (
    ChannelRequest,
    ChannelRequestError,
    ChannelResult,
    ControlChannelClosedError,
    ControlChannelError,
    KaliControlChannel,
)
from .kali_executor import Hypervisor

# The ONLY vmrun subcommands this project may issue in this phase. Both are
# read-only: they query state, they never change it. Start/stop/reset/suspend
# and anything that mutates the VM are deliberately absent.
_VMRUN_READONLY_SUBCOMMANDS = frozenset({"checkToolsState", "getGuestIPAddress"})
_REQUIRED_TOOLS_STATE = "running"
_DEFAULT_VMRUN_TIMEOUT_S = 15


class VMwareChannelConfigError(ValueError):
    """Configuration does not validate: wrong hypervisor, non-explicit/invalid
    vmx or vmrun path, or a bad expected IP. Fail closed -- an invalid config
    can never be constructed."""


class VMwareChannelNotReadyError(ControlChannelError):
    """The channel cannot be considered usable: missing VMX/vmrun on disk,
    VMware Tools not running, or an invalid/mismatched guest IP."""


class VmrunError(ControlChannelError):
    """A read-only vmrun query failed. Carries only the subcommand and return
    code -- never raw output -- so nothing sensitive leaks into an error."""


@dataclass(frozen=True)
class VMwareChannelConfig:
    """Explicit, secret-free VMware Fusion configuration.

    Frozen; validated at construction. There is intentionally no field for a
    password, token, key or any credential.
    """
    hypervisor: Hypervisor
    vmx_path: str
    vmrun_path: str
    expected_guest_ip: str | None = None

    def __post_init__(self) -> None:
        if self.hypervisor is not Hypervisor.VMWARE_FUSION:
            raise VMwareChannelConfigError(
                f"hypervisor must be {Hypervisor.VMWARE_FUSION.value!r}; "
                f"got {self.hypervisor!r}")
        if (not isinstance(self.vmrun_path, str) or not self.vmrun_path.strip()
                or not os.path.isabs(self.vmrun_path)):
            raise VMwareChannelConfigError("vmrun_path must be an explicit absolute path")
        if (not isinstance(self.vmx_path, str) or not self.vmx_path.strip()
                or not os.path.isabs(self.vmx_path)
                or not self.vmx_path.endswith(".vmx")):
            raise VMwareChannelConfigError(
                "vmx_path must be an explicit absolute path ending in .vmx")
        if self.expected_guest_ip is not None:
            try:
                ipaddress.IPv4Address(self.expected_guest_ip)
            except (ipaddress.AddressValueError, ValueError) as exc:
                raise VMwareChannelConfigError(
                    "expected_guest_ip, when set, must be a valid IPv4 address") from exc


class VmrunAdapter(abc.ABC):
    """The tiny, typed vmrun surface. Two read-only queries and nothing else --
    no generic 'run this' method exists to hang arbitrary execution on."""

    @abc.abstractmethod
    def check_tools_state(self, vmx_path: str) -> str:
        ...

    @abc.abstractmethod
    def get_guest_ip(self, vmx_path: str) -> str:
        ...


class SubprocessVmrunAdapter(VmrunAdapter):
    """Real adapter: isolates subprocess to fixed, allowlisted read-only vmrun
    subcommands. List argv, never shell=True, fixed timeout."""

    def __init__(self, vmrun_path: str, *, timeout_s: int = _DEFAULT_VMRUN_TIMEOUT_S) -> None:
        if not isinstance(vmrun_path, str) or not vmrun_path.strip():
            raise VMwareChannelConfigError("vmrun_path is required")
        self._vmrun_path = vmrun_path
        self._timeout_s = int(timeout_s)

    def _query(self, subcommand: str, vmx_path: str) -> str:
        # subcommand is chosen from a fixed constant below, never from a caller
        # or a model; this guard is defence in depth.
        if subcommand not in _VMRUN_READONLY_SUBCOMMANDS:
            raise VmrunError(f"refusing non-allowlisted vmrun subcommand {subcommand!r}")
        argv = [self._vmrun_path, subcommand, vmx_path]  # fixed structure, list form
        try:
            proc = subprocess.run(  # no shell=True; arguments never string-joined
                argv, capture_output=True, text=True,
                timeout=self._timeout_s, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise VmrunError(f"vmrun {subcommand} could not run") from exc
        if proc.returncode != 0:
            err_text = ((proc.stderr or "") + " " + (proc.stdout or "")).lower()
            if "not powered on" in err_text or "powered off" in err_text:
                raise VmrunError(f"vmrun {subcommand}: VM is not powered on")
            # Deliberately do not echo arbitrary stdout/stderr into the error.
            raise VmrunError(f"vmrun {subcommand} exited with {proc.returncode}")
        return proc.stdout.strip()

    def check_tools_state(self, vmx_path: str) -> str:
        return self._query("checkToolsState", vmx_path)

    def get_guest_ip(self, vmx_path: str) -> str:
        return self._query("getGuestIPAddress", vmx_path)


@dataclass(frozen=True)
class VMwareReadiness:
    """Result of a readiness check -- provenance only, no secret."""
    vmx_path: str
    tools_ready: bool
    guest_ip: str


class VMwareKaliChannel(KaliControlChannel):
    """VMware Fusion channel: readiness/query operations + a fail-closed
    dispatch. Bound to one session; a request from another session is refused
    before anything else."""

    def __init__(self, *, config: VMwareChannelConfig, session_id: str,
                 adapter: VmrunAdapter,
                 exists: Callable[[str], bool] = os.path.isfile) -> None:
        if not isinstance(config, VMwareChannelConfig):
            raise VMwareChannelConfigError("config must be a VMwareChannelConfig")
        if not isinstance(session_id, str) or not session_id.strip():
            raise VMwareChannelConfigError("session_id is required and non-empty")
        # The adapter is injected but still type-checked: a callable or a
        # look-alike cannot be smuggled in as a dynamic handler.
        if not isinstance(adapter, VmrunAdapter):
            raise VMwareChannelConfigError(
                "adapter must be a VmrunAdapter; a callable or arbitrary object "
                "cannot be injected")
        self._config = config
        self._sid = session_id
        self._adapter = adapter
        self._exists = exists

    @property
    def config(self) -> VMwareChannelConfig:
        return self._config

    @property
    def session_id(self) -> str:
        return self._sid

    # --- readiness / query (host-side, read-only) ---------------------------

    def resolve_vmx(self) -> str:
        """Validate that the configured vmrun and vmx actually exist on the
        host. Host-side path checks only; nothing is started or contacted."""
        if not self._exists(self._config.vmrun_path):
            raise VMwareChannelNotReadyError("configured vmrun path does not exist")
        if not self._exists(self._config.vmx_path):
            raise VMwareChannelNotReadyError("configured VMX path does not exist")
        return self._config.vmx_path

    def tools_ready(self) -> bool:
        state = self._adapter.check_tools_state(self.resolve_vmx())
        return isinstance(state, str) and state.strip().lower() == _REQUIRED_TOOLS_STATE

    def guest_ip(self) -> str:
        raw = self._adapter.get_guest_ip(self.resolve_vmx())
        ip = raw.strip() if isinstance(raw, str) else ""
        try:
            ipaddress.IPv4Address(ip)
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise VMwareChannelNotReadyError("vmrun returned an invalid guest IP") from exc
        if self._config.expected_guest_ip is not None and ip != self._config.expected_guest_ip:
            raise VMwareChannelNotReadyError("guest IP does not match the configured value")
        return ip

    def ensure_ready(self) -> VMwareReadiness:
        """Fail-closed readiness gate: VMX present, Tools running, valid guest
        IP. VMware Tools must be ready before the channel is considered usable."""
        vmx = self.resolve_vmx()
        if not self.tools_ready():
            raise VMwareChannelNotReadyError("VMware Tools are not ready")
        ip = self.guest_ip()
        return VMwareReadiness(vmx_path=vmx, tools_ready=True, guest_ip=ip)

    # --- execution surface (still closed) -----------------------------------

    def dispatch(self, request: ChannelRequest) -> ChannelResult:
        """No guest command execution in this phase. Session isolation is
        enforced first, then the call is refused fail-closed."""
        if not isinstance(request, ChannelRequest):
            raise ChannelRequestError(
                f"dispatch requires a ChannelRequest; got {type(request).__name__}")
        if request.session_id != self._sid:
            raise ChannelRequestError(
                "request belongs to a different session than this channel")
        raise ControlChannelClosedError(
            "VMwareKaliChannel performs no guest command execution in this phase")


class VMwareGuestTransport(GuestOperationTransport):
    """VMware-specific typed transport.

    Two surfaces, both typed -- neither is a generic command runner:

    * `execute(GuestOperation)` -- the F3 TARGET actions. These stay fail-closed
      unconditionally, even when real execution is enabled: running an F3 action
      for real would require a program in the guest, which vmrun only allows with
      guest credentials (-gu/-gp). Phase 6.7 refuses to invent a credential
      mechanism, so these remain closed (see the phase's item 16).

    * `observe_environment(GuestEnvironmentOperation)` -- the ONE real path.
      Credential-free, read-only guest self-observation via the channel's
      allowlisted vmrun queries. Gated behind an explicit `enabled` switch that
      DEFAULTS TO FALSE and fails closed when off.

    Bound to one session; every call enforces session isolation first. No model
    text ever reaches vmrun: the real path takes NO parameters at all.
    """

    def __init__(self, channel: VMwareKaliChannel, *, enabled: bool = False) -> None:
        if not isinstance(channel, VMwareKaliChannel):
            raise VMwareChannelConfigError(
                "VMwareGuestTransport requires a VMwareKaliChannel")
        # Explicit, default-disabled switch for REAL vmrun execution.
        self._enabled = enabled is True
        self._channel = channel

    @property
    def session_id(self) -> str:
        return self._channel.session_id

    @property
    def real_execution_enabled(self) -> bool:
        return self._enabled

    def execute(self, operation: GuestOperation) -> ChannelResult:
        if not isinstance(operation, GuestOperation):
            raise ChannelRequestError(
                f"execute requires a GuestOperation; got {type(operation).__name__}")
        if operation.session_id != self._channel.session_id:
            raise ChannelRequestError(
                "operation belongs to a different session than this transport")
        # F3 target actions need an in-guest program (guest credentials). We do
        # not add credentials, so this stays closed regardless of `enabled`.
        raise ControlChannelClosedError(
            "F3 target guest execution is not implemented: it would require guest "
            "credentials, which are intentionally not supported")

    def observe_environment(self, operation: GuestEnvironmentOperation) -> ChannelResult:
        """The first real vmrun path: a bounded, read-only, credential-free
        observation of the guest environment. Fails closed unless explicitly
        enabled, and unless the guest is actually ready."""
        if not isinstance(operation, GuestEnvironmentOperation):
            raise ChannelRequestError(
                "observe_environment requires a GuestEnvironmentOperation; got "
                f"{type(operation).__name__}")
        if operation.session_id != self._channel.session_id:
            raise ChannelRequestError(
                "operation belongs to a different session than this transport")
        if not self._enabled:
            raise ControlChannelClosedError(
                "real VMware execution is disabled (enabled=False); refusing")
        # Real, allowlisted, read-only vmrun queries (checkToolsState +
        # getGuestIPAddress) via the injected adapter. No parameters, no target,
        # no guest modification, no external network. Not-ready/invalid IP raise
        # sanitized VMwareChannelNotReadyError from the channel.
        readiness = self._channel.ensure_ready()
        return ChannelResult(
            outcome="guest_environment_observed",
            detail=f"tools_ready={readiness.tools_ready} guest_ip={readiness.guest_ip}")
