"""Typed VMware/Kali readiness + credential-boundary verification (Phase 6.17).

Answers one question -- "is the real lab ready for a controlled guest execution?"
-- and never performs one. It executes no guest program, builds no command, and
adds no vmrun subcommand: every VMware fact comes from the EXISTING typed channel
(`checkToolsState` / `getGuestIPAddress` behind the fixed read-only allowlist).

Two deliberately separate surfaces:

* `KaliReadinessChecker.check()` -- read-only environment readiness. It NEVER
  touches a credential: no provider, no Keychain, no -gu/-gp. This is what makes
  "credentials are not requested before the execution gate" structurally true.
* `verify_credential_boundary()` -- an explicit, separate call that proves the
  Keychain -> provider -> GuestCredential -> VmrunCredentialBoundary ->
  CredentialArgvFragment chain produces a well-shaped fragment, WITHOUT running
  anything in the guest. It returns only a status and booleans: never the
  username, never the secret, and it keeps no reference to either.

Both fail closed, and neither can be handed a command, argv, executable or shell
string -- there is no parameter for one.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from .guest_credentials import (
    CredentialError,
    CredentialUnavailableError,
    GuestCredentialRequest,
)
from .kali_channel import ControlChannelError
from .kali_executor import Hypervisor, KaliConnectionSpec
from .vmrun_credential_boundary import VmrunCredentialBoundary
from .vmware_kali_channel import VMwareChannelNotReadyError, VMwareKaliChannel


class ReadinessError(ValueError):
    """The readiness checker was constructed with the wrong types. Fail closed."""


class ReadinessStatus(str, Enum):
    """Every terminal readiness verdict. Only READY permits a later phase to
    attempt a controlled execution -- and even then, all seven gates still apply."""
    READY = "READY"
    FEATURE_DISABLED = "FEATURE_DISABLED"
    VM_NOT_FOUND = "VM_NOT_FOUND"
    VM_POWERED_OFF = "VM_POWERED_OFF"
    VMWARE_TOOLS_NOT_READY = "VMWARE_TOOLS_NOT_READY"
    GUEST_IP_UNAVAILABLE = "GUEST_IP_UNAVAILABLE"
    CONTROL_CHANNEL_UNAVAILABLE = "CONTROL_CHANNEL_UNAVAILABLE"
    CREDENTIAL_UNAVAILABLE = "CREDENTIAL_UNAVAILABLE"
    HOST_IDENTITY_UNVERIFIED = "HOST_IDENTITY_UNVERIFIED"
    GUEST_IDENTITY_MISMATCH = "GUEST_IDENTITY_MISMATCH"
    UNSUPPORTED_CONFIGURATION = "UNSUPPORTED_CONFIGURATION"
    READINESS_FAILED = "READINESS_FAILED"

    # Legacy Phase 6.17 identifiers preserved for backwards compatibility
    VMRUN_UNAVAILABLE = "VMRUN_UNAVAILABLE"
    VMX_UNAVAILABLE = "VMX_UNAVAILABLE"
    VM_NOT_READY = "VM_NOT_READY"
    TOOLS_NOT_READY = "TOOLS_NOT_READY"
    INVALID_CONFIGURATION = "INVALID_CONFIGURATION"
    EMERGENCY_STOPPED = "EMERGENCY_STOPPED"
    GUEST_IP_MISMATCH = "GUEST_IP_MISMATCH"


@dataclass(frozen=True)
class ReadinessReport:
    """Immutable, secret-free readiness verdict."""
    status: ReadinessStatus
    detail: str = ""
    tools_ready: bool = False
    guest_ip: str | None = None
    vmx_path: str | None = None

    @property
    def is_ready(self) -> bool:
        return self.status is ReadinessStatus.READY


class KaliReadinessChecker:
    """Read-only readiness over the existing typed VMware channel.

    Holds a channel and a KaliConnectionSpec -- and deliberately NO credential
    provider by default, so a readiness check cannot cause a Keychain lookup.
    An optional SessionMachine lets the existing emergency stop veto readiness;
    no second stop mechanism is introduced.
    """

    def __init__(
        self,
        *,
        channel: VMwareKaliChannel,
        spec: KaliConnectionSpec,
        machine=None,
        exists: Callable[[str], bool] = os.path.isfile,
        enabled: bool = True,
        host_identity_verifier: Callable[[str], bool] | None = None,
        strict: bool = False,
    ) -> None:
        if not isinstance(channel, VMwareKaliChannel):
            raise ReadinessError("channel must be a VMwareKaliChannel")
        if not isinstance(spec, KaliConnectionSpec):
            raise ReadinessError("spec must be a KaliConnectionSpec")
        self._channel = channel
        self._spec = spec
        self._machine = machine
        self._exists = exists
        self._enabled = enabled
        self._host_identity_verifier = host_identity_verifier
        self._strict = strict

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

    def check(self, *, strict: bool | None = None) -> ReadinessReport:
        """Determine readiness. Read-only: no guest process, no VM modification,
        no arbitrary subcommand."""
        is_strict = self._strict if strict is None else strict

        if self._emergency_engaged():
            status = ReadinessStatus.READINESS_FAILED if is_strict else ReadinessStatus.EMERGENCY_STOPPED
            return ReadinessReport(status, "emergency stop is engaged")

        if not self._enabled:
            return ReadinessReport(ReadinessStatus.FEATURE_DISABLED,
                                   "Kali execution feature flag is disabled (fail closed)")

        config = self._channel.config
        # Configuration consistency (VMware Fusion only; spec/channel must agree).
        if config.hypervisor is not Hypervisor.VMWARE_FUSION or \
                self._spec.hypervisor is not Hypervisor.VMWARE_FUSION:
            status = ReadinessStatus.UNSUPPORTED_CONFIGURATION if is_strict else ReadinessStatus.INVALID_CONFIGURATION
            return ReadinessReport(status, "hypervisor must be VMware Fusion")
        if (config.expected_guest_ip is not None and self._spec.guest_address is not None
                and config.expected_guest_ip != self._spec.guest_address):
            status = ReadinessStatus.GUEST_IDENTITY_MISMATCH if is_strict else ReadinessStatus.INVALID_CONFIGURATION
            return ReadinessReport(status, "channel and spec disagree on the expected guest IP")

        # Host-side existence, classified precisely.
        if not self._exists(config.vmrun_path):
            status = ReadinessStatus.CONTROL_CHANNEL_UNAVAILABLE if is_strict else ReadinessStatus.VMRUN_UNAVAILABLE
            return ReadinessReport(status, "configured vmrun path does not exist")
        if not self._exists(config.vmx_path):
            status = ReadinessStatus.VM_NOT_FOUND if is_strict else ReadinessStatus.VMX_UNAVAILABLE
            return ReadinessReport(status, "configured VMX path does not exist")

        # Host / peer identity verification
        if self._host_identity_verifier is not None and not self._host_identity_verifier(config.vmx_path):
            return ReadinessReport(ReadinessStatus.HOST_IDENTITY_UNVERIFIED,
                                   "host / peer identity could not be verified")

        # VMware Tools and VM power state, through the existing read-only allowlisted subcommand.
        try:
            tools_ready = self._channel.tools_ready()
        except VMwareChannelNotReadyError as exc:
            msg = str(exc)
            if is_strict and ("not powered on" in msg.lower() or "not running" in msg.lower() or "off" in msg.lower()):
                return ReadinessReport(ReadinessStatus.VM_POWERED_OFF, msg)
            status = ReadinessStatus.VM_POWERED_OFF if is_strict else ReadinessStatus.VM_NOT_READY
            return ReadinessReport(status, msg)
        except ControlChannelError as exc:
            msg = str(exc)
            if is_strict and ("not powered on" in msg.lower() or "not running" in msg.lower() or "off" in msg.lower()):
                return ReadinessReport(ReadinessStatus.VM_POWERED_OFF, msg)
            status = ReadinessStatus.VM_POWERED_OFF if is_strict else ReadinessStatus.VM_NOT_READY
            return ReadinessReport(status, "vmrun could not query the VM")
        if not tools_ready:
            if is_strict:
                try:
                    self._channel.guest_ip()
                except ControlChannelError as exc:
                    msg = str(exc)
                    if "not powered on" in msg.lower() or "powered off" in msg.lower():
                        return ReadinessReport(ReadinessStatus.VM_POWERED_OFF,
                                               msg,
                                               vmx_path=config.vmx_path)
            status = ReadinessStatus.VMWARE_TOOLS_NOT_READY if is_strict else ReadinessStatus.TOOLS_NOT_READY
            return ReadinessReport(status,
                                   "VMware Tools are not running",
                                   vmx_path=config.vmx_path)

        # Guest IP, same read-only path.
        try:
            guest_ip = self._channel.guest_ip()
        except VMwareChannelNotReadyError as exc:
            msg = str(exc)
            if is_strict and ("not powered on" in msg.lower() or "not running" in msg.lower()):
                return ReadinessReport(ReadinessStatus.VM_POWERED_OFF, msg, vmx_path=config.vmx_path)
            return ReadinessReport(ReadinessStatus.GUEST_IP_UNAVAILABLE, str(exc),
                                   tools_ready=True, vmx_path=config.vmx_path)
        except ControlChannelError as exc:
            msg = str(exc)
            if is_strict and ("not powered on" in msg.lower() or "not running" in msg.lower()):
                return ReadinessReport(ReadinessStatus.VM_POWERED_OFF, msg, vmx_path=config.vmx_path)
            return ReadinessReport(ReadinessStatus.GUEST_IP_UNAVAILABLE,
                                   "vmrun could not obtain the guest IP",
                                   tools_ready=True, vmx_path=config.vmx_path)

        if not guest_ip:
            return ReadinessReport(ReadinessStatus.GUEST_IP_UNAVAILABLE,
                                   "guest IP is unavailable",
                                   tools_ready=True, vmx_path=config.vmx_path)

        # Cross-check against the KaliConnectionSpec's expected address.
        if self._spec.guest_address is not None and guest_ip != self._spec.guest_address:
            status = ReadinessStatus.GUEST_IDENTITY_MISMATCH if is_strict else ReadinessStatus.GUEST_IP_MISMATCH
            return ReadinessReport(status,
                                   "guest IP does not match the KaliConnectionSpec",
                                   tools_ready=True, guest_ip=guest_ip,
                                   vmx_path=config.vmx_path)

        return ReadinessReport(ReadinessStatus.READY, "environment is ready",
                               tools_ready=True, guest_ip=guest_ip,
                               vmx_path=config.vmx_path)


# --- credential boundary verification (separate, explicit, no execution) -------

class CredentialBoundaryStatus(str, Enum):
    OK = "OK"
    UNAVAILABLE = "UNAVAILABLE"          # no credential could be resolved
    MALFORMED = "MALFORMED"              # fragment shape is wrong
    INVALID_BOUNDARY = "INVALID_BOUNDARY"


@dataclass(frozen=True)
class CredentialBoundaryReport:
    """Secret-free verdict. Carries booleans and a status only -- never the
    username, never the password, never the argv."""
    status: CredentialBoundaryStatus
    detail: str = ""
    fragment_len: int = 0
    username_present: bool = False
    secret_present: bool = False

    @property
    def ok(self) -> bool:
        return self.status is CredentialBoundaryStatus.OK


def verify_credential_boundary(boundary: VmrunCredentialBoundary, *,
                               session_id: str) -> CredentialBoundaryReport:
    """Prove the credential chain yields a well-shaped `-gu/-gp` fragment without
    executing anything in the guest.

    Never returns, logs or stores the username or secret; only their presence is
    reported. A missing credential is a normal fail-closed UNAVAILABLE.
    """
    if not isinstance(boundary, VmrunCredentialBoundary):
        return CredentialBoundaryReport(CredentialBoundaryStatus.INVALID_BOUNDARY,
                                        "a VmrunCredentialBoundary is required")
    try:
        request = GuestCredentialRequest(session_id=session_id)
    except CredentialError as exc:
        return CredentialBoundaryReport(CredentialBoundaryStatus.MALFORMED, str(exc))

    try:
        fragment = boundary.build_credential_argv(request)
    except CredentialUnavailableError:
        return CredentialBoundaryReport(CredentialBoundaryStatus.UNAVAILABLE,
                                        "no credential is available (fail closed)")
    except CredentialError:
        # Generic on purpose: an error message must never carry credential text.
        return CredentialBoundaryReport(CredentialBoundaryStatus.MALFORMED,
                                        "credential could not be materialised")

    argv = fragment.reveal_argv()
    shaped = (len(argv) == 4 and argv[0] == "-gu" and argv[2] == "-gp")
    username_present = bool(shaped and argv[1])
    secret_present = bool(shaped and argv[3])
    length = len(argv)
    # Drop every reference to the credential material immediately.
    del argv, fragment

    if not (shaped and username_present and secret_present):
        return CredentialBoundaryReport(CredentialBoundaryStatus.MALFORMED,
                                        "credential argv fragment is not well-shaped",
                                        fragment_len=length)
    return CredentialBoundaryReport(CredentialBoundaryStatus.OK,
                                    "credential boundary produced a valid fragment",
                                    fragment_len=length, username_present=True,
                                    secret_present=True)
