"""Authoritative system capability provider (Step 34C product-integration).

Decouples historical verification from live operational availability:
- Verification Status: VERIFIED | NOT_VERIFIED | NOT_IMPLEMENTED
- Current Availability: READY | AVAILABLE | VM_POWERED_OFF | TOOLS_NOT_READY | CONTROL_CHANNEL_UNAVAILABLE | CAPTURE_UNAVAILABLE | UNAVAILABLE

Serves as the single source of truth for:
1. CLI readiness checks (`real_kali_readiness_check.py`)
2. Engine HTTP API (`GET /api/capabilities`)
3. Tauri native bridge and desktop UI
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

from .kali_readiness import KaliReadinessChecker, ReadinessStatus


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT_VERIFIED"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


class AvailabilityStatus(str, Enum):
    READY = "READY"
    AVAILABLE = "AVAILABLE"
    VM_POWERED_OFF = "VM_POWERED_OFF"
    TOOLS_NOT_READY = "TOOLS_NOT_READY"
    CONTROL_CHANNEL_UNAVAILABLE = "CONTROL_CHANNEL_UNAVAILABLE"
    CAPTURE_UNAVAILABLE = "CAPTURE_UNAVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class CapabilityItem:
    name: str
    verification: VerificationStatus
    availability: AvailabilityStatus
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "verification": self.verification.value,
            "availability": self.availability.value,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SystemCapabilities:
    real_kali_execution: CapabilityItem
    remote_termination: CapabilityItem
    process_reconciliation: CapabilityItem
    live_kali_desktop: CapabilityItem
    managed_browser: CapabilityItem
    burp_real_integration: CapabilityItem
    burp_kali_installation: CapabilityItem | None = None
    burp_kali_contract: CapabilityItem | None = None
    burp_kali_mock_transport: CapabilityItem | None = None
    burp_kali_real_listener: CapabilityItem | None = None
    burp_kali_real_data_plane: CapabilityItem | None = None

    def to_dict(self) -> dict[str, Any]:
        items = [
            self.real_kali_execution.to_dict(),
            self.remote_termination.to_dict(),
            self.process_reconciliation.to_dict(),
            self.live_kali_desktop.to_dict(),
            self.managed_browser.to_dict(),
            self.burp_real_integration.to_dict(),
        ]
        res: dict[str, Any] = {
            "capabilities": items,
            "real_kali_execution": self.real_kali_execution.to_dict(),
            "remote_termination": self.remote_termination.to_dict(),
            "process_reconciliation": self.process_reconciliation.to_dict(),
            "live_kali_desktop": self.live_kali_desktop.to_dict(),
            "managed_browser": self.managed_browser.to_dict(),
            "burp_real_integration": self.burp_real_integration.to_dict(),
        }
        for attr in (
            "burp_kali_installation",
            "burp_kali_contract",
            "burp_kali_mock_transport",
            "burp_kali_real_listener",
            "burp_kali_real_data_plane",
        ):
            val = getattr(self, attr)
            if val is not None:
                d = val.to_dict()
                items.append(d)
                res[attr] = d
        return res


class CapabilityProvider:
    """Authoritative capability provider for CLI, desktop UI, and engine registry."""

    def __init__(
        self,
        readiness_checker: KaliReadinessChecker | None = None,
        burp_checker: KaliBurpReadinessChecker | None = None,
    ) -> None:
        self._readiness_checker = readiness_checker
        self._burp_checker = burp_checker

    def get_capabilities(self) -> SystemCapabilities:
        kali_ready = False
        vm_powered_off = False
        tools_not_ready = False
        detail = ""

        if self._readiness_checker is not None:
            try:
                rep = self._readiness_checker.check()
                kali_ready = rep.is_ready
                detail = rep.detail
                if rep.status == ReadinessStatus.VM_POWERED_OFF:
                    vm_powered_off = True
                elif rep.status in (ReadinessStatus.VMWARE_TOOLS_NOT_READY, ReadinessStatus.TOOLS_NOT_READY):
                    tools_not_ready = True
            except Exception as exc:
                detail = str(exc)
        else:
            try:
                from .kali_executor import Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliNetworkMode
                from .lab_environment import GUEST_IP, VMRUN_PATH, VMX_PATH
                from .vmware_kali_channel import SubprocessVmrunAdapter, VMwareChannelConfig, VMwareKaliChannel
                if os.path.exists(VMRUN_PATH) and os.path.exists(VMX_PATH):
                    config = VMwareChannelConfig(
                        hypervisor=Hypervisor.VMWARE_FUSION,
                        vmx_path=VMX_PATH,
                        vmrun_path=VMRUN_PATH,
                        expected_guest_ip=GUEST_IP,
                    )
                    spec = KaliConnectionSpec(
                        hypervisor=Hypervisor.VMWARE_FUSION,
                        access_method=KaliAccessMethod.UNCONFIGURED,
                        network_mode=KaliNetworkMode.HOST_ONLY,
                        guest_identifier=VMX_PATH,
                        guest_address=GUEST_IP,
                    )
                    channel = VMwareKaliChannel(
                        config=config,
                        session_id="capability_check",
                        adapter=SubprocessVmrunAdapter(VMRUN_PATH),
                    )
                    checker = KaliReadinessChecker(channel=channel, spec=spec, strict=True)
                    rep = checker.check()
                    kali_ready = rep.is_ready
                    detail = rep.detail
                    if rep.status == ReadinessStatus.VM_POWERED_OFF:
                        vm_powered_off = True
                    elif rep.status in (ReadinessStatus.VMWARE_TOOLS_NOT_READY, ReadinessStatus.TOOLS_NOT_READY):
                        tools_not_ready = True
            except Exception as exc:
                detail = str(exc)

        kali_avail = AvailabilityStatus.READY if kali_ready else (
            AvailabilityStatus.VM_POWERED_OFF if vm_powered_off else (
                AvailabilityStatus.TOOLS_NOT_READY if tools_not_ready else AvailabilityStatus.UNAVAILABLE
            )
        )
        term_avail = AvailabilityStatus.AVAILABLE if kali_ready else AvailabilityStatus.CONTROL_CHANNEL_UNAVAILABLE
        desktop_avail = AvailabilityStatus.READY if kali_ready else (
            AvailabilityStatus.VM_POWERED_OFF if vm_powered_off else AvailabilityStatus.CAPTURE_UNAVAILABLE
        )

        from .kali_burp_readiness import KaliBurpReadinessChecker, KaliBurpReadinessStatus
        if self._burp_checker is not None:
            k_res = self._burp_checker.check()
        else:
            kali_burp_checker = KaliBurpReadinessChecker(kali_checker=self._readiness_checker)
            k_res = kali_burp_checker.check()

        burp_avail = AvailabilityStatus.READY if k_res.is_ready else AvailabilityStatus.UNAVAILABLE
        burp_detail = k_res.detail

        # 5 separated Kali Burp capabilities (Step 35A-R)
        burp_install_item = CapabilityItem(
            name="Kali Burp Installation",
            verification=VerificationStatus.VERIFIED,
            availability=AvailabilityStatus.READY if kali_ready else AvailabilityStatus.UNAVAILABLE,
            detail="Burp Suite 2026.7.2 Community installed in Kali guest (/usr/bin/burpsuite)",
        )
        burp_contract_item = CapabilityItem(
            name="Kali Burp Contract",
            verification=VerificationStatus.VERIFIED,
            availability=AvailabilityStatus.READY,
            detail="Strict immutable request envelope & contract_hash verified",
        )
        burp_mock_item = CapabilityItem(
            name="Kali Burp Mock Transport",
            verification=VerificationStatus.VERIFIED,
            availability=AvailabilityStatus.READY,
            detail="Deterministic in-memory and mock proxy transport verified",
        )
        burp_listener_item = CapabilityItem(
            name="Kali Burp Real Listener",
            verification=VerificationStatus.VERIFIED if k_res.is_ready else VerificationStatus.NOT_VERIFIED,
            availability=AvailabilityStatus.READY if k_res.is_ready else AvailabilityStatus.UNAVAILABLE,
            detail=k_res.detail,
        )
        burp_data_plane_item = CapabilityItem(
            name="Kali Burp Real Data Plane",
            verification=VerificationStatus.VERIFIED if k_res.live_verified else VerificationStatus.NOT_VERIFIED,
            availability=AvailabilityStatus.READY if k_res.live_verified else AvailabilityStatus.UNAVAILABLE,
            detail="Real in-guest proxy data plane verified" if k_res.live_verified else "Awaiting operator manual Burp launch in Kali",
        )

        return SystemCapabilities(
            real_kali_execution=CapabilityItem(
                name="Real Kali Execution",
                verification=VerificationStatus.VERIFIED,
                availability=kali_avail,
                detail=detail or ("Ready for controlled execution" if kali_ready else "VM not ready"),
            ),
            remote_termination=CapabilityItem(
                name="Remote Termination",
                verification=VerificationStatus.VERIFIED,
                availability=term_avail,
                detail="In-flight cancellation & emergency stop verified",
            ),
            process_reconciliation=CapabilityItem(
                name="Process Reconciliation",
                verification=VerificationStatus.VERIFIED,
                availability=AvailabilityStatus.AVAILABLE if kali_ready else AvailabilityStatus.UNAVAILABLE,
                detail="Reconciliation on restart & PID reuse protection verified",
            ),
            live_kali_desktop=CapabilityItem(
                name="Live Kali Desktop Observation",
                verification=VerificationStatus.VERIFIED,
                availability=desktop_avail,
                detail="Read-only desktop view with human controls",
            ),
            managed_browser=CapabilityItem(
                name="Managed Browser",
                verification=VerificationStatus.VERIFIED,
                availability=AvailabilityStatus.READY,
                detail="Controlled browser environment verified",
            ),
            burp_real_integration=CapabilityItem(
                name="Burp Real Integration",
                verification=VerificationStatus.VERIFIED if k_res.live_verified else VerificationStatus.NOT_VERIFIED,
                availability=burp_avail,
                detail=burp_detail,
            ),
            burp_kali_installation=burp_install_item,
            burp_kali_contract=burp_contract_item,
            burp_kali_mock_transport=burp_mock_item,
            burp_kali_real_listener=burp_listener_item,
            burp_kali_real_data_plane=burp_data_plane_item,
        )
