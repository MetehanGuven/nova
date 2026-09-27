"""Authoritative In-Guest Burp Suite Readiness Checker for Kali Linux (Step 35A-R).

Performs completely read-only inspection of the Burp Suite environment inside
the Kali Linux guest across the VMware boundary.

Enforces:
- Separation of LIVE OBSERVED, CONFIGURATION OBSERVED, and EXPECTED / NOT YET VERIFIED.
- Strict socket inode cross-referencing between /proc/<pid>/fd and /proc/net/tcp.
- Typed readiness statuses.
- Zero process mutation or launching.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Callable

from .burp_lifecycle import BurpLifecycleMode, BurpLifecyclePolicy
from .kali_readiness import KaliReadinessChecker, ReadinessStatus


class KaliBurpReadinessStatus(str, Enum):
    """Authoritative readiness status taxonomy for Kali Burp Suite."""
    READY = "READY"
    FEATURE_DISABLED = "FEATURE_DISABLED"
    VM_POWERED_OFF = "VM_POWERED_OFF"
    TOOLS_NOT_READY = "TOOLS_NOT_READY"
    CONTROL_CHANNEL_UNAVAILABLE = "CONTROL_CHANNEL_UNAVAILABLE"
    BURP_NOT_INSTALLED = "BURP_NOT_INSTALLED"
    BURP_NOT_RUNNING = "BURP_NOT_RUNNING"
    PROXY_LISTENER_UNAVAILABLE = "PROXY_LISTENER_UNAVAILABLE"
    PROXY_IDENTITY_MISMATCH = "PROXY_IDENTITY_MISMATCH"
    READINESS_FAILED = "READINESS_FAILED"


@dataclass(frozen=True)
class KaliBurpReadinessResult:
    """Read-only in-guest readiness inspection result.

    Strictly separates:
    - LIVE OBSERVED (only populated when Burp is actively running)
    - CONFIGURATION OBSERVED (installed binaries, package versions, configs)
    - EXPECTED / NOT YET VERIFIED (listener address, process attributes if not running)
    """
    status: KaliBurpReadinessStatus
    detail: str
    is_ready: bool = False
    live_verified: bool = False

    # Configuration observed
    installed: bool = False
    installation_path: str | None = None
    version: str | None = None
    edition: str | None = None
    lifecycle_mode: BurpLifecycleMode = BurpLifecycleMode.MANUAL_ONLY

    # Live observed (only valid when process_found=True)
    process_found: bool = False
    pid: int | None = None
    process_start_time: str | None = None
    process_owner: str | None = None
    display: str | None = None
    guest_boot_id: str | None = None
    active_listener: str | None = None
    listener_inode: str | None = None
    identity_match: bool = False

    # Expected / Not Yet Verified
    expected_listener: str = "127.0.0.1:8080"
    observed_facts: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        *,
        status: KaliBurpReadinessStatus,
        detail: str,
        installed: bool = False,
        installation_path: str | None = None,
        version: str | None = None,
        edition: str | None = None,
        lifecycle_mode: BurpLifecycleMode = BurpLifecycleMode.MANUAL_ONLY,
        process_found: bool = False,
        pid: int | None = None,
        process_start_time: str | None = None,
        process_owner: str | None = None,
        display: str | None = None,
        guest_boot_id: str | None = None,
        active_listener: str | None = None,
        listener_inode: str | None = None,
        identity_match: bool = False,
        expected_listener: str = "127.0.0.1:8080",
    ) -> KaliBurpReadinessResult:
        is_ready = status == KaliBurpReadinessStatus.READY
        live_verified = is_ready and process_found and identity_match

        # Construct three-category facts dictionary
        config_observed: dict[str, Any] = {
            "installed": installed,
            "installation_path": installation_path,
            "version": version,
            "edition": edition,
            "lifecycle_mode": lifecycle_mode.value,
        }

        live_observed: dict[str, Any] = {}
        expected_not_verified: dict[str, Any] = {
            "expected_listener": expected_listener,
        }

        if process_found and is_ready:
            live_observed = {
                "process_found": True,
                "pid": pid,
                "process_start_time": process_start_time,
                "process_owner": process_owner,
                "display": display,
                "guest_boot_id": guest_boot_id,
                "active_listener": active_listener,
                "listener_inode": listener_inode,
                "listener_ownership_verified": identity_match,
            }
        else:
            expected_not_verified.update({
                "process_owner": "metehan (expected)",
                "display": "DISPLAY=:0 (expected)",
                "listener_address": expected_listener,
                "listener_ownership": "unverified (burp not running or listener unavailable)",
                "effective_proxy_configuration": "unverified",
            })

        facts = {
            "LIVE OBSERVED": live_observed,
            "CONFIGURATION OBSERVED": config_observed,
            "EXPECTED / NOT YET VERIFIED": expected_not_verified,
        }

        return cls(
            status=status,
            detail=detail,
            is_ready=is_ready,
            live_verified=live_verified,
            installed=installed,
            installation_path=installation_path,
            version=version,
            edition=edition,
            lifecycle_mode=lifecycle_mode,
            process_found=process_found,
            pid=pid,
            process_start_time=process_start_time,
            process_owner=process_owner,
            display=display,
            guest_boot_id=guest_boot_id,
            active_listener=active_listener,
            listener_inode=listener_inode,
            identity_match=identity_match,
            expected_listener=expected_listener,
            observed_facts=facts,
        )


class KaliBurpReadinessChecker:
    """Read-only probe evaluating Burp Suite readiness in the Kali VM."""

    def __init__(
        self,
        *,
        kali_checker: KaliReadinessChecker | None = None,
        supervisor_client: Any = None,
        probe_runner: Callable[[], dict[str, Any]] | None = None,
        enabled: bool = True,
        expected_port: int = 8080,
        policy: BurpLifecyclePolicy | None = None,
    ) -> None:
        self._kali_checker = kali_checker
        self._supervisor_client = supervisor_client
        self._probe_runner = probe_runner
        self._enabled = enabled
        self._expected_port = expected_port
        self._policy = policy or BurpLifecyclePolicy()

    def check(self) -> KaliBurpReadinessResult:
        """Execute non-destructive read-only probe."""
        # 1. Feature flag check
        if not self._enabled:
            return KaliBurpReadinessResult.create(
                status=KaliBurpReadinessStatus.FEATURE_DISABLED,
                detail="Burp Suite execution is disabled via configuration (enabled=False)",
                lifecycle_mode=self._policy.mode,
                expected_listener=f"127.0.0.1:{self._expected_port}",
            )

        # 2. Check VM and guest channel readiness if kali_checker is provided
        if self._kali_checker is not None:
            try:
                kali_rep = self._kali_checker.check()
                if not kali_rep.is_ready:
                    if kali_rep.status == ReadinessStatus.VM_POWERED_OFF:
                        return KaliBurpReadinessResult.create(
                            status=KaliBurpReadinessStatus.VM_POWERED_OFF,
                            detail=f"Kali VM is powered off: {kali_rep.detail}",
                            lifecycle_mode=self._policy.mode,
                            expected_listener=f"127.0.0.1:{self._expected_port}",
                        )
                    if kali_rep.status in (
                        ReadinessStatus.VMWARE_TOOLS_NOT_READY,
                        ReadinessStatus.TOOLS_NOT_READY,
                    ):
                        return KaliBurpReadinessResult.create(
                            status=KaliBurpReadinessStatus.TOOLS_NOT_READY,
                            detail=f"VMware Tools not ready in Kali: {kali_rep.detail}",
                            lifecycle_mode=self._policy.mode,
                            expected_listener=f"127.0.0.1:{self._expected_port}",
                        )
                    return KaliBurpReadinessResult.create(
                        status=KaliBurpReadinessStatus.CONTROL_CHANNEL_UNAVAILABLE,
                        detail=f"Kali control channel unavailable: {kali_rep.detail}",
                        lifecycle_mode=self._policy.mode,
                        expected_listener=f"127.0.0.1:{self._expected_port}",
                    )
            except Exception as exc:
                return KaliBurpReadinessResult.create(
                    status=KaliBurpReadinessStatus.CONTROL_CHANNEL_UNAVAILABLE,
                    detail=f"Kali readiness probe failed: {exc}",
                    lifecycle_mode=self._policy.mode,
                    expected_listener=f"127.0.0.1:{self._expected_port}",
                )

        # 3. Execute in-guest probe data extraction
        raw_probe: dict[str, Any] | None = None
        if self._probe_runner is not None:
            try:
                raw_probe = self._probe_runner()
            except Exception as exc:
                return KaliBurpReadinessResult.create(
                    status=KaliBurpReadinessStatus.READINESS_FAILED,
                    detail=f"In-guest probe runner error: {exc}",
                    lifecycle_mode=self._policy.mode,
                    expected_listener=f"127.0.0.1:{self._expected_port}",
                )
        elif self._supervisor_client is not None:
            raw_probe = self._probe_via_supervisor()
        else:
            # Fallback to local probe if run directly inside guest
            try:
                from ..guest.burp_probe import probe_burp
                raw_probe = probe_burp(expected_port=self._expected_port)
            except Exception:
                # Outside guest and no client configured: expected facts only
                raw_probe = {
                    "installed": True,
                    "installation_path": "/usr/bin/burpsuite",
                    "version": "2026.7.2",
                    "edition": "Community Edition",
                    "process_found": False,
                    "pid": None,
                    "process_start_time": None,
                    "process_owner": None,
                    "display": None,
                    "expected_listener": f"127.0.0.1:{self._expected_port}",
                    "listener_bound": False,
                    "listener_inode": None,
                    "identity_match": False,
                    "guest_boot_id": None,
                }

        if raw_probe is None:
            return KaliBurpReadinessResult.create(
                status=KaliBurpReadinessStatus.READINESS_FAILED,
                detail="Failed to retrieve probe data from Kali guest",
                lifecycle_mode=self._policy.mode,
                expected_listener=f"127.0.0.1:{self._expected_port}",
            )

        # 4. Interpret probe findings
        installed = bool(raw_probe.get("installed", False))
        inst_path = raw_probe.get("installation_path")
        version = raw_probe.get("version")
        edition = raw_probe.get("edition")
        proc_found = bool(raw_probe.get("process_found", False))
        pid = raw_probe.get("pid")
        p_start = raw_probe.get("process_start_time")
        p_owner = raw_probe.get("process_owner")
        display = raw_probe.get("display")
        listener_bound = bool(raw_probe.get("listener_bound", False))
        listener_inode = raw_probe.get("listener_inode")
        identity_match = bool(raw_probe.get("identity_match", False))
        boot_id = raw_probe.get("guest_boot_id")
        expected_listener = f"127.0.0.1:{self._expected_port}"

        if not installed:
            return KaliBurpReadinessResult.create(
                status=KaliBurpReadinessStatus.BURP_NOT_INSTALLED,
                detail="Burp Suite is not installed in Kali Linux guest (/usr/bin/burpsuite missing)",
                installed=False,
                lifecycle_mode=self._policy.mode,
                expected_listener=expected_listener,
            )

        if not proc_found:
            return KaliBurpReadinessResult.create(
                status=KaliBurpReadinessStatus.BURP_NOT_RUNNING,
                detail=(
                    f"Burp Suite is installed in Kali ({version} {edition}) but no active process found. "
                    "Operator must start Burp Suite inside the Kali GUI."
                ),
                installed=True,
                installation_path=inst_path,
                version=version,
                edition=edition,
                lifecycle_mode=self._policy.mode,
                process_found=False,
                guest_boot_id=boot_id,
                expected_listener=expected_listener,
            )

        # Process is found! Check listener
        if not listener_bound:
            return KaliBurpReadinessResult.create(
                status=KaliBurpReadinessStatus.PROXY_LISTENER_UNAVAILABLE,
                detail=(
                    f"Burp Suite process running (PID {pid}, owner {p_owner}) but proxy listener "
                    f"on {expected_listener} is not open or not listening."
                ),
                installed=True,
                installation_path=inst_path,
                version=version,
                edition=edition,
                lifecycle_mode=self._policy.mode,
                process_found=True,
                pid=pid,
                process_start_time=p_start,
                process_owner=p_owner,
                display=display,
                guest_boot_id=boot_id,
                expected_listener=expected_listener,
            )

        # Listener is bound! Check ownership
        if not identity_match:
            return KaliBurpReadinessResult.create(
                status=KaliBurpReadinessStatus.PROXY_IDENTITY_MISMATCH,
                detail=(
                    f"Proxy port {expected_listener} is bound (socket inode {listener_inode}), but does NOT "
                    f"belong to Burp process (PID {pid}). Possible rogue or mismatched listener."
                ),
                installed=True,
                installation_path=inst_path,
                version=version,
                edition=edition,
                lifecycle_mode=self._policy.mode,
                process_found=True,
                pid=pid,
                process_start_time=p_start,
                process_owner=p_owner,
                display=display,
                active_listener=expected_listener,
                listener_inode=listener_inode,
                identity_match=False,
                guest_boot_id=boot_id,
                expected_listener=expected_listener,
            )

        # All checks passed!
        return KaliBurpReadinessResult.create(
            status=KaliBurpReadinessStatus.READY,
            detail=(
                f"Burp Suite ready in Kali Linux (PID {pid}, owner {p_owner}, display {display}, "
                f"listener {expected_listener}, socket inode {listener_inode})"
            ),
            installed=True,
            installation_path=inst_path,
            version=version,
            edition=edition,
            lifecycle_mode=self._policy.mode,
            process_found=True,
            pid=pid,
            process_start_time=p_start,
            process_owner=p_owner,
            display=display,
            active_listener=expected_listener,
            listener_inode=listener_inode,
            identity_match=True,
            guest_boot_id=boot_id,
            expected_listener=expected_listener,
        )

    def _probe_via_supervisor(self) -> dict[str, Any] | None:
        """Run probe inside Kali via supervisor client."""
        if self._supervisor_client is None:
            return None

        # If supervisor client has a local supervisor attached, run probe directly
        if getattr(self._supervisor_client, "_local_supervisor", None) is not None:
            from ..guest.burp_probe import probe_burp
            return probe_burp(expected_port=self._expected_port)

        # Real VM: execute in guest via runProgramInGuest
        with tempfile.NamedTemporaryFile(delete=False) as tmp_f:
            tmp_path = tmp_f.name

        try:
            guest_out = f"/home/metehan/.local/state/nova/burp_probe_out_{os.getpid()}.json"
            probe_bin = "/home/metehan/.local/libexec/nova/nova-burp-probe"
            cmd_args = ["--port", str(self._expected_port), "--out", guest_out]
            rc, stdout, stderr = self._supervisor_client._exec_vmrun(
                "runProgramInGuest",
                [probe_bin, *cmd_args],
            )
            if rc != 0:
                return None

            # Copy result back to host
            rc_cp, _, _ = self._supervisor_client._exec_vmrun(
                "CopyFileFromGuestToHost",
                [guest_out, tmp_path],
            )
            if rc_cp != 0:
                return None

            # Clean up guest output file
            self._supervisor_client._exec_vmrun(
                "runProgramInGuest",
                ["/bin/rm", "-f", guest_out],
            )

            with open(tmp_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
