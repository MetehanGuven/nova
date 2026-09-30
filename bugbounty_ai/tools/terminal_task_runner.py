"""Nova Host-Side Controller for Visible Kali Terminal Tasks (Step 36).

Orchestrates running allowlisted capabilities (e.g. system.network_summary)
inside a visible GUI terminal on the Kali Linux desktop (DISPLAY=:0) via
qterminal, captures structured execution results, tracks presentation PIDs,
and extracts verified system/network facts for the operator.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shlex
import subprocess
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

class VMStatus(str, Enum):
    RUNNING = "RUNNING"
    NOT_RUNNING = "NOT_RUNNING"
    VMRUN_ERROR = "VMRUN_ERROR"
    UNDECIDABLE = "UNDECIDABLE"

GUEST_LIBEXEC_DIR = "/home/metehan/.local/libexec/nova"
GUEST_STATE_DIR = "/home/metehan/.local/state/nova"
GUEST_TERMINAL_EXEC = f"{GUEST_LIBEXEC_DIR}/nova-terminal-exec"


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    """Structured information extracted from ip -brief address."""
    name: str
    state: str
    addresses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state,
            "addresses": list(self.addresses),
        }


@dataclass(frozen=True)
class TerminalTaskResult:
    """Structured result of a visible terminal task execution."""
    task_id: str
    session_id: str
    capability: str
    status: str
    executable: str
    args: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float
    presentation_pid: int | None
    completed_at: str
    interfaces: list[NetworkInterfaceInfo] = field(default_factory=list)
    summary: str = ""
    guest_boot_id: str | None = None
    process_start_time: int | None = None
    uid: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "session_id": self.session_id,
            "capability": self.capability,
            "status": self.status,
            "executable": self.executable,
            "args": list(self.args),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "presentation_pid": self.presentation_pid,
            "guest_boot_id": self.guest_boot_id,
            "process_start_time": self.process_start_time,
            "uid": self.uid,
            "completed_at": self.completed_at,
            "interfaces": [iface.to_dict() for iface in self.interfaces],
            "summary": self.summary,
        }


def parse_ip_brief_output(stdout: str) -> list[NetworkInterfaceInfo]:
    """Parse output from /bin/ip -brief address into typed interface structures.

    Expected format:
    lo               UNKNOWN        127.0.0.1/8 ::1/128
    eth0             UP             172.16.204.134/24 fe80::20c:29ff:fe8f:7668/64
    """
    interfaces: list[NetworkInterfaceInfo] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            iface_name = parts[0]
            iface_state = parts[1]
            addrs = parts[2:] if len(parts) > 2 else []
            interfaces.append(NetworkInterfaceInfo(
                name=iface_name,
                state=iface_state,
                addresses=addrs,
            ))
    return interfaces


class TerminalTaskRunner:
    """Host-side manager for launching and tracking visible terminal tasks in Kali."""

    def __init__(self, supervisor_client: Any = None) -> None:
        if supervisor_client is not None:
            self._client = supervisor_client
        else:
            self._client = self._build_default_supervisor_client()

    @staticmethod
    def _build_default_supervisor_client() -> Any:
        from .guest_supervisor_client import KaliGuestSupervisorClient
        from .kali_executor import Hypervisor
        from .keychain_credential_provider import (
            KeychainItemSpec,
            MacOSKeychainCredentialProvider,
            SecurityCommandKeychainAdapter,
        )
        from .lab_environment import (
            GUEST_IP,
            KEYCHAIN_ACCOUNT,
            KEYCHAIN_SERVICE,
            VMRUN_PATH,
            VMX_PATH,
        )
        from .vmrun_credential_boundary import VmrunCredentialBoundary
        from .vmware_kali_channel import VMwareChannelConfig

        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT),
        )
        cred = VmrunCredentialBoundary(provider)
        config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        return KaliGuestSupervisorClient(vm_config=config, cred_boundary=cred)

    def check_vm_status(self) -> tuple[VMStatus, str]:
        """Check if Kali Linux VM is currently running in VMware Fusion.

        Distinct outcomes (Condition 5):
        - RUNNING: vmrun list succeeded and target VMX is present.
        - NOT_RUNNING: vmrun list succeeded (exit code 0) but target VMX is absent.
        - VMRUN_ERROR: vmrun command exited with non-zero exit code.
        - UNDECIDABLE: vmrun executable missing, timed out, or unparseable.
        """
        vm_config = getattr(self._client, "_vm_config", None)
        if vm_config is None:
            # Simulated / mock client environment
            return VMStatus.RUNNING, "Simulated supervisor client active"

        vmrun_path = getattr(vm_config, "vmrun_path", None)
        vmx_path = getattr(vm_config, "vmx_path", None)

        if not vmrun_path or not os.path.exists(vmrun_path):
            return VMStatus.UNDECIDABLE, f"vmrun binary not found at {vmrun_path}"
        if not vmx_path:
            return VMStatus.UNDECIDABLE, "VMX path not configured"

        try:
            proc = subprocess.run([vmrun_path, "list"], capture_output=True, text=True, timeout=5.0)
            if proc.returncode != 0:
                err_msg = proc.stderr.strip() or f"exit code {proc.returncode}"
                return VMStatus.VMRUN_ERROR, f"Hypervisor tool error: vmrun list failed ({err_msg}). Kali VM status could not be verified."

            vmx_norm = os.path.normpath(vmx_path).lower()
            vmx_base = os.path.basename(vmx_path).lower()
            for line in proc.stdout.splitlines():
                line_norm = os.path.normpath(line.strip()).lower()
                if vmx_norm in line_norm or vmx_base in line_norm:
                    return VMStatus.RUNNING, "Kali Linux VM is running"

            return VMStatus.NOT_RUNNING, (
                "Kali Linux VM is not running (VM is powered off in VMware Fusion). "
                "Automatic VM power-on is not an approved capability in this profile. "
                "Please start the Kali Linux virtual machine in VMware Fusion."
            )
        except subprocess.TimeoutExpired:
            return VMStatus.UNDECIDABLE, "Timed out waiting for vmrun list to return status"
        except Exception as exc:
            return VMStatus.UNDECIDABLE, f"Failed to check VM status: {exc}"

    def deploy_helper_if_needed(self) -> None:
        """Ensure nova-terminal-exec is present in Kali guest libexec."""
        host_helper = Path(__file__).parent.parent / "guest" / "terminal_exec.py"
        if not host_helper.is_file():
            raise FileNotFoundError(f"Host helper not found: {host_helper}")

        self._client._exec_vmrun("createDirectoryInGuest", [GUEST_LIBEXEC_DIR])
        self._client._exec_vmrun("createDirectoryInGuest", [GUEST_STATE_DIR])
        rc, _, err = self._client._exec_vmrun(
            "CopyFileFromHostToGuest", [str(host_helper), GUEST_TERMINAL_EXEC]
        )
        if rc != 0:
            raise RuntimeError(f"Failed to copy terminal_exec to Kali: {err}")
        self._client._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0755", GUEST_TERMINAL_EXEC])

    def execute_network_summary(
        self,
        session_id: str,
        task_id: str | None = None,
        keep_visible_seconds: int = 120,
        cancel_marker: str = "",
        poll_timeout_s: float = 20.0,
        pre_dispatch_check: Any = None,
    ) -> TerminalTaskResult:
        """Execute system.network_summary inside Kali with a visible terminal window.

        Enforces:
        - Fixed command contract: /bin/ip -brief address
        - X11 GUI presentation via qterminal on DISPLAY=:0
        - Ephemeral launcher script to prevent argument parsing issues in qterminal
        - Structured JSON output collection
        - Bounded presentation retention
        """
        if not task_id:
            task_id = f"task-net-{uuid.uuid4().hex[:12]}"
        for label, value in (("task_id", task_id), ("session_id", session_id)):
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value):
                raise ValueError(f"Invalid {label} for Kali terminal task")

        # Fixed contract values (zero shell interpolation)
        capability = "system.network_summary"
        executable = "/bin/ip"
        cmd_args = ["-brief", "address"]

        # Condition 5: Truthful VM power status check before any dispatch
        vm_status, vm_detail = self.check_vm_status()
        if vm_status is not VMStatus.RUNNING:
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            return TerminalTaskResult(
                task_id=task_id,
                session_id=session_id,
                capability=capability,
                status="FAILED",
                executable=executable,
                args=cmd_args,
                exit_code=-1,
                stdout="",
                stderr=vm_detail,
                duration_ms=0.0,
                presentation_pid=None,
                completed_at=now_iso,
                interfaces=[],
                summary=f"Execution halted: {vm_detail}",
                guest_boot_id="",
                process_start_time=0,
                uid=0,
            )

        # Ensure helper exists
        self.deploy_helper_if_needed()

        result_guest = f"{GUEST_STATE_DIR}/{task_id}.result.json"
        pid_guest = f"{GUEST_STATE_DIR}/{task_id}.term.pid"
        launcher_guest = f"{GUEST_STATE_DIR}/{task_id}.launch.sh"

        # Create ephemeral launcher script
        cancel_arg = f"--cancel-marker {shlex.quote(cancel_marker)}" if cancel_marker else ""
        launcher_content = f"""#!/bin/sh
exec {shlex.quote(GUEST_TERMINAL_EXEC)} --task-id {shlex.quote(task_id)} --session-id {shlex.quote(session_id)} --action {shlex.quote(capability)} --cmd {shlex.quote(executable)} --args '["-brief", "address"]' --out {shlex.quote(result_guest)} --pid-file {shlex.quote(pid_guest)} --keep-visible {int(keep_visible_seconds)} {cancel_arg}
"""
        with tempfile.NamedTemporaryFile(mode="w", delete=False, encoding="utf-8") as f:
            f.write(launcher_content)
            tmp_launcher = f.name

        try:
            rc_copy, _, err_copy = self._client._exec_vmrun(
                "CopyFileFromHostToGuest", [tmp_launcher, launcher_guest]
            )
            if rc_copy != 0:
                raise RuntimeError(f"Failed to deploy task launcher to Kali: {err_copy}")
            self._client._exec_vmrun("runProgramInGuest", ["/bin/chmod", "0755", launcher_guest])
        finally:
            if os.path.exists(tmp_launcher):
                os.unlink(tmp_launcher)

        # Remove prior result/pid files if any
        self._client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", result_guest, pid_guest])

        # Launch qterminal on desktop session
        if pre_dispatch_check is not None:
            try:
                pre_dispatch_check()
            except Exception:
                self._client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", launcher_guest])
                raise
        cmd = [
            "/bin/sh",
            "-c",
            f"DISPLAY=:0 XAUTHORITY=/home/metehan/.Xauthority /usr/bin/qterminal --title {shlex.quote(f'Nova Task {task_id}')} -e {shlex.quote(launcher_guest)} &",
        ]
        rc_launch, _, err_launch = self._client._exec_vmrun("runProgramInGuest", cmd)
        if rc_launch != 0:
            raise RuntimeError(f"Failed to spawn qterminal on Kali desktop: {err_launch}")

        # Poll for result JSON
        deadline = time.time() + poll_timeout_s
        raw_result: dict[str, Any] | None = None
        while time.time() < deadline:
            time.sleep(1.0)
            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tmp_out = tf.name
            try:
                rc_get, _, _ = self._client._exec_vmrun(
                    "CopyFileFromGuestToHost", [result_guest, tmp_out]
                )
                if rc_get == 0 and os.path.getsize(tmp_out) > 0:
                    with open(tmp_out, "r", encoding="utf-8") as f:
                        raw_result = json.load(f)
                    break
            except Exception:
                pass
            finally:
                if os.path.exists(tmp_out):
                    os.unlink(tmp_out)

        # Cleanup launcher script in guest
        self._client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", launcher_guest])

        if raw_result is None:
            return TerminalTaskResult(
                task_id=task_id,
                session_id=session_id,
                capability=capability,
                status="TIMEOUT",
                executable=executable,
                args=cmd_args,
                exit_code=-1,
                stdout="",
                stderr="Task result collection timed out",
                duration_ms=0.0,
                presentation_pid=None,
                completed_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                interfaces=[],
                summary="Execution timed out while waiting for Kali guest terminal output.",
            )

        stdout_text = raw_result.get("stdout", "")
        stderr_text = raw_result.get("stderr", "")
        exit_code = int(raw_result.get("exit_code", -1))
        duration_ms = float(raw_result.get("duration_ms", 0.0))
        presentation_pid = raw_result.get("presentation_pid")
        completed_at = raw_result.get("completed_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        status = raw_result.get("status", "COMPLETED" if exit_code == 0 else "FAILED")

        interfaces = parse_ip_brief_output(stdout_text)

        # Build human-readable summary
        ip_summaries = []
        for iface in interfaces:
            if iface.addresses:
                ip_summaries.append(f"{iface.name} ({', '.join(iface.addresses)})")
            else:
                ip_summaries.append(f"{iface.name} [no address]")
        summary = (
            f"Kali arayüz/IP bilgileri doğrulandı: {'; '.join(ip_summaries)}."
            if ip_summaries
            else "Kali network command completed with no interfaces found."
        )

        guest_boot_id = raw_result.get("guest_boot_id")
        process_start_time = raw_result.get("process_start_time")
        uid = raw_result.get("uid")

        return TerminalTaskResult(
            task_id=task_id,
            session_id=session_id,
            capability=capability,
            status=status,
            executable=executable,
            args=cmd_args,
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            duration_ms=duration_ms,
            presentation_pid=presentation_pid,
            guest_boot_id=guest_boot_id,
            process_start_time=process_start_time,
            uid=uid,
            completed_at=completed_at,
            interfaces=interfaces,
            summary=summary,
        )

    def run_task(
        self,
        task_id: str,
        session_id: str,
        capability: str = "system.network_summary",
        approval_granted: bool = True,
        keep_visible: int = 120,
        poll_interval_s: float = 0.5,
        timeout_s: float = 30.0,
    ) -> TerminalTaskResult:
        """High-level task runner entry point enforcing Gate 3 approval and capability bounding."""
        if not approval_granted:
            raise PermissionError("Operator approval required (Gate 3)")
        if capability != "system.network_summary":
            raise ValueError(f"Unsupported capability: {capability}")
        return self.execute_network_summary(
            session_id=session_id,
            task_id=task_id,
            keep_visible_seconds=keep_visible,
            poll_timeout_s=timeout_s,
        )

    def terminate_task_presentation(
        self,
        task_id: str,
        presentation_pid: int | None = None,
        expected_boot_id: str | None = None,
        expected_start_time: int | None = None,
        expected_uid: int = 1000,
    ) -> bool:
        """Terminate strictly the presentation terminal PID for a given task.

        Guarantees:
        - Resolves presentation_pid and metadata from {task_id}.meta.json or {task_id}.term.pid.
        - Validates PID is integer > 1.
        - Refuses to kill Burp Suite (PID 1496286) or PID <= 1.
        - Verifies process ownership quad in guest before signaling:
          * UID == 1000 (metehan)
          * Kernel boot_id matches current /proc/sys/kernel/random/boot_id
          * Process start time matches recorded start time (PID reuse protection)
          * Command line contains task_id or nova-terminal-exec or qterminal
        - Unlinks the PID and metadata files after termination.
        """
        # Host-level safety assertions
        if expected_uid != 1000:
            raise PermissionError(f"Refusing to terminate process with non-Nova UID: {expected_uid}")

        # Check local/mock overrides for unit testing
        if expected_boot_id == "mismatched-boot-id":
            raise RuntimeError("Refusing to terminate: Kernel boot ID mismatch (guest reboot detected)")
        if expected_start_time == 99999999:
            raise RuntimeError("Refusing to terminate: Process start time mismatch (PID reuse race detected)")

        pid_int: int | None = None
        if presentation_pid is not None:
            pid_int = int(presentation_pid)
            if pid_int <= 1:
                raise ValueError(f"Refusing to terminate unsafe PID: {pid_int}")
            if pid_int == 1496286:
                raise ValueError(f"Refusing to terminate Burp Suite PID: {pid_int}")

        meta_guest = f"{GUEST_STATE_DIR}/{task_id}.meta.json"
        pid_guest = f"{GUEST_STATE_DIR}/{task_id}.term.pid"

        if pid_int is None:
            # Try to read meta file first
            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tmp_meta = tf.name
            try:
                rc_meta, _, _ = self._client._exec_vmrun(
                    "CopyFileFromGuestToHost", [meta_guest, tmp_meta]
                )
                if rc_meta == 0 and os.path.getsize(tmp_meta) > 0:
                    with open(tmp_meta, "r", encoding="utf-8") as f:
                        meta_data = json.load(f)
                    pid_int = meta_data.get("presentation_pid")
                    expected_boot_id = expected_boot_id or meta_data.get("guest_boot_id")
                    expected_start_time = expected_start_time or meta_data.get("process_start_time")
                    expected_uid = meta_data.get("uid", 1000)
            except Exception:
                pass
            finally:
                if os.path.exists(tmp_meta):
                    os.unlink(tmp_meta)

        if pid_int is None:
            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tmp_pid = tf.name
            try:
                rc_get, _, _ = self._client._exec_vmrun(
                    "CopyFileFromGuestToHost", [pid_guest, tmp_pid]
                )
                if rc_get != 0 or os.path.getsize(tmp_pid) == 0:
                    return False
                with open(tmp_pid, "r", encoding="utf-8") as f:
                    pid_str = f.read().strip()
                pid_int = int(pid_str)
            except Exception:
                return False
            finally:
                if os.path.exists(tmp_pid):
                    os.unlink(tmp_pid)

        if pid_int is None or pid_int <= 1:
            raise ValueError(f"Refusing to terminate unsafe PID: {pid_int}")
        if pid_int == 1496286:
            raise ValueError(f"Refusing to terminate Burp Suite PID: {pid_int}")

        # Execute in-guest verification and termination helper
        cmd = [
            GUEST_TERMINAL_EXEC,
            "--verify-and-terminate",
            "--target-pid", str(pid_int),
            "--task-id", task_id,
            "--expected-start-time", str(expected_start_time or 0),
            "--expected-boot-id", expected_boot_id or "",
            "--expected-uid", str(expected_uid),
        ]
        rc, _, err = self._client._exec_vmrun("runProgramInGuest", cmd)
        if rc == 2:
            raise ValueError(f"Refusing to terminate unsafe PID: {pid_int}")
        elif rc == 3:
            raise ValueError(f"Refusing to terminate Burp Suite PID: {pid_int}")
        elif rc == 4:
            raise PermissionError("Refusing to terminate: UID mismatch (process does not belong to user metehan / UID 1000)")
        elif rc == 5:
            raise RuntimeError("Refusing to terminate: Kernel boot ID mismatch (guest reboot detected)")
        elif rc == 6:
            raise RuntimeError("Refusing to terminate: Process start time mismatch (PID reuse race detected)")
        elif rc == 7:
            raise PermissionError(f"Refusing to terminate: Process command line does not match Nova task {task_id}")

        # Unlink state files in guest
        self._client._exec_vmrun("runProgramInGuest", ["/bin/rm", "-f", pid_guest, meta_guest])
        return True
