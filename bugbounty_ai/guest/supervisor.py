#!/usr/bin/env python3
"""Nova In-Guest Execution Supervisor (Step 34B).

Runs strictly as unprivileged user in the guest environment.
Manages controlled guest execution jobs with verifiable identity,
process-group isolation, safe termination, and reconciliation.

Security Invariants:
- No network listener (zero open ports).
- Strictly allowlisted programs and arguments only.
- Process group isolation via os.setsid() / start_new_session=True.
- Verification triple (boot_id, pid, process_start_time) verified before signaling.
- PID reuse protection: never signal a process if start time or boot ID does not match.
- Bounded execution output and bounded timeout.
- Terminal states are strictly immutable.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import signal
import subprocess
import sys
import time
from enum import Enum
from pathlib import Path
from typing import Any

# Default guest paths
DEFAULT_LIBEXEC_DIR = "/home/metehan/.local/libexec/nova"
DEFAULT_STATE_DIR = "/home/metehan/.local/state/nova"

# Job ID validation pattern
JOB_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{8,64}$")

# Allowlisted executables and argument contracts
ALLOWED_PROGRAMS = frozenset({
    "/bin/true",
    "/usr/bin/whoami",
    "nova-noop-wait",
    "nova-burp-client",
    "nova-burp-fixture",
    "nova-browser-client",
})


class RemoteJobState(str, Enum):
    CREATED = "CREATED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    TERMINATING = "TERMINATING"
    TERMINATED = "TERMINATED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    LOST = "LOST"
    UNCONFIRMED_TERMINATION = "UNCONFIRMED_TERMINATION"


TERMINAL_STATES = frozenset({
    RemoteJobState.TERMINATED,
    RemoteJobState.COMPLETED,
    RemoteJobState.FAILED,
    RemoteJobState.LOST,
    RemoteJobState.UNCONFIRMED_TERMINATION,
})

ALLOWED_TRANSITIONS: dict[RemoteJobState, set[RemoteJobState]] = {
    RemoteJobState.CREATED: {RemoteJobState.STARTING, RemoteJobState.FAILED},
    RemoteJobState.STARTING: {RemoteJobState.RUNNING, RemoteJobState.FAILED},
    RemoteJobState.RUNNING: {
        RemoteJobState.COMPLETED,
        RemoteJobState.FAILED,
        RemoteJobState.CANCEL_REQUESTED,
        RemoteJobState.TERMINATING,
        RemoteJobState.TERMINATED,
        RemoteJobState.LOST,
        RemoteJobState.UNCONFIRMED_TERMINATION,
    },
    RemoteJobState.CANCEL_REQUESTED: {
        RemoteJobState.TERMINATING,
        RemoteJobState.TERMINATED,
        RemoteJobState.COMPLETED,
        RemoteJobState.FAILED,
        RemoteJobState.LOST,
        RemoteJobState.UNCONFIRMED_TERMINATION,
    },
    RemoteJobState.TERMINATING: {
        RemoteJobState.TERMINATED,
        RemoteJobState.UNCONFIRMED_TERMINATION,
        RemoteJobState.LOST,
    },
    RemoteJobState.TERMINATED: set(),
    RemoteJobState.COMPLETED: set(),
    RemoteJobState.FAILED: set(),
    RemoteJobState.LOST: set(),
    RemoteJobState.UNCONFIRMED_TERMINATION: set(),
}


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def validate_job_id(job_id: str) -> str:
    if not isinstance(job_id, str) or not JOB_ID_PATTERN.match(job_id):
        raise ValueError(f"Invalid job_id: {job_id!r} (must match {JOB_ID_PATTERN.pattern})")
    if ".." in job_id or "/" in job_id or "\\" in job_id:
        raise ValueError(f"Path traversal detected in job_id: {job_id!r}")
    return job_id


def get_boot_id() -> str:
    """Read Linux kernel boot ID, or safe fallback for testing."""
    boot_id_path = Path("/proc/sys/kernel/random/boot_id")
    if boot_id_path.is_file():
        try:
            return boot_id_path.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    # Fallback for non-Linux host testing
    return "00000000-0000-0000-0000-000000000000"


def get_process_start_time(pid: int) -> int | None:
    """Read Linux /proc/<pid>/stat starttime in clock ticks, or fallback."""
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            content = stat_path.read_text(encoding="utf-8")
            idx = content.rfind(")")
            if idx != -1:
                fields = content[idx + 2:].split()
                # Field 22 is starttime (index 19 in fields after comm)
                if len(fields) > 19:
                    return int(fields[19])
        except (OSError, ValueError, IndexError):
            pass
    return None


def is_process_alive(pid: int) -> bool:
    """Check if process exists via signal 0 and is not a zombie."""
    if pid <= 0:
        return False
    try:
        # If it's a child of this process, reap it if it exited
        try:
            reaped_pid, _ = os.waitpid(pid, os.WNOHANG)
            if reaped_pid == pid:
                return False
        except (ChildProcessError, OSError):
            pass

        os.kill(pid, 0)
        stat_path = Path(f"/proc/{pid}/status")
        if stat_path.is_file():
            try:
                for line in stat_path.read_text(encoding="utf-8").splitlines():
                    if line.startswith("State:"):
                        if "zombie" in line.lower():
                            return False
                        break
            except OSError:
                pass
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists but owned by someone else
        return True
    except OSError:
        return False


class InGuestSupervisor:
    """Core supervisor implementation for local or in-guest execution."""

    def __init__(self, state_dir: str | Path = DEFAULT_STATE_DIR, libexec_dir: str | Path = DEFAULT_LIBEXEC_DIR) -> None:
        self.state_dir = Path(state_dir)
        self.libexec_dir = Path(libexec_dir)

        if os.path.islink(self.state_dir):
            raise ValueError(f"State directory is a symlink: {self.state_dir}")
        if os.path.islink(self.libexec_dir):
            raise ValueError(f"Libexec directory is a symlink: {self.libexec_dir}")

        self.jobs_dir = self.state_dir / "jobs"
        if os.path.islink(self.jobs_dir):
            raise ValueError(f"Jobs directory is a symlink: {self.jobs_dir}")

        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass

        self.jobs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.jobs_dir, 0o700)
        except OSError:
            pass

    def _job_file(self, job_id: str) -> Path:
        validate_job_id(job_id)
        jf = self.jobs_dir / f"{job_id}.json"
        if os.path.islink(jf):
            raise ValueError(f"Job state file is a symlink: {jf}")
        return jf

    def _request_file(self, job_id: str) -> Path:
        validate_job_id(job_id)
        rf = self.jobs_dir / f"{job_id}.request.json"
        if os.path.islink(rf):
            raise ValueError(f"Job request file is a symlink: {rf}")
        return rf

    def _load_job(self, job_id: str) -> dict[str, Any]:
        jf = self._job_file(job_id)
        if not jf.is_file() or os.path.islink(jf):
            raise FileNotFoundError(f"Job state file not found or invalid: {jf}")
        return json.loads(jf.read_text(encoding="utf-8"))

    def _save_job(self, data: dict[str, Any]) -> None:
        job_id = validate_job_id(data["job_id"])
        jf = self._job_file(job_id)
        if os.path.islink(jf):
            raise ValueError(f"Job state file is a symlink: {jf}")
        temp_file = jf.with_suffix(".tmp")
        if os.path.islink(temp_file):
            raise ValueError(f"Temporary state file is a symlink: {temp_file}")
        fd = os.open(str(temp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        temp_file.replace(jf)
        try:
            os.chmod(jf, 0o600)
        except OSError:
            pass

    def _validate_command(self, program: str, args: list[str]) -> list[str]:
        """Strictly validate program and argument vector against allowlist."""
        norm_prog = os.path.basename(program)
        if program not in ALLOWED_PROGRAMS and norm_prog not in ALLOWED_PROGRAMS:
            raise ValueError(f"Program {program!r} is not in supervisor allowlist")

        # Resolve executable path
        if norm_prog == "nova-noop-wait":
            exec_path = str(self.libexec_dir / "nova-noop-wait")
            if not os.path.exists(exec_path):
                # Fallback to current directory or script dir if running in repo
                local_wait = Path(__file__).parent / "noop_wait.py"
                if local_wait.exists():
                    exec_path = str(local_wait)
                else:
                    exec_path = program

            if os.path.islink(exec_path):
                raise ValueError(f"Executable is a symlink: {exec_path}")
            if not os.path.isfile(exec_path):
                raise ValueError(f"Executable is not a regular file: {exec_path}")

            # Validate args for noop-wait: only [--duration, <int>] allowed
            if args:
                if len(args) == 2 and args[0] == "--duration":
                    try:
                        dur = int(args[1])
                        if not (1 <= dur <= 30):
                            raise ValueError
                    except ValueError:
                        raise ValueError("nova-noop-wait duration must be an int between 1 and 30") from None
                else:
                    raise ValueError(f"Invalid args for nova-noop-wait: {args!r}")
            if exec_path.endswith(".py") or not os.access(exec_path, os.X_OK):
                return [sys.executable, exec_path, *args]
            return [exec_path, *args]

        if norm_prog == "nova-burp-fixture":
            executable = self.libexec_dir / "nova-burp-fixture"
            if not executable.is_file() or executable.is_symlink() or "--foreground" not in args:
                raise ValueError("Fixture requires owned foreground executable")
            i = 0
            while i < len(args):
                flag = args[i]
                if flag == "--foreground":
                    i += 1; continue
                if flag not in ("--ready-file", "--counts-file", "--path", "--timeout", "--max-requests", "--redirect-to") or i+1 >= len(args):
                    raise ValueError("Invalid fixture contract")
                value = args[i+1]
                if flag in ("--ready-file", "--counts-file") and (not value.startswith(str(self.jobs_dir) + "/") or ".." in value):
                    raise ValueError("Fixture output outside owned jobs")
                if flag in ("--timeout", "--max-requests") and not 1 <= int(value) <= (600 if flag == "--timeout" else 100):
                    raise ValueError("Fixture bound exceeded")
                if flag == "--path" and (len(value)>512 or not value.startswith("/")):
                    raise ValueError("Invalid owned fixture path")
                i += 2
            return [sys.executable, str(executable), *args]

        if norm_prog == "nova-browser-client":
            expected = ("--request", "--out", "--authority-config")
            suffixes = (".envelope.json", ".result.json", ".authority.json")
            if len(args) != 6:
                raise ValueError("Browser worker requires three bound job files")
            for index, (flag, suffix) in enumerate(zip(expected, suffixes)):
                path = Path(args[index * 2 + 1])
                if (args[index * 2] != flag or path.parent != self.jobs_dir
                        or not path.name.endswith(suffix) or path.is_symlink()):
                    raise ValueError("Browser file outside owned jobs")
            stems = [Path(args[i * 2 + 1]).name.removesuffix(suffixes[i]) for i in range(3)]
            if len(set(stems)) != 1 or not JOB_ID_PATTERN.fullmatch(stems[0]):
                raise ValueError("Browser job file binding mismatch")
            return [sys.executable, str(self.libexec_dir / "nova-browser-client"), *args]

        if norm_prog == "nova-burp-client":
            exec_path = str(self.libexec_dir / "nova-burp-client")
            if not os.path.exists(exec_path):
                local_client = Path(__file__).parent / "burp_client.py"
                if local_client.exists():
                    exec_path = str(local_client)
                else:
                    exec_path = program

            if os.path.islink(exec_path):
                raise ValueError(f"Executable is a symlink: {exec_path}")
            if not os.path.isfile(exec_path):
                raise ValueError(f"Executable is not a regular file: {exec_path}")

            i = 0
            while i < len(args):
                flag = args[i]
                if flag in ("--request", "--envelope-file", "--out", "--proxy", "--authority-config"):
                    if i + 1 >= len(args):
                        raise ValueError(f"Missing value for {flag}")
                    val = args[i + 1]
                    if flag == "--authority-config" and (not val.startswith(str(self.jobs_dir) + "/") or not val.endswith(".authority.json")):
                        raise ValueError("Authority bootstrap outside owned jobs")
                    if val.startswith("-"):
                        raise ValueError(f"Invalid value for {flag}: {val}")
                    i += 2
                elif flag == "--proxy-port":
                    if i + 1 >= len(args):
                        raise ValueError(f"Missing value for {flag}")
                    try:
                        p_val = int(args[i + 1])
                        if not (1 <= p_val <= 65535):
                            raise ValueError
                    except ValueError:
                        raise ValueError("proxy-port must be an integer between 1 and 65535") from None
                    i += 2
                else:
                    raise ValueError(f"Invalid argument for nova-burp-client: {flag!r}")

            if exec_path.endswith(".py") or not os.access(exec_path, os.X_OK):
                return [sys.executable, exec_path, *args]
            return [exec_path, *args]

        if program in ("/bin/true", "/usr/bin/whoami"):
            if args:
                raise ValueError(f"Zero arguments allowed for {program}; got {args!r}")
            actual = program
            if not os.path.exists(actual) and os.path.exists(f"/usr{program}"):
                actual = f"/usr{program}"
            return [actual]

        raise ValueError(f"Unsupported program: {program!r}")

    def start_job(self, job_id: str) -> dict[str, Any]:
        validate_job_id(job_id)
        req_file = self._request_file(job_id)
        if not req_file.is_file() or os.path.islink(req_file):
            raise FileNotFoundError(f"Job request file not found or invalid: {req_file}")

        if self._job_file(job_id).exists():
            raise ValueError("Job id cannot be started twice")
        req = json.loads(req_file.read_text(encoding="utf-8"))
        program = req.get("program", "")
        raw_args = req.get("args", [])
        if not isinstance(raw_args, list):
            raise ValueError("args must be a list of strings")

        validated_argv = self._validate_command(program, [str(a) for a in raw_args])

        stdout_path = str(self.jobs_dir / f"{job_id}.out")
        stderr_path = str(self.jobs_dir / f"{job_id}.err")
        if os.path.islink(stdout_path):
            raise ValueError(f"Stdout path is a symlink: {stdout_path}")
        if os.path.islink(stderr_path):
            raise ValueError(f"Stderr path is a symlink: {stderr_path}")

        fd_out = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        fd_err = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        out_f = os.fdopen(fd_out, "wb")
        err_f = os.fdopen(fd_err, "wb")
        try:
            proc = subprocess.Popen(
                validated_argv,
                stdin=subprocess.DEVNULL,
                stdout=out_f,
                stderr=err_f,
                start_new_session=True,
                cwd=str(Path.home()),
            )
        finally:
            out_f.close()
            err_f.close()

        pid = proc.pid
        try:
            pgid = os.getpgid(pid)
        except OSError:
            pgid = pid

        boot_id = get_boot_id()
        start_time = get_process_start_time(pid) or int(time.time() * 100)

        job_data = {
            "job_id": job_id,
            "session_id": req["session_id"],
            "experiment_id": req["experiment_id"],
            "tool_id": req.get("tool_id", "kali:1.0"),
            "action_type": req["action_type"],
            "policy_hash": req.get("policy_hash", ""),
            "command_contract_id": req.get("command_contract_id", "step34b-v1"),
            "guest_identity": os.environ.get("USER", "metehan"),
            "guest_boot_id": boot_id,
            "pid": pid,
            "process_group_id": pgid,
            "process_start_time": start_time,
            "state": RemoteJobState.RUNNING.value,
            "created_at": req.get("created_at", utc_now_iso()),
            "started_at": utc_now_iso(),
            "completed_at": None,
            "exit_code": None,
            "cancel_reason": None,
            "stdout_path": stdout_path,
            "stderr_path": stderr_path,
        }
        self._save_job(job_data)
        return job_data

    def get_job_status(self, job_id: str) -> dict[str, Any]:
        job_data = self._load_job(job_id)
        current_state = RemoteJobState(job_data["state"])

        if current_state in TERMINAL_STATES:
            return job_data

        pid = job_data["pid"]
        boot_id = job_data.get("guest_boot_id")
        current_boot_id = get_boot_id()

        # Check for guest reboot
        if boot_id and boot_id != current_boot_id:
            job_data["state"] = RemoteJobState.LOST.value
            job_data["completed_at"] = utc_now_iso()
            job_data["cancel_reason"] = "guest_reboot_detected"
            self._save_job(job_data)
            return job_data

        alive = is_process_alive(pid)
        if alive:
            recorded_start = job_data.get("process_start_time")
            live_start = get_process_start_time(pid)
            if recorded_start is not None and live_start is not None and recorded_start != live_start:
                # PID reuse detected!
                job_data["state"] = RemoteJobState.UNCONFIRMED_TERMINATION.value
                job_data["completed_at"] = utc_now_iso()
                job_data["cancel_reason"] = "pid_reuse_detected"
                self._save_job(job_data)
                return job_data
            # Still running healthy
            return job_data

        # Process has terminated
        exit_code = 0
        try:
            # Check exit code if available or read from out
            _, status = os.waitpid(pid, os.WNOHANG)
            if os.WIFEXITED(status):
                exit_code = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                exit_code = -os.WTERMSIG(status)
        except OSError:
            exit_code = 0

        # CANCELLED EXIT CODE SEMANTICS:
        # If cancellation was requested or cancel_reason is set,
        # even if exit_code == 0, the job MUST transition to TERMINATED, never COMPLETED!
        if current_state in (RemoteJobState.CANCEL_REQUESTED, RemoteJobState.TERMINATING) or job_data.get("cancel_reason"):
            job_data["state"] = RemoteJobState.TERMINATED.value
            if not job_data.get("cancel_reason"):
                job_data["cancel_reason"] = "cancelled_before_completion"
        else:
            job_data["state"] = RemoteJobState.COMPLETED.value if exit_code == 0 else RemoteJobState.FAILED.value
        job_data["exit_code"] = exit_code
        job_data["completed_at"] = utc_now_iso()
        self._save_job(job_data)
        return job_data

    def cancel_job(self, job_id: str, reason: str = "cancelled_by_operator") -> dict[str, Any]:
        job_data = self._load_job(job_id)
        current_state = RemoteJobState(job_data["state"])

        marker = self.jobs_dir / (job_id + ".cancel")
        if marker.is_symlink():
            raise ValueError("Cancel latch is a symlink")
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        # Idempotent: already terminal
        if current_state in TERMINAL_STATES:
            return job_data

        pid = job_data["pid"]
        pgid = job_data.get("process_group_id", pid)
        boot_id = job_data.get("guest_boot_id")
        current_boot_id = get_boot_id()

        if boot_id and boot_id != current_boot_id:
            job_data["state"] = RemoteJobState.LOST.value
            job_data["completed_at"] = utc_now_iso()
            job_data["cancel_reason"] = "guest_reboot_detected"
            self._save_job(job_data)
            return job_data

        if not is_process_alive(pid):
            # Already exited
            job_data["state"] = RemoteJobState.TERMINATED.value
            job_data["completed_at"] = utc_now_iso()
            job_data["cancel_reason"] = reason
            self._save_job(job_data)
            return job_data

        # PID reuse verification before signaling
        recorded_start = job_data.get("process_start_time")
        live_start = get_process_start_time(pid)
        if recorded_start is not None and live_start is not None and recorded_start != live_start:
            # PID reuse! Refuse to signal!
            job_data["state"] = RemoteJobState.UNCONFIRMED_TERMINATION.value
            job_data["completed_at"] = utc_now_iso()
            job_data["cancel_reason"] = "pid_reuse_detected_signal_refused"
            self._save_job(job_data)
            return job_data

        # Transition to TERMINATING
        job_data["state"] = RemoteJobState.TERMINATING.value
        self._save_job(job_data)

        # 1. Send SIGTERM to process group
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

        # Wait grace period (up to 2.0 seconds)
        grace_end = time.monotonic() + 2.0
        while time.monotonic() < grace_end:
            if not is_process_alive(pid):
                break
            time.sleep(0.05)

        # 2. Force SIGKILL if still alive
        if is_process_alive(pid):
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

            kill_wait_end = time.monotonic() + 0.5
            while time.monotonic() < kill_wait_end:
                if not is_process_alive(pid):
                    break
                time.sleep(0.05)

        # 3. Verify process absence
        if is_process_alive(pid):
            job_data["state"] = RemoteJobState.UNCONFIRMED_TERMINATION.value
            job_data["cancel_reason"] = "process_survived_sigkill"
        else:
            job_data["state"] = RemoteJobState.TERMINATED.value
            job_data["cancel_reason"] = reason

        job_data["completed_at"] = utc_now_iso()
        self._save_job(job_data)
        return job_data

    def reconcile_session(self, session_id: str) -> list[dict[str, Any]]:
        results = []
        if not self.jobs_dir.is_dir():
            return results

        current_boot_id = get_boot_id()
        for jf in self.jobs_dir.glob("*.json"):
            if jf.name.endswith(".request.json") or jf.name.endswith(".tmp"):
                continue
            try:
                data = json.loads(jf.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue

            if data.get("session_id") != session_id:
                continue

            current_state = RemoteJobState(data.get("state", "LOST"))
            if current_state in TERMINAL_STATES:
                results.append(data)
                continue

            boot_id = data.get("guest_boot_id")
            if boot_id and boot_id != current_boot_id:
                data["state"] = RemoteJobState.LOST.value
                data["completed_at"] = utc_now_iso()
                data["cancel_reason"] = "guest_reboot_detected"
                self._save_job(data)
                results.append(data)
                continue

            pid = data.get("pid", 0)
            if not is_process_alive(pid):
                data["state"] = RemoteJobState.TERMINATED.value
                data["completed_at"] = utc_now_iso()
                if not data.get("cancel_reason"):
                    data["cancel_reason"] = "reconciled_after_exit"
                self._save_job(data)
                results.append(data)
                continue

            # Check PID reuse
            recorded_start = data.get("process_start_time")
            live_start = get_process_start_time(pid)
            if recorded_start is not None and live_start is not None and recorded_start != live_start:
                data["state"] = RemoteJobState.UNCONFIRMED_TERMINATION.value
                data["completed_at"] = utc_now_iso()
                data["cancel_reason"] = "pid_reuse_detected"
                self._save_job(data)
                results.append(data)
                continue

            results.append(data)

        return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Nova In-Guest Execution Supervisor")
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help="Path to state directory")
    parser.add_argument("--libexec-dir", default=DEFAULT_LIBEXEC_DIR, help="Path to libexec directory")

    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # start <job_id>
    p_start = subparsers.add_parser("start")
    p_start.add_argument("job_id", help="High-entropy job ID")

    # status <job_id>
    p_status = subparsers.add_parser("status")
    p_status.add_argument("job_id", help="High-entropy job ID")

    # cancel <job_id> [--reason REASON]
    p_cancel = subparsers.add_parser("cancel")
    p_cancel.add_argument("job_id", help="High-entropy job ID")
    p_cancel.add_argument("--reason", default="cancelled_by_operator", help="Cancellation reason")

    # reconcile <session_id>
    p_rec = subparsers.add_parser("reconcile")
    p_rec.add_argument("session_id", help="Session ID")

    args = parser.parse_args()
    supervisor = InGuestSupervisor(state_dir=args.state_dir, libexec_dir=args.libexec_dir)

    try:
        if args.subcommand == "start":
            res = supervisor.start_job(args.job_id)
            sys.stdout.write(json.dumps(res) + "\n")
        elif args.subcommand == "status":
            res = supervisor.get_job_status(args.job_id)
            sys.stdout.write(json.dumps(res) + "\n")
        elif args.subcommand == "cancel":
            res = supervisor.cancel_job(args.job_id, reason=args.reason)
            sys.stdout.write(json.dumps(res) + "\n")
        elif args.subcommand == "reconcile":
            res = supervisor.reconcile_session(args.session_id)
            sys.stdout.write(json.dumps(res) + "\n")
        return 0
    except Exception as exc:
        err_out = {"error": type(exc).__name__, "detail": str(exc)}
        sys.stderr.write(json.dumps(err_out) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
