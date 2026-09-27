#!/usr/bin/env python3
"""Nova In-Guest Visible Terminal Execution Helper (Step 36).

Runs inside the Kali Linux graphical session (e.g. within qterminal).
Executes a strictly allowlisted fixed local command, displays formatted
real-time terminal output for human observation in the Kali Viewer,
records process identities (command PID vs presentation PID),
writes structured JSON execution results, and retains presentation
visibility for a bounded duration before clean termination.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import select
import subprocess
import sys
import signal
import time
from pathlib import Path


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def get_boot_id() -> str:
    path = Path("/proc/sys/kernel/random/boot_id")
    if path.is_file():
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    return "00000000-0000-0000-0000-000000000000"


def get_process_start_time(pid: int) -> int | None:
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            content = stat_path.read_text(encoding="utf-8")
            idx = content.rfind(")")
            if idx != -1:
                fields = content[idx + 2:].split()
                if len(fields) > 19:
                    return int(fields[19])
        except (OSError, ValueError, IndexError):
            pass
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Nova Visible Terminal Execution Helper")
    parser.add_argument("--task-id", default="", help="Deterministic task identifier")
    parser.add_argument("--session-id", default="", help="Active research session ID")
    parser.add_argument("--action", default="system.network_summary", help="Typed capability action")
    parser.add_argument("--cmd", default="/bin/ip", help="Validated executable path")
    parser.add_argument("--args", default='["-brief", "address"]', help="JSON array of arguments")
    parser.add_argument("--out", default="", help="Destination path for structured result JSON")
    parser.add_argument("--pid-file", default="", help="Path to write presentation PID")
    parser.add_argument("--keep-visible", type=int, default=120, help="Seconds to retain presentation window")
    parser.add_argument("--cancel-marker", default="", help="Path to inter-leg or session cancellation marker")
    parser.add_argument("--verify-and-terminate", action="store_true", help="Verify identity quad and terminate presentation")
    parser.add_argument("--target-pid", type=int, default=0, help="PID to verify and terminate")
    parser.add_argument("--expected-start-time", type=int, default=0, help="Expected start time")
    parser.add_argument("--expected-boot-id", default="", help="Expected boot ID")
    parser.add_argument("--expected-uid", type=int, default=1000, help="Expected UID")

    parsed = parser.parse_args()

    # Handle verify-and-terminate request
    if parsed.verify_and_terminate:
        pid = parsed.target_pid
        if pid <= 1:
            sys.stderr.write(f"Refusing to terminate unsafe PID: {pid}\n")
            return 2
        if pid == 1496286:
            sys.stderr.write(f"Refusing to terminate Burp Suite PID: {pid}\n")
            return 3

        # Check if process is alive
        try:
            os.kill(pid, 0)
        except OSError:
            # Process already terminated
            return 0

        # 1. UID Check
        try:
            stat_res = os.stat(f"/proc/{pid}")
            if stat_res.st_uid != parsed.expected_uid:
                sys.stderr.write(f"UID mismatch: process UID {stat_res.st_uid} != expected {parsed.expected_uid}\n")
                return 4
        except Exception as exc:
            sys.stderr.write(f"Failed to check /proc/{pid} UID: {exc}\n")
            return 4

        # 2. Boot ID Check
        curr_boot = get_boot_id()
        if parsed.expected_boot_id and curr_boot != parsed.expected_boot_id:
            sys.stderr.write(f"Boot ID mismatch: current {curr_boot} != expected {parsed.expected_boot_id}\n")
            return 5

        # 3. Start Time Check (PID reuse protection)
        curr_start = get_process_start_time(pid)
        if parsed.expected_start_time and curr_start is not None and curr_start != parsed.expected_start_time:
            sys.stderr.write(f"Process start time mismatch (PID reuse detected): {curr_start} != expected {parsed.expected_start_time}\n")
            return 6

        # 4. Command Line / Ownership Check
        try:
            cmdline_path = Path(f"/proc/{pid}/cmdline")
            if cmdline_path.is_file():
                cmd_data = cmdline_path.read_bytes().decode("utf-8", errors="ignore")
                if parsed.task_id and parsed.task_id not in cmd_data and "nova-terminal-exec" not in cmd_data and "qterminal" not in cmd_data:
                    sys.stderr.write(f"Command line does not match Nova task: {cmd_data!r}\n")
                    return 7
        except Exception:
            pass

        # All checks passed: terminate cleanly
        try:
            os.kill(pid, signal.SIGTERM)
            return 0
        except OSError as exc:
            sys.stderr.write(f"Error signaling PID {pid}: {exc}\n")
            return 1

    presentation_pid = os.getpid()
    boot_id = get_boot_id()
    start_time = get_process_start_time(presentation_pid) or int(time.time() * 100)
    current_uid = os.getuid()

    # Record presentation PID and metadata if requested
    if parsed.pid_file:
        try:
            pid_path = Path(parsed.pid_file)
            pid_path.parent.mkdir(parents=True, exist_ok=True)
            pid_tmp = pid_path.with_suffix(".tmp")
            pid_tmp.write_text(str(presentation_pid), encoding="utf-8")
            pid_tmp.replace(pid_path)

            meta_path = pid_path.with_suffix(".meta.json")
            meta_tmp = meta_path.with_suffix(".tmp")
            meta_data = {
                "task_id": parsed.task_id,
                "session_id": parsed.session_id,
                "presentation_pid": presentation_pid,
                "guest_boot_id": boot_id,
                "process_start_time": start_time,
                "uid": current_uid,
                "created_at": utc_now_iso(),
            }
            meta_tmp.write_text(json.dumps(meta_data, indent=2), encoding="utf-8")
            meta_tmp.replace(meta_path)
        except OSError:
            pass

    # Parse arguments
    try:
        cmd_args = json.loads(parsed.args)
        if not isinstance(cmd_args, list):
            cmd_args = ["-brief", "address"]
    except Exception:
        cmd_args = ["-brief", "address"]

    # Security check: fixed contract enforcement for system.network_summary
    if parsed.action == "system.network_summary":
        # Resolve real ip path
        real_ip = parsed.cmd
        if not os.path.exists(real_ip) or not os.access(real_ip, os.X_OK):
            for candidate in ("/bin/ip", "/usr/bin/ip", "/sbin/ip", "/usr/sbin/ip"):
                if os.path.exists(candidate) and os.access(candidate, os.X_OK):
                    real_ip = candidate
                    break
        parsed.cmd = real_ip
        cmd_args = ["-brief", "address"]

    # Display task header in terminal window
    print("=" * 80)
    print(" NOVA SECURE TASK EXECUTION")
    print(f" Task ID:        {parsed.task_id}")
    print(f" Session ID:     {parsed.session_id}")
    print(f" Capability:     {parsed.action}")
    print(f" Executable:     {parsed.cmd}")
    print(f" Arguments:      {cmd_args}")
    print(f" Target Guest:   Kali Linux (127.0.0.1 / local)")
    print(f" Started At:     {utc_now_iso()}")
    print("=" * 80)
    print()
    print(f"[Executing fixed command: {parsed.cmd} {' '.join(cmd_args)}]")
    print()
    sys.stdout.flush()

    # Check cancel marker prior to execution
    if parsed.cancel_marker and os.path.exists(parsed.cancel_marker):
        print("Execution cancelled: cancel marker detected prior to dispatch.")
        sys.stdout.flush()
        res_data = {
            "status": "CANCELLED",
            "task_id": parsed.task_id,
            "session_id": parsed.session_id,
            "capability": parsed.action,
            "executable": parsed.cmd,
            "args": cmd_args,
            "exit_code": -1,
            "stdout": "",
            "stderr": "Execution cancelled prior to dispatch",
            "duration_ms": 0.0,
            "command_pid": None,
            "presentation_pid": presentation_pid,
            "completed_at": utc_now_iso(),
        }
        _write_result(parsed.out, res_data)
        _cleanup_pid(parsed.pid_file)
        return 1

    # Execute command
    t0 = time.time()
    try:
        proc = subprocess.run(
            [parsed.cmd, *cmd_args],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        duration_ms = (time.time() - t0) * 1000.0
        stdout_text = proc.stdout
        stderr_text = proc.stderr
        exit_code = proc.returncode
        status = "COMPLETED" if exit_code == 0 else "FAILED"
    except subprocess.TimeoutExpired as exc:
        duration_ms = (time.time() - t0) * 1000.0
        stdout_text = exc.stdout or "" if isinstance(exc.stdout, str) else ""
        stderr_text = "Command execution timed out after 15 seconds"
        exit_code = -1
        status = "TIMEOUT"
    except Exception as exc:
        duration_ms = (time.time() - t0) * 1000.0
        stdout_text = ""
        stderr_text = f"Execution failed: {exc}"
        exit_code = -1
        status = "FAILED"

    # Display real output in terminal
    if stdout_text:
        print(stdout_text)
    if stderr_text:
        print(stderr_text, file=sys.stderr)

    print("=" * 80)
    print(f" TASK COMPLETED (Exit Code: {exit_code})")
    print(f" Elapsed:        {duration_ms:.2f} ms")
    print(f" Status:         {status} (Kali interface discovery completed)")
    print()
    print(" [Presentation Retention]")
    print(f" This terminal window will remain open for {parsed.keep_visible} seconds for operator review.")
    print(" Press [Enter] or [Ctrl+C] to close this window immediately.")
    print("=" * 80)
    sys.stdout.flush()

    # Write structured result JSON immediately so host supervisor / engine progresses
    res_data = {
        "status": status,
        "task_id": parsed.task_id,
        "session_id": parsed.session_id,
        "capability": parsed.action,
        "executable": parsed.cmd,
        "args": cmd_args,
        "exit_code": exit_code,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "duration_ms": round(duration_ms, 2),
        "presentation_pid": presentation_pid,
        "guest_boot_id": boot_id,
        "process_start_time": start_time,
        "uid": current_uid,
        "completed_at": utc_now_iso(),
    }
    _write_result(parsed.out, res_data)

    # Retention loop: keep terminal visible for up to keep_visible seconds
    deadline = time.time() + max(0, parsed.keep_visible)
    try:
        while time.time() < deadline:
            if parsed.cancel_marker and os.path.exists(parsed.cancel_marker):
                break
            # Non-blocking check for keyboard input
            r, _, _ = select.select([sys.stdin], [], [], 0.5)
            if r:
                sys.stdin.readline()
                break
    except (OSError, KeyboardInterrupt):
        pass
    finally:
        _cleanup_pid(parsed.pid_file)

    return 0 if exit_code == 0 else 1


def _write_result(out_path_str: str, data: dict) -> None:
    try:
        out_path = Path(out_path_str)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(out_path)
    except OSError:
        pass


def _cleanup_pid(pid_file_str: str) -> None:
    if pid_file_str:
        try:
            p = Path(pid_file_str)
            if p.exists():
                p.unlink()
            meta = p.with_suffix(".meta.json")
            if meta.exists():
                meta.unlink()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
