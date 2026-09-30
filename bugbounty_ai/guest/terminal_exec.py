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


_NETWORK_COMMAND = "/bin/ip -brief address"


def _xdotool(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["/usr/bin/xdotool", *args], capture_output=True, text=True, timeout=4.0)


def _prepare_owned_terminal(task_id: str) -> tuple[str | None, str]:
    """Find the uniquely titled Nova terminal and move only desktop windows.

    Burp's proxy process is never signalled. Unknown or duplicate Nova windows
    prevent keyboard input, rather than risking typing into another terminal.
    """
    if not task_id or not all(c.isalnum() or c == "-" for c in task_id):
        return None, "Invalid task identity for terminal focus"
    expected = f"Nova Task {task_id}"
    try:
        found = _xdotool("search", "--onlyvisible", "--name", "^" + expected + "$")
        windows = found.stdout.splitlines() if found.returncode == 0 else []
        if len(windows) != 1 or not windows[0].isdigit():
            return None, "Owned terminal window was not uniquely visible"
        window = windows[0]
        name = _xdotool("getwindowname", window)
        if name.returncode != 0 or name.stdout.strip() != expected:
            return None, "Owned terminal title did not match"
        owner = _xdotool("getwindowpid", window)
        if owner.returncode != 0 or not owner.stdout.strip().isdigit():
            return None, "Owned terminal process could not be verified"
        try:
            command_line = Path(f"/proc/{int(owner.stdout.strip())}/cmdline").read_bytes().decode("utf-8", "replace")
        except OSError:
            return None, "Owned terminal process disappeared"
        if "qterminal" not in command_line or task_id not in command_line:
            return None, "Terminal process does not belong to this task"
        # This is a window-only operation; never close/kill Burp or its listener.
        burp = _xdotool("search", "--onlyvisible", "--name", "^Burp Suite (Community|Professional) Edition")
        if burp.returncode == 0:
            for candidate in burp.stdout.splitlines():
                if candidate.isdigit() and candidate != window:
                    title = _xdotool("getwindowname", candidate)
                    if title.returncode == 0 and title.stdout.startswith((
                        "Burp Suite Community Edition", "Burp Suite Professional Edition"
                    )):
                        _xdotool("windowminimize", candidate)
        focus = _xdotool("windowactivate", "--sync", window)
        active = _xdotool("getactivewindow")
        if focus.returncode != 0 or active.returncode != 0 or active.stdout.strip() != window:
            return None, "Owned terminal could not be focused"
        # The pointer movement and click are real X11 events in the visible
        # qterminal; there is no animation or synthesized timeline claim.
        move = _xdotool("mousemove", "--window", window, "300", "180")
        if move.returncode != 0:
            return None, "Owned terminal pointer could not be moved"
        time.sleep(0.45)
        if _xdotool("click", "1").returncode != 0:
            return None, "Owned terminal could not be clicked"
        if _xdotool("getactivewindow").stdout.strip() != window:
            return None, "Owned terminal lost focus after click"
        return window, ""
    except (OSError, subprocess.TimeoutExpired):
        return None, "Desktop window control unavailable"


def _enter_fixed_network_command(window: str) -> bool:
    """Send genuine X11 key events to the verified Nova qterminal only."""
    try:
        if _xdotool("getactivewindow").stdout.strip() != window:
            return False
        typed = _xdotool("type", "--clearmodifiers", "--window", window, "--delay", "65", _NETWORK_COMMAND)
        if typed.returncode != 0:
            return False
        return _xdotool("key", "--clearmodifiers", "--window", window, "Return").returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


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
                if not parsed.task_id or parsed.task_id not in cmd_data or "nova-terminal-exec" not in cmd_data:
                    sys.stderr.write("Process command line does not match this Nova task\n")
                    return 7
            else:
                sys.stderr.write("Process command line unavailable\n")
                return 7
        except Exception:
            sys.stderr.write("Process command line could not be verified\n")
            return 7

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

    def refuse(reason: str) -> int:
        print(f"Nova stopped before command execution: {reason}")
        sys.stdout.flush()
        _write_result(parsed.out, {
            "status": "FAILED", "task_id": parsed.task_id,
            "session_id": parsed.session_id, "capability": parsed.action,
            "executable": parsed.cmd, "args": cmd_args, "exit_code": -1,
            "stdout": "", "stderr": reason, "duration_ms": 0.0,
            "presentation_pid": presentation_pid, "guest_boot_id": boot_id,
            "process_start_time": start_time, "uid": current_uid,
            "completed_at": utc_now_iso(),
        })
        _cleanup_pid(parsed.pid_file)
        return 1

    # Check cancel marker prior to execution
    if parsed.cancel_marker and os.path.exists(parsed.cancel_marker):
        return refuse("Cancellation marker detected prior to dispatch")

    if parsed.action != "system.network_summary" or cmd_args != ["-brief", "address"]:
        return refuse("Unsupported terminal command contract")

    # Show an empty prompt first. Real X11 pointer, click, key and Return
    # events are directed only to this task's uniquely titled qterminal.
    print("$ ", end="", flush=True)
    time.sleep(0.6)
    window, window_error = _prepare_owned_terminal(parsed.task_id)
    if window is None:
        return refuse(window_error)
    if not _enter_fixed_network_command(window):
        return refuse("Verified terminal lost keyboard input")
    ready, _, _ = select.select([sys.stdin], [], [], 4.0)
    if not ready or sys.stdin.readline().strip() != _NETWORK_COMMAND:
        return refuse("Typed terminal command did not match the fixed contract")
    if parsed.cancel_marker and os.path.exists(parsed.cancel_marker):
        return refuse("Cancellation marker detected after keyboard entry")
    print("[Nova verified the typed command; executing the fixed program directly]")
    sys.stdout.flush()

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
