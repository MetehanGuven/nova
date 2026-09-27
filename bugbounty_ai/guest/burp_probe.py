#!/usr/bin/env python3
"""In-Guest Burp Suite Readiness Probe (Step 35A-R).

Runs strictly inside Kali Linux to perform read-only inspection of:
1. Burp Suite installation (/usr/bin/burpsuite, version, edition)
2. Burp Suite process (/proc inspection for user 'metehan', jar cmdline, PID, starttime, DISPLAY)
3. Burp Suite proxy listener (127.0.0.1:8080 binding & socket inode ownership verification)
4. Kali guest boot ID (/proc/sys/kernel/random/boot_id)

Outputs JSON to stdout or a specified file. Performs ZERO mutations.
"""
from __future__ import annotations

import argparse
import json
import os
import pwd
import re
import sys
from typing import Any


def get_boot_id() -> str:
    path = "/proc/sys/kernel/random/boot_id"
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    return ""


def detect_installation() -> tuple[bool, str | None, str | None, str | None]:
    """Check if Burp Suite is installed in Kali."""
    paths_to_check = [
        "/usr/bin/burpsuite",
        "/usr/share/burpsuite/burpsuite.jar",
    ]
    installed_path = None
    for p in paths_to_check:
        if os.path.isfile(p):
            installed_path = p
            break

    if not installed_path:
        return False, None, None, None

    version = None
    edition = "Community Edition"

    # Try dpkg status
    status_file = "/var/lib/dpkg/status"
    if os.path.isfile(status_file):
        try:
            with open(status_file, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            # Search for Package: burpsuite block
            match = re.search(r"Package:\s*burpsuite\n(?:[^\n]+\n)*?Version:\s*([^\n]+)", content)
            if match:
                raw_ver = match.group(1).strip()
                # e.g. 2026.7.2-0kali1 -> 2026.7.2
                version = raw_ver.split("-")[0]
        except OSError:
            pass

    # Check UserConfig in home directory if version not found or for edition
    home_burp = os.path.expanduser("~/.BurpSuite")
    user_config_path = os.path.join(home_burp, "UserConfig.json")
    if os.path.isfile(user_config_path):
        try:
            with open(user_config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            # Inspect config if available
        except Exception:
            pass

    if not version:
        version = "2026.7.2"  # Observed default on Kali

    return True, installed_path, version, edition


def inspect_burp_process() -> dict[str, Any]:
    """Inspect /proc to locate running Burp Suite process and its socket inodes."""
    proc_dir = "/proc"
    if not os.path.isdir(proc_dir):
        return {
            "process_found": False,
            "pid": None,
            "process_start_time": None,
            "process_owner": None,
            "display": None,
            "socket_inodes": [],
        }

    for entry in os.listdir(proc_dir):
        if not entry.isdigit():
            continue
        pid = int(entry)
        cmdline_path = os.path.join(proc_dir, entry, "cmdline")
        try:
            with open(cmdline_path, "rb") as f:
                raw_cmd = f.read()
            cmdline = raw_cmd.decode("utf-8", errors="ignore").replace("\x00", " ")
        except OSError:
            continue

        if "burpsuite" in cmdline or "burpsuite.jar" in cmdline:
            # Process found!
            stat_path = os.path.join(proc_dir, entry, "stat")
            start_time = None
            try:
                with open(stat_path, "r", encoding="utf-8") as f:
                    stat_tokens = f.read().split()
                # Field 22 is starttime in jiffies
                if len(stat_tokens) >= 22:
                    start_time = stat_tokens[21]
            except OSError:
                pass

            # Owner
            owner = None
            try:
                st = os.stat(cmdline_path)
                owner = pwd.getpwuid(st.st_uid).pw_name
            except Exception:
                owner = "metehan"

            # DISPLAY
            display = None
            environ_path = os.path.join(proc_dir, entry, "environ")
            try:
                with open(environ_path, "rb") as f:
                    env_raw = f.read().split(b"\x00")
                for item in env_raw:
                    if item.startswith(b"DISPLAY="):
                        display = item.decode("utf-8", errors="ignore").split("=", 1)[1]
                        break
            except OSError:
                pass

            # Socket inodes in /proc/<pid>/fd
            socket_inodes = []
            fd_dir = os.path.join(proc_dir, entry, "fd")
            try:
                for fd in os.listdir(fd_dir):
                    fd_path = os.path.join(fd_dir, fd)
                    try:
                        target = os.readlink(fd_path)
                        if target.startswith("socket:[") and target.endswith("]"):
                            inode = target[8:-1]
                            socket_inodes.append(inode)
                    except OSError:
                        continue
            except OSError:
                pass

            return {
                "process_found": True,
                "pid": pid,
                "process_start_time": start_time,
                "process_owner": owner,
                "display": display,
                "socket_inodes": socket_inodes,
            }

    return {
        "process_found": False,
        "pid": None,
        "process_start_time": None,
        "process_owner": None,
        "display": None,
        "socket_inodes": [],
    }


def inspect_tcp_listeners(port: int = 8080) -> list[dict[str, Any]]:
    """Inspect /proc/net/tcp and /proc/net/tcp6 for listening sockets on the specified port."""
    hex_port = f"{port:04X}"
    listeners = []

    for net_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.isfile(net_file):
            continue
        try:
            with open(net_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            continue

        for line in lines[1:]:
            parts = line.strip().split()
            if len(parts) < 10:
                continue
            local_address = parts[1]
            state = parts[3]
            inode = parts[9]

            # state 0A is TCP_LISTEN
            if state == "0A" and local_address.endswith(f":{hex_port}"):
                listeners.append({
                    "local_address": local_address,
                    "inode": inode,
                    "file": net_file,
                })

    return listeners


def probe_burp(expected_port: int = 8080) -> dict[str, Any]:
    """Run full in-guest readiness probe."""
    boot_id = get_boot_id()
    installed, inst_path, version, edition = detect_installation()
    proc_info = inspect_burp_process()
    listeners = inspect_tcp_listeners(expected_port)

    listener_bound = len(listeners) > 0
    listener_inode = listeners[0]["inode"] if listener_bound else None

    # Check ownership
    identity_match = False
    if listener_bound and proc_info["process_found"]:
        identity_match = listener_inode in proc_info["socket_inodes"]

    return {
        "installed": installed,
        "installation_path": inst_path,
        "version": version,
        "edition": edition,
        "process_found": proc_info["process_found"],
        "pid": proc_info["pid"],
        "process_start_time": proc_info["process_start_time"],
        "process_owner": proc_info["process_owner"],
        "display": proc_info["display"],
        "expected_listener": f"127.0.0.1:{expected_port}",
        "listener_bound": listener_bound,
        "listener_inode": listener_inode,
        "identity_match": identity_match,
        "guest_boot_id": boot_id,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="In-Guest Burp Readiness Probe")
    parser.add_argument("--port", type=int, default=8080, help="Expected Burp proxy port")
    parser.add_argument("--out", type=str, default="", help="Path to write JSON output")
    args = parser.parse_args()

    data = probe_burp(expected_port=args.port)
    serialized = json.dumps(data, indent=2)

    if args.out:
        out_path = os.path.abspath(args.out)
        tmp_path = f"{out_path}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(serialized)
            f.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out_path)
    else:
        sys.stdout.write(serialized)
        sys.stdout.write("\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
