"""Authoritative Burp Suite readiness checker (Step 35A).

Performs completely read-only, non-destructive inspection of the local Burp Suite
environment without launching, modifying, or terminating any process.

Supported Typed Statuses:
- READY: Burp is installed, running, and both proxy/control endpoints are reachable.
- FEATURE_DISABLED: Burp execution is disabled via configuration (enabled=False).
- BURP_NOT_INSTALLED: Burp Suite application bundle not found on host.
- BURP_NOT_RUNNING: Burp Suite is installed but no running process is active.
- PROXY_LISTENER_UNAVAILABLE: Proxy listener port (e.g. 127.0.0.1:8080) is closed.
- CONTROL_API_UNAVAILABLE: Control REST API port (e.g. 127.0.0.1:1337) is closed.
- CONTROL_API_AUTH_FAILED: Control REST API rejected presented API key.
- CONTROL_API_IDENTITY_MISMATCH: Endpoint responded but not as Burp Suite API.
- UNSUPPORTED_EDITION: Burp edition does not support the requested access method.
- UNSUPPORTED_CONFIGURATION: Configuration contains non-loopback host or invalid ports.
- READINESS_FAILED: Unexpected error during probe.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import os
from pathlib import Path
import plistlib
import re
import socket
import subprocess
from typing import Any
import urllib.error
import urllib.request

from .burp_executor import (
    BurpAccessMethod,
    BurpConnectionSpec,
    BurpReadinessResult,
    BurpReadinessStatus,
)

DEFAULT_BURP_APP_PATHS = (
    "/Applications/Burp Suite.app",
    "/Applications/Burp Suite Professional.app",
    "/Applications/Burp Suite Community Edition.app",
    os.path.expanduser("~/Applications/Burp Suite.app"),
)

SUPPORTED_ACTIONS = (
    "observe.response",
    "probe.parameter",
    "compare.resource_access",
    "compare.role_access",
)

UNSUPPORTED_ACTIONS = (
    "active_scan",
    "crawler",
    "intruder",
    "collaborator",
    "arbitrary_http",
)


class BurpReadinessChecker:
    """Read-only environment probe for host Burp Suite."""

    def __init__(
        self,
        *,
        spec: BurpConnectionSpec | None = None,
        app_paths: tuple[str, ...] = DEFAULT_BURP_APP_PATHS,
    ) -> None:
        self.spec = spec or BurpConnectionSpec()
        self.app_paths = app_paths

    def find_installation(self) -> tuple[str | None, str | None, str | None]:
        """Detect installed Burp application bundle, version, and edition.

        Returns (app_path, version, edition).
        """
        for p in self.app_paths:
            plist_path = Path(p) / "Contents" / "Info.plist"
            if plist_path.is_file():
                try:
                    with open(plist_path, "rb") as f:
                        data = plistlib.load(f)
                    version = data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
                    edition = "Community Edition"
                    if "Professional" in p or "pro" in str(version).lower():
                        edition = "Professional Edition"
                    else:
                        # Check ~/.BurpSuite configs
                        burp_dir = Path.home() / ".BurpSuite"
                        if (burp_dir / "UserConfig.json").is_file() and not (burp_dir / "UserConfigCommunity.json").is_file():
                            edition = "Professional Edition"
                    return p, str(version) if version else "unknown", edition
                except Exception:
                    return p, "unknown", "Unknown Edition"
        return None, None, None

    def is_process_running(self) -> bool:
        """Check if any Burp Suite process is currently active."""
        try:
            res = subprocess.run(
                ["pgrep", "-fl", "burp|burpsuite"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                # Filter out grep/readiness commands
                lines = [
                    line for line in res.stdout.strip().splitlines()
                    if "real_burp_readiness_check" not in line
                    and "test_real_burp" not in line
                    and "pgrep" not in line
                ]
                return len(lines) > 0
        except Exception:
            pass
        return False

    def is_tcp_port_open(self, host: str, port: int, timeout: float = 0.5) -> bool:
        """Probe if a TCP port is open on loopback."""
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    def probe_control_api(
        self, host: str, port: int, api_key: str | None = None, tls_enabled: bool = False
    ) -> tuple[bool, str, str | None]:
        """Probe Burp REST API.

        Returns (success, detail, version).
        """
        scheme = "https" if tls_enabled else "http"
        url = f"{scheme}://{host}:{port}/v0.1/version"
        headers = {"Accept": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key

        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    try:
                        data = json.loads(resp.read(4096).decode("utf-8"))
                        ver = data.get("version", "unknown")
                        return True, f"Control API ready (version {ver})", ver
                    except Exception:
                        return False, "CONTROL_API_IDENTITY_MISMATCH: invalid JSON response", None
                return False, f"Control API returned unexpected HTTP status {resp.status}", None
        except urllib.error.HTTPError as err:
            if err.code in (401, 403):
                return False, "CONTROL_API_AUTH_FAILED: API key rejected or missing", None
            return False, f"CONTROL_API_IDENTITY_MISMATCH: HTTP {err.code}", None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return False, f"CONTROL_API_UNAVAILABLE: {exc}", None

    def check(
        self,
        *,
        spec: BurpConnectionSpec | None = None,
        enabled: bool = True,
    ) -> BurpReadinessResult:
        """Execute full read-only readiness diagnostic against local environment."""
        active_spec = spec or self.spec

        # 1. Feature flag check
        if not enabled:
            return BurpReadinessResult(
                status=BurpReadinessStatus.FEATURE_DISABLED,
                detail="Burp execution is disabled via configuration (enabled=False)",
                supported_actions=SUPPORTED_ACTIONS,
                unsupported_actions=UNSUPPORTED_ACTIONS,
            )

        # 2. Configuration validity (loopback only)
        if active_spec.host not in ("127.0.0.1", "localhost") or active_spec.proxy_host not in ("127.0.0.1", "localhost"):
            return BurpReadinessResult(
                status=BurpReadinessStatus.UNSUPPORTED_CONFIGURATION,
                detail=f"Non-loopback address rejected: host={active_spec.host!r}, proxy_host={active_spec.proxy_host!r}",
                supported_actions=SUPPORTED_ACTIONS,
                unsupported_actions=UNSUPPORTED_ACTIONS,
            )

        # 3. Application installation check
        app_path, app_version, app_edition = self.find_installation()
        if not app_path:
            return BurpReadinessResult(
                status=BurpReadinessStatus.BURP_NOT_INSTALLED,
                detail="Burp Suite application bundle not found in /Applications",
                supported_actions=SUPPORTED_ACTIONS,
                unsupported_actions=UNSUPPORTED_ACTIONS,
            )

        # 4. Process running check
        running = self.is_process_running()
        if not running:
            return BurpReadinessResult(
                status=BurpReadinessStatus.BURP_NOT_RUNNING,
                detail=f"Burp Suite installed ({app_edition} v{app_version}) but process is not running",
                version=app_version,
                edition=app_edition,
                app_path=app_path,
                is_running=False,
                supported_actions=SUPPORTED_ACTIONS,
                unsupported_actions=UNSUPPORTED_ACTIONS,
            )

        # 5. Proxy listener check
        proxy_open = self.is_tcp_port_open(active_spec.proxy_host, active_spec.proxy_port)
        if not proxy_open:
            return BurpReadinessResult(
                status=BurpReadinessStatus.PROXY_LISTENER_UNAVAILABLE,
                detail=f"Burp process running, but proxy listener port {active_spec.proxy_host}:{active_spec.proxy_port} is closed",
                version=app_version,
                edition=app_edition,
                app_path=app_path,
                is_running=True,
                proxy_reachable=False,
                supported_actions=SUPPORTED_ACTIONS,
                unsupported_actions=UNSUPPORTED_ACTIONS,
            )

        # 6. Control API check (if using REST API mode)
        control_open = False
        api_version = None
        if active_spec.access_method == BurpAccessMethod.REST_API:
            control_open = self.is_tcp_port_open(active_spec.host, active_spec.port)
            if not control_open:
                return BurpReadinessResult(
                    status=BurpReadinessStatus.CONTROL_API_UNAVAILABLE,
                    detail=f"Burp running and proxy active, but REST API port {active_spec.host}:{active_spec.port} is closed",
                    version=app_version,
                    edition=app_edition,
                    app_path=app_path,
                    is_running=True,
                    proxy_reachable=True,
                    control_reachable=False,
                    supported_actions=SUPPORTED_ACTIONS,
                    unsupported_actions=UNSUPPORTED_ACTIONS,
                )

            api_key = os.environ.get(active_spec.api_key_env_var)
            api_ok, api_detail, api_version = self.probe_control_api(
                active_spec.host, active_spec.port, api_key, active_spec.tls_enabled
            )
            if not api_ok:
                if "AUTH_FAILED" in api_detail:
                    status = BurpReadinessStatus.CONTROL_API_AUTH_FAILED
                elif "IDENTITY_MISMATCH" in api_detail:
                    status = BurpReadinessStatus.CONTROL_API_IDENTITY_MISMATCH
                else:
                    status = BurpReadinessStatus.CONTROL_API_UNAVAILABLE

                return BurpReadinessResult(
                    status=status,
                    detail=api_detail,
                    version=app_version,
                    edition=app_edition,
                    app_path=app_path,
                    is_running=True,
                    proxy_reachable=True,
                    control_reachable=False,
                    supported_actions=SUPPORTED_ACTIONS,
                    unsupported_actions=UNSUPPORTED_ACTIONS,
                )

        # 7. All checks passed
        version = api_version or app_version
        return BurpReadinessResult(
            status=BurpReadinessStatus.READY,
            detail=f"Burp Suite ready ({app_edition} v{version})",
            version=version,
            edition=app_edition,
            app_path=app_path,
            is_running=True,
            proxy_reachable=True,
            control_reachable=control_open,
            supported_actions=SUPPORTED_ACTIONS,
            unsupported_actions=UNSUPPORTED_ACTIONS,
        )
