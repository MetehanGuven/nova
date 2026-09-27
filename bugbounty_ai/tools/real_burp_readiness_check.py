"""Manual REAL Burp Suite readiness check (Step 35A) -- read-only diagnostic.

Run by hand:

    python3 -m bugbounty_ai.tools.real_burp_readiness_check

Performs ONLY read-only environment probes against local Burp Suite without
modifying, starting, or terminating any process.

Defines no test_* functions, so pytest never collects it.
"""
from __future__ import annotations

import os
import sys

from .burp_executor import BurpAccessMethod, BurpConnectionSpec, BurpReadinessStatus
from .burp_readiness import BurpReadinessChecker


def _line(k: str, v: object) -> None:
    print(f"  {k:<28} {v}")


def run_check() -> int:
    host = os.environ.get("BURP_HOST", "127.0.0.1")
    port = int(os.environ.get("BURP_PORT", "1337"))
    proxy_host = os.environ.get("BURP_PROXY_HOST", "127.0.0.1")
    proxy_port = int(os.environ.get("BURP_PROXY_PORT", "8080"))
    method_str = os.environ.get("BURP_ACCESS_METHOD", "rest_api").lower()
    access_method = (
        BurpAccessMethod.LOCAL_PROXY
        if method_str in ("local_proxy", "proxy")
        else BurpAccessMethod.REST_API
    )

    spec = BurpConnectionSpec(
        host=host,
        port=port,
        proxy_host=proxy_host,
        proxy_port=proxy_port,
        access_method=access_method,
        api_key_env_var="BURP_API_KEY",
        tls_enabled=False,
    )

    checker = BurpReadinessChecker(spec=spec)
    result = checker.check()

    print("== Burp Suite readiness (read-only) ==")
    _line("status", result.status.value)
    _line("detail", result.detail)
    _line("application_path", result.app_path or "(not found)")
    _line("product_edition", result.edition or "(unknown)")
    _line("version", result.version or "(unknown)")
    _line("process_running", result.is_running)
    _line("proxy_listener", f"{spec.proxy_host}:{spec.proxy_port} ({'READY' if result.proxy_reachable else 'UNAVAILABLE'})")
    _line("control_endpoint", f"{spec.host}:{spec.port} ({'READY' if result.control_reachable else 'UNAVAILABLE'})")
    auth_configured = bool(os.environ.get(spec.api_key_env_var))
    _line("authentication_configured", auth_configured)
    _line("supported_actions", ", ".join(result.supported_actions))
    _line("unsupported_actions", ", ".join(result.unsupported_actions))

    print()
    if result.is_ready:
        print("READY FOR CONTROLLED BURP EXECUTION (Step 35A)")
        print("(Readiness only -- no target program was executed.)")
        return 0

    print(f"NOT READY: {result.status.value}")
    if result.status == BurpReadinessStatus.BURP_NOT_RUNNING:
        print("Operator Note: Open Burp Suite manually on macOS to enable the loopback proxy.")
    elif result.status == BurpReadinessStatus.PROXY_LISTENER_UNAVAILABLE:
        print("Operator Note: Burp Suite is running, but proxy listener (default 127.0.0.1:8080) is not listening.")
    elif result.status == BurpReadinessStatus.CONTROL_API_UNAVAILABLE:
        print("Operator Note: Burp REST API (127.0.0.1:1337) is not enabled. In Burp Community, use BURP_ACCESS_METHOD=local_proxy.")
    return 1


if __name__ == "__main__":
    sys.exit(run_check())
