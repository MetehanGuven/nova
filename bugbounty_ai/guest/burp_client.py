#!/usr/bin/env python3
"""In-Guest Controlled Burp Client (Step 35A-R).

Runs strictly inside Kali Linux as unprivileged user 'metehan'.
Enforces:
- Deterministic HTTP proxy transport: opens socket ONLY to 127.0.0.1:8080.
- Absolute-form HTTP request to proxy.
- NO_PROXY bypass prevention: ignores system proxy environment variables.
- Direct-connection fallback STRICTLY FORBIDDEN.
- Rejection of automatic redirect following (Location header captured as pure data).
- Bounded response byte ceiling and timeout.
- Sensitive header redaction.
- Symlink and path traversal rejection.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import socket
import sys
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

# Prefer local deployed module in same directory (libexec)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from burp_envelope import (  # type: ignore
        ALLOWED_OUTBOUND_HEADERS,
        BurpExecutionOutcome,
        BurpRequestEnvelope,
    )
except ImportError:
    from bugbounty_ai.tools.burp_envelope import (
        ALLOWED_OUTBOUND_HEADERS,
        BurpExecutionOutcome,
        BurpRequestEnvelope,
    )

SENSITIVE_HTTP_HEADERS = frozenset({
    "set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key",
})
REDACTED = "***REDACTED***"


def redact_headers(headers: Mapping[str, Any]) -> dict[str, str]:
    """Redact sensitive headers from response."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        k_str = str(k)
        if k_str.lower() in SENSITIVE_HTTP_HEADERS:
            out[k_str] = REDACTED
        else:
            out[k_str] = str(v)
    return out


def execute_request_via_proxy(
    envelope: BurpRequestEnvelope,
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8080,
    authorize=None,
) -> dict[str, Any]:
    """Execute request strictly through the verified Burp proxy listener.

    Zero fallback to direct connection.
    Zero redirect following.
    """
    # 1. Validate envelope integrity, bounds, scope, and expiration
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    is_valid, fail_outcome, reason = envelope.validate_content(current_time_iso=now_iso)
    if not is_valid:
        return {
            "status": "FAILED",
            "outcome": fail_outcome.value if fail_outcome else BurpExecutionOutcome.CONTRACT_MISMATCH.value,
            "error_detail": reason,
            "status_code": 0,
            "headers": {},
            "body": "",
            "duration_ms": 0.0,
            "request_id": envelope.request_id,
        }

    # 2. Check in-guest cancellation lease / marker prior to socket dispatch (Race Point 2)
    cancel_marker = os.environ.get("NOVA_CANCEL_MARKER_PATH") or f"/home/metehan/.local/state/nova/cancel_{envelope.session_id}"
    if os.path.exists(cancel_marker):
        return {
            "status": "FAILED",
            "outcome": "INTERRUPTED",
            "error_detail": "Execution cancelled prior to wire dispatch",
            "status_code": 0,
            "headers": {},
            "body": "",
            "duration_ms": 0.0,
            "request_id": envelope.request_id,
        }

    # 3. Derive effective target URL (precommitted in envelope)
    effective_url = envelope.target_url

    # 4. Derive Host header from validated target URL
    parsed = urlsplit(effective_url)
    target_host_hdr = f"{parsed.hostname}:{parsed.port}" if parsed.port else str(parsed.hostname)

    outbound_headers: dict[str, str] = {
        "Host": target_host_hdr,
        "User-Agent": "Nova-Burp-InGuest-Client/1.0",
        "Connection": "close",
        "Accept": "*/*",
    }
    for k, v in envelope.headers.items():
        k_lower = k.lower().strip()
        if k_lower in ALLOWED_OUTBOUND_HEADERS:
            outbound_headers[k] = v

    # 5. Open deterministic connection ONLY to proxy host and port
    start_time = time.monotonic()
    conn: http.client.HTTPConnection | None = None
    if authorize is None:
        return {"status": "FAILED", "outcome": "INTERRUPTED", "status_code": 0,
                "headers": {}, "body": "", "duration_ms": 0, "request_id": envelope.request_id,
                "error_detail": "Live request authority unavailable; no request sent"}
    delivery = "NOT_SENT"
    try:
        conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=envelope.timeout_s)
        conn.connect()
        conn.auto_open = False  # No implicit reconnect after the one-shot decision.
        authorize()  # Proxy TCP connect carried no HTTP request.
        if hasattr(authorize, "is_fresh") and not authorize.is_fresh():
            raise RuntimeError("Send decision expired before write")
        delivery = "UNKNOWN"
        # Send absolute-form URL to proxy
        conn.request(
            method=envelope.method,
            url=effective_url,
            headers=outbound_headers,
        )
        resp = conn.getresponse()
        duration_ms = (time.monotonic() - start_time) * 1000.0

        status_code = resp.status
        raw_headers = dict(resp.getheaders())
        safe_headers = redact_headers(raw_headers)

        # Check for 3xx redirect: do NOT follow Location; return data only
        if 300 <= status_code < 400:
            loc = safe_headers.get("Location") or safe_headers.get("location") or ""
            return {
                "status": "EXECUTED",
                "outcome": BurpExecutionOutcome.REDIRECT_NOT_FOLLOWED.value,
                "status_code": status_code,
                "headers": safe_headers,
                "redirect_location": loc,
                "body": "",
                "duration_ms": duration_ms,
                "request_id": envelope.request_id,
                "contract_hash": envelope.contract_hash,
                "action_group_id": envelope.action_group_id,
                "leg_number": envelope.leg_number,
            }

        # Read body with bounded size check
        max_bytes = envelope.max_response_bytes
        body_bytes = resp.read(max_bytes + 1)
        truncated = len(body_bytes) > max_bytes

        # Detect Burp proxy internal error page on upstream connect failure
        if b"<title>Burp Suite</title>" in body_bytes and (b"Failed to connect" in body_bytes or b"Burp Suite Error" in body_bytes):
            return {
                "status": "FAILED",
                "outcome": BurpExecutionOutcome.PROXY_UNAVAILABLE.value,
                "error_detail": "Burp proxy failed to connect to upstream target",
                "status_code": 502,
                "headers": safe_headers,
                "body": "",
                "duration_ms": duration_ms,
                "request_id": envelope.request_id,
                "contract_hash": envelope.contract_hash,
                "action_group_id": envelope.action_group_id,
                "leg_number": envelope.leg_number,
            }
        if truncated:
            if envelope.action_type == "observe.response":
                return {
                    "status": "FAILED",
                    "outcome": BurpExecutionOutcome.RESPONSE_TOO_LARGE.value,
                    "error_detail": f"Response size exceeded ceiling of {max_bytes} bytes",
                    "status_code": status_code,
                    "headers": safe_headers,
                    "body": "",
                    "duration_ms": duration_ms,
                    "request_id": envelope.request_id,
                }
            captured = body_bytes[:max_bytes]
            captured_prefix_sha256 = hashlib.sha256(captured).hexdigest()
            body_sha256 = None
            resp_bytes_len = max_bytes
        else:
            captured = body_bytes
            captured_prefix_sha256 = None
            body_sha256 = hashlib.sha256(body_bytes).hexdigest()
            resp_bytes_len = len(body_bytes)

        marker_observed = False
        if envelope.probe_param_marker:
            marker_bytes = envelope.probe_param_marker.encode("utf-8")
            marker_observed = marker_bytes in captured

        # Bounded excerpt only; no full bodies persisted
        body_excerpt = captured[:512].decode("utf-8", errors="replace")
        return {
            "status": "EXECUTED",
            "outcome": BurpExecutionOutcome.EXECUTED.value,
            "status_code": status_code,
            "headers": safe_headers,
            "body": body_excerpt,
            "response_length_bytes": resp_bytes_len,
            "truncated": truncated,
            "body_sha256": body_sha256,
            "captured_prefix_sha256": captured_prefix_sha256,
            "marker_observed": marker_observed,
            "duration_ms": duration_ms,
            "request_id": envelope.request_id,
            "contract_hash": envelope.contract_hash,
            "action_group_id": envelope.action_group_id,
            "leg_number": envelope.leg_number,
        }

    except (ConnectionRefusedError, socket.timeout, TimeoutError) as exc:
        duration_ms = (time.monotonic() - start_time) * 1000.0
        outcome = BurpExecutionOutcome.TIMEOUT if isinstance(exc, (TimeoutError, socket.timeout)) else BurpExecutionOutcome.PROXY_UNAVAILABLE
        return {
            "status": "FAILED",
            "outcome": outcome.value,
            "error_detail": f"Proxy communication error: {type(exc).__name__} ({exc})",
            "status_code": 0,
            "headers": {},
            "body": "",
            "duration_ms": duration_ms,
            "request_id": envelope.request_id,
        }
    except Exception:
        failure = "Live decision failed; no retry"
        if delivery == "NOT_SENT" and hasattr(authorize, "failure_stage"):
            failure += " (stage=" + authorize.failure_stage + ", category=" + str(authorize.failure_type) + ")"
        return {"status": "FAILED", "outcome": "INTERRUPTED" if delivery == "NOT_SENT" else "UNKNOWN",
                "error_detail": failure if delivery == "NOT_SENT" else "Send may have occurred; result unknown; no retry",
                "delivery_state": delivery, "status_code": 0, "headers": {}, "body": "", "duration_ms": 0,
                "request_id": envelope.request_id}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Nova in-guest controlled Burp client")
    parser.add_argument("--request", "--envelope-file", dest="request", required=True, help="Path to request envelope JSON file")
    parser.add_argument("--out", required=True, help="Path to output result JSON file")
    parser.add_argument("--authority-config", default=None, help="Owned one-job live authority bootstrap")
    parser.add_argument("--proxy-port", type=int, default=8080, help="Burp proxy listener port (default: 8080)")
    parser.add_argument("--proxy", type=str, default=None, help="Proxy host:port specification")
    args = parser.parse_args()

    proxy_port = args.proxy_port
    if args.proxy:
        if ":" in args.proxy:
            proxy_port = int(args.proxy.rsplit(":", 1)[1])
        else:
            proxy_port = int(args.proxy)

    # Reject symlinks on input file
    req_path = args.request
    if os.path.islink(req_path):
        sys.exit(f"Error: request file {req_path!r} is a symlink")
    if not os.path.isfile(req_path):
        sys.exit(f"Error: request file {req_path!r} does not exist")

    # Read envelope
    with open(req_path, "r", encoding="utf-8") as f:
        req_data = json.load(f)

    envelope = BurpRequestEnvelope(
        request_id=req_data.get("request_id", ""),
        session_id=req_data.get("session_id", ""),
        experiment_id=req_data.get("experiment_id", ""),
        tool_id=req_data.get("tool_id", ""),
        action_type=req_data.get("action_type", ""),
        method=req_data.get("method", ""),
        target_url=req_data.get("target_url", ""),
        policy_hash=req_data.get("policy_hash", ""),
        clearance_id=req_data.get("clearance_id", ""),
        issued_at=req_data.get("issued_at", ""),
        expires_at=req_data.get("expires_at", ""),
        max_response_bytes=req_data.get("max_response_bytes", 1048576),
        timeout_s=req_data.get("timeout_s", 10.0),
        headers=req_data.get("headers", {}),
        action_group_id=req_data.get("action_group_id", ""),
        group_contract_hash=req_data.get("group_contract_hash", ""),
        leg_number=int(req_data.get("leg_number", 1)),
        total_legs=int(req_data.get("total_legs", 1)),
        probe_param_name=req_data.get("probe_param_name", ""),
        probe_param_marker=req_data.get("probe_param_marker", ""),
        contract_hash=req_data.get("contract_hash", ""),
    )

    authorize = None
    if args.authority_config:
        try:
            from send_authority_client import LiveSendDecision
        except ImportError:
            from bugbounty_ai.guest.send_authority_client import LiveSendDecision
        authorize = LiveSendDecision(args.authority_config, envelope)
    result = execute_request_via_proxy(envelope, proxy_host="127.0.0.1", proxy_port=proxy_port, authorize=authorize)
    result.setdefault("delivery_state", "RESPONSE_RECEIVED" if result.get("status") == "EXECUTED" or result.get("status_code", 0) else "UNKNOWN")
    if args.authority_config:
        import hashlib, hmac
        result["job_id"] = authorize.config["job_id"]
        result["contract_hash"] = envelope.contract_hash
        result["signature"] = hmac.new(bytes.fromhex(authorize.config["key"]),
            json.dumps(result, sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()


    # Write output file securely with 0600 mode
    out_path = args.out
    if os.path.islink(out_path):
        sys.exit(f"Error: output file {out_path!r} is a symlink")
    out_tmp = f"{out_path}.tmp"
    if os.path.islink(out_tmp):
        sys.exit(f"Error: temporary output file {out_tmp!r} is a symlink")

    fd = os.open(out_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    os.replace(out_tmp, out_path)
    os.chmod(out_path, 0o600)

    # Exit code: 0 on success/handled result, 1 if unhandled error
    sys.exit(0)


if __name__ == "__main__":
    main()
