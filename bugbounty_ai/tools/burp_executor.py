"""Controlled Burp Suite Execution Backend (Step 30).

Implements the controlled, typed, capability-bounded executor for Burp Suite.
Follows the exact architectural invariants established in Steps 28 and 29:

* AI advisory, deterministic control authoritative.
* AI has zero execution authority and cannot choose tools, execute arbitrary commands,
  supply raw HTTP text (e.g. `POST /... HTTP/1.1`), or bypass gates.
* Strict rejection of arbitrary shell and arbitrary HTTP execution.
* Execution is strictly capability-specific (observe.response, probe.parameter,
  compare.resource_access, compare.role_access).
* Real Burp execution is default OFF (enabled=False).
* Localhost boundary: Burp control channel operates strictly against 127.0.0.1 / localhost.
* Target scope: LAB only. External targets fail closed upstream in ScopeGuard.
* Credentials / API keys never enter ToolRequest, ToolResult, AI context, SQLite, or logs.
* Bounded output (1 MiB ceiling) and bounded timeouts.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from enum import Enum
import json
import os
import types
from typing import Any, Mapping
import urllib.error
import urllib.request
import http.client
from contextlib import contextmanager

from ..control.states import SessionState
from ..core.redaction import REDACTED, redact
from ..research.executor import ExecutorError, ExperimentExecutor, SimulatedResult
from ..research.experiment import Experiment, validate_action_type
from .contracts import (
    BANNED_PARAMETER_KEYS,
    BoundedOutputExceededError,
    MalformedRequestError,
    MAX_OUTPUT_BYTES,
    MAX_PARAM_COUNT,
    MAX_PARAM_VALUE_LEN,
)
from .execution_backend import BurpExecutionConfig

SENSITIVE_HTTP_HEADERS = frozenset({
    "set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key",
})


def redact_http_headers(headers: Mapping[str, Any]) -> dict[str, Any]:
    """Redact sensitive HTTP response/request headers."""
    out: dict[str, Any] = {}
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() in SENSITIVE_HTTP_HEADERS:
            out[k] = REDACTED
        else:
            out[k] = redact(v)
    return out


class BurpConnectionSpecError(ValueError):
    """The connection metadata does not validate: non-localhost address,
    invalid port, or missing required identifier. Fail closed."""


class BurpExecutorNotEnabledError(ExecutorError):
    """`execute()` was called while real Burp execution is not fully enabled (the
    default). No I/O happens; the call is refused."""


class BurpExecutionError(ExecutorError):
    """A gated, enabled Burp execution failed (timeout, network error, session
    mismatch, or emergency stop engaged). Fail closed."""


class BurpAccessMethod(str, Enum):
    """How Nova reaches Burp Suite on localhost."""
    REST_API = "rest_api"
    LOCAL_PROXY = "local_proxy"
    MOCK = "mock"
    KALI_GUEST_PROXY = "kali_guest_proxy"


class BurpReadinessStatus(str, Enum):
    """Read-only readiness status of the local Burp instance."""
    READY = "READY"
    FEATURE_DISABLED = "FEATURE_DISABLED"
    BURP_NOT_INSTALLED = "BURP_NOT_INSTALLED"
    BURP_NOT_RUNNING = "BURP_NOT_RUNNING"
    PROXY_LISTENER_UNAVAILABLE = "PROXY_LISTENER_UNAVAILABLE"
    CONTROL_API_UNAVAILABLE = "CONTROL_API_UNAVAILABLE"
    CONTROL_API_AUTH_FAILED = "CONTROL_API_AUTH_FAILED"
    CONTROL_API_IDENTITY_MISMATCH = "CONTROL_API_IDENTITY_MISMATCH"
    UNSUPPORTED_EDITION = "UNSUPPORTED_EDITION"
    UNSUPPORTED_CONFIGURATION = "UNSUPPORTED_CONFIGURATION"
    READINESS_FAILED = "READINESS_FAILED"

    # In-Guest Kali statuses (Step 35A-R)
    VM_POWERED_OFF = "VM_POWERED_OFF"
    TOOLS_NOT_READY = "TOOLS_NOT_READY"
    CONTROL_CHANNEL_UNAVAILABLE = "CONTROL_CHANNEL_UNAVAILABLE"
    PROXY_IDENTITY_MISMATCH = "PROXY_IDENTITY_MISMATCH"

    # Backwards-compatible aliases
    BURP_NOT_READY = "BURP_NOT_RUNNING"
    ERROR = "READINESS_FAILED"


@dataclass(frozen=True)
class BurpReadinessResult:
    """Read-only environment probe metadata. Carries no target data or credentials."""
    status: BurpReadinessStatus
    detail: str
    version: str | None = None
    edition: str | None = None
    app_path: str | None = None
    is_running: bool = False
    proxy_reachable: bool = False
    control_reachable: bool = False
    live_verified: bool = False
    observed_facts: dict[str, Any] = field(default_factory=dict)
    supported_actions: tuple[str, ...] = (
        "observe.response",
        "probe.parameter",
        "compare.resource_access",
        "compare.role_access",
    )
    unsupported_actions: tuple[str, ...] = (
        "active_scan",
        "crawler",
        "intruder",
        "collaborator",
        "arbitrary_http",
    )

    @property
    def is_ready(self) -> bool:
        return self.status == BurpReadinessStatus.READY


@dataclass(frozen=True)
class BurpConnectionSpec:
    """Immutable, secret-free Burp connection metadata.

    Enforces that Burp Suite must reside on localhost / 127.0.0.1.
    External endpoints are strictly rejected at construction.
    Carries NO plaintext API key or password.
    """
    host: str = "127.0.0.1"
    port: int = 1337
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080
    access_method: BurpAccessMethod = BurpAccessMethod.REST_API
    api_key_env_var: str = "BURP_API_KEY"
    tls_enabled: bool = False

    def __post_init__(self) -> None:
        valid_hosts = ("127.0.0.1", "localhost", "::1", "[::1]")
        if not isinstance(self.host, str) or self.host.strip().lower() not in valid_hosts:
            raise BurpConnectionSpecError(
                f"host must be 127.0.0.1 or localhost; external host {self.host!r} is rejected"
            )
        if not isinstance(self.proxy_host, str) or self.proxy_host.strip().lower() not in valid_hosts:
            raise BurpConnectionSpecError(
                f"proxy_host must be 127.0.0.1 or localhost; external host {self.proxy_host!r} is rejected"
            )
        if not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise BurpConnectionSpecError(f"port must be an integer in 1..65535, got {self.port!r}")
        if not isinstance(self.proxy_port, int) or not (1 <= self.proxy_port <= 65535):
            raise BurpConnectionSpecError(f"proxy_port must be an integer in 1..65535, got {self.proxy_port!r}")
        if not isinstance(self.access_method, BurpAccessMethod):
            raise BurpConnectionSpecError(f"access_method must be a BurpAccessMethod, got {self.access_method!r}")
        if not isinstance(self.api_key_env_var, str) or not self.api_key_env_var.strip():
            raise BurpConnectionSpecError("api_key_env_var must be a non-empty string")
        if not isinstance(self.tls_enabled, bool):
            raise BurpConnectionSpecError("tls_enabled must be a bool")


@dataclass(frozen=True)
class BurpResponse:
    """Bounded, typed response metadata from Burp execution."""
    status_code: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body_bytes: bytes = b""
    truncated: bool = False
    duration_ms: float = 0.0
    outcome: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        if self.headers:
            object.__setattr__(self, "headers", types.MappingProxyType(redact_http_headers(self.headers)))


class BurpTransport(abc.ABC):
    """Abstract transport boundary for communicating with Burp Suite."""

    @abc.abstractmethod
    def check_readiness(self, spec: BurpConnectionSpec) -> BurpReadinessResult:
        ...

    @abc.abstractmethod
    def execute_observe(
        self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]
    ) -> BurpResponse:
        ...

    @abc.abstractmethod
    def execute_probe(
        self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]
    ) -> BurpResponse:
        ...

    @abc.abstractmethod
    def execute_resource_compare(
        self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]
    ) -> BurpResponse:
        ...

    @abc.abstractmethod
    def execute_role_compare(
        self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]
    ) -> BurpResponse:
        ...


class MockBurpTransport(BurpTransport):
    """Deterministic in-memory transport for unit and integration testing.

    Performs zero network I/O, requires no running Burp Suite, and returns
    reproducible, typed Burp responses.
    """

    def __init__(
        self,
        *,
        readiness_status: BurpReadinessStatus = BurpReadinessStatus.READY,
        readiness_detail: str = "Mock Burp Suite ready",
        canned_status_code: int = 200,
        canned_outcome: str | None = None,
        canned_detail: str = "mock burp response",
        simulate_timeout: bool = False,
        oversized_output: bool = False,
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self._readiness_status = readiness_status
        self._readiness_detail = readiness_detail
        self._canned_status_code = canned_status_code
        self._canned_outcome = canned_outcome
        self._canned_detail = canned_detail
        self._simulate_timeout = simulate_timeout
        self._oversized_output = oversized_output

    def check_readiness(self, spec: BurpConnectionSpec) -> BurpReadinessResult:
        self.calls.append({"action": "check_readiness", "spec": spec})
        return BurpReadinessResult(
            status=self._readiness_status,
            detail=self._readiness_detail,
            version="2026.1.0-mock" if self._readiness_status == BurpReadinessStatus.READY else None,
        )

    def _respond(self, action: str, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        self.calls.append({"action": action, "target_ref": target_ref, "parameters": dict(parameters), "limits": dict(limits)})
        if self._simulate_timeout:
            raise BurpExecutionError("Burp execution timed out")

        max_bytes = limits.get("max_response_bytes", MAX_OUTPUT_BYTES)
        if self._oversized_output:
            raw_body = b"X" * (max_bytes + 2048)
        else:
            raw_body = b"{\"status\": \"mock_burp_response\", \"target\": \"" + target_ref.encode("utf-8") + b"\"}"

        truncated = len(raw_body) > max_bytes
        safe_body = raw_body[:max_bytes]

        # Sensitive header redaction
        raw_headers = {
            "Content-Type": "application/json",
            "Server": "BurpSuite/2026.1",
            "Set-Cookie": "session=secret_cookie_token",
            "Authorization": "Bearer secret_bearer_token",
        }
        redacted_headers = redact_http_headers(raw_headers)

        status_code = self._canned_status_code
        if self._canned_outcome:
            outcome = self._canned_outcome
        elif 200 <= status_code < 300:
            outcome = "access_differs"
        elif status_code in (401, 403):
            outcome = "no_difference"
        else:
            outcome = "unknown"

        return BurpResponse(
            status_code=status_code,
            headers=types.MappingProxyType(redacted_headers),
            body_bytes=safe_body,
            truncated=truncated,
            duration_ms=25.0,
            outcome=outcome,
            detail=self._canned_detail,
        )

    def execute_observe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._respond("observe.response", target_ref, parameters, limits)

    def execute_probe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._respond("probe.parameter", target_ref, parameters, limits)

    def execute_resource_compare(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._respond("compare.resource_access", target_ref, parameters, limits)

    def execute_role_compare(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._respond("compare.role_access", target_ref, parameters, limits)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents automatic redirect following so that every hop is validated against scope."""

    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


class RealBurpTransport(BurpTransport):
    """Localhost HTTP transport for communicating with Burp Suite.

    Guarantees:
    - Bounded timeouts and bounded response reads.
    - Zero raw HTTP strings passed from caller.
    - Sensitive request and response headers strictly redacted.
    - Automatic redirects disabled (NoRedirectHandler) to enforce scope on every hop.
    - Connection fails closed on connection refused or timeout.
    """

    def __init__(self, *, spec: BurpConnectionSpec) -> None:
        self._spec = spec

    def _base_url(self) -> str:
        scheme = "https" if self._spec.tls_enabled else "http"
        return f"{scheme}://{self._spec.host}:{self._spec.port}"

    def check_readiness(self, spec: BurpConnectionSpec) -> BurpReadinessResult:
        from .burp_readiness import BurpReadinessChecker
        return BurpReadinessChecker(spec=spec).check(spec=spec)

    @contextmanager
    def _proxy_response(self, target, headers, timeout, guard, experiment_id):
        if urllib.parse.urlsplit(target).scheme != "http":
            raise BurpExecutionError("HTTPS proxy tunnel lacks per-request authority; execution disabled")
        connection = http.client.HTTPConnection(self._spec.proxy_host, self._spec.proxy_port, timeout=timeout)
        try:
            guard.authorize(target, "GET", experiment_id=experiment_id)
            # Explicit proxy connection: NO_PROXY cannot bypass this boundary.
            connection.request("GET", target, headers=headers)
            yield connection.getresponse()
        finally:
            connection.close()

    def _execute_proxy(
        self,
        action: str,
        target_ref: str,
        parameters: Mapping[str, Any],
        limits: Mapping[str, Any],
    ) -> BurpResponse:
        from urllib.parse import urlsplit
        guard = getattr(self, "_request_guard", None)
        if guard is None:
            raise BurpExecutionError("Live request authority unavailable")
        parsed = urlsplit(target_ref)
        if parsed.scheme not in ("http", "https"):
            raise BurpExecutionError(f"unsupported scheme {parsed.scheme!r} for Burp target")
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise BurpExecutionError(f"target {host!r} is out of loopback scope: wire dispatch refused")

        if len(target_ref) > 2048:
            raise BurpExecutionError("target URL length exceeds maximum limit of 2048 characters")

        headers = {
            "Accept": "*/*",
            "User-Agent": "Nova-Burp-Controlled/1.0",
        }
        from .burp_envelope import ALLOWED_OUTBOUND_HEADERS
        for k, v in parameters.items():
            if isinstance(k, str) and k.startswith("header:"):
                hdr_name = k[len("header:"):].strip()
                if hdr_name.lower() in ALLOWED_OUTBOUND_HEADERS:
                    headers[hdr_name] = str(v)

        timeout_s = limits.get("timeout_s", 5.0)
        max_bytes = limits.get("max_response_bytes", MAX_OUTPUT_BYTES)

        import time
        start_time = time.monotonic()
        try:
            with self._proxy_response(target_ref, headers, timeout_s, guard, parameters.get("experiment_id")) as resp:
                raw_headers = dict(resp.headers.items())
                redacted_headers = redact_http_headers(raw_headers)
                body = resp.read(max_bytes + 1)
                truncated = len(body) > max_bytes
                safe_body = body[:max_bytes]
                status_code = resp.status if hasattr(resp, "status") else resp.code
                duration_ms = (time.monotonic() - start_time) * 1000.0

                if 200 <= status_code < 300:
                    outcome = "access_differs"
                elif status_code in (401, 403):
                    outcome = "no_difference"
                elif 300 <= status_code < 400:
                    outcome = "redirect_captured"
                else:
                    outcome = "unknown"

                return BurpResponse(
                    status_code=status_code,
                    headers=types.MappingProxyType(redacted_headers),
                    body_bytes=safe_body,
                    truncated=truncated,
                    duration_ms=duration_ms,
                    outcome=outcome,
                    detail=f"Burp proxy execution completed (HTTP {status_code})",
                )
        except TimeoutError as exc:
            raise BurpExecutionError("Burp execution timed out") from exc
        except urllib.error.URLError as exc:
            raise BurpExecutionError(f"Burp communication error: {exc.reason}") from exc

    def _execute_rest_api(
        self,
        action: str,
        target_ref: str,
        parameters: Mapping[str, Any],
        limits: Mapping[str, Any],
    ) -> BurpResponse:
        # A scan API may emit additional requests without our wire boundary.
        raise BurpExecutionError("Burp scan API lacks per-request authority; execution disabled")

    def _request(self, action: str, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        if self._spec.access_method == BurpAccessMethod.LOCAL_PROXY:
            return self._execute_proxy(action, target_ref, parameters, limits)
        return self._execute_rest_api(action, target_ref, parameters, limits)

    def execute_observe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._request("observe.response", target_ref, parameters, limits)

    def execute_probe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._request("probe.parameter", target_ref, parameters, limits)

    def execute_resource_compare(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._request("compare.resource_access", target_ref, parameters, limits)

    def execute_role_compare(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._request("compare.role_access", target_ref, parameters, limits)


class KaliGuestBurpTransport(BurpTransport):
    """Controlled HTTP proxy transport executing strictly inside the Kali Linux guest VM (Step 35A-R).

    Guarantees:
    - BurpRequestEnvelope is hash-bound / integrity-bound with SHA-256 canonical contract_hash on host.
    - Double validation: host pre-validates and guest client verifies contract_hash.
    - Zero proxy bypass: client directly opens socket to 127.0.0.1:8080.
    - Zero redirect following: 301/302 captured as data, never followed.
    - Bounded response size (default 1 MiB ceiling) and bounded timeouts.
    - Sensitive headers redacted.
    - Direct connection fallback strictly forbidden.
    """

    def __init__(
        self,
        *,
        supervisor_client: Any = None,
        spec: BurpConnectionSpec | None = None,
        readiness_checker: Any = None,
        proxy_port: int = 8080,
        session_id: str = "",
        policy_hash: str = "default_policy",
        clearance_id: str = "clearance_default",
        conn: Any = None,
        audit: Any = None,
        budget_store: Any = None,
    ) -> None:
        self._supervisor_client = supervisor_client
        self._spec = spec or BurpConnectionSpec(
            access_method=BurpAccessMethod.KALI_GUEST_PROXY,
            proxy_port=proxy_port,
        )
        self._readiness_checker = readiness_checker
        self._proxy_port = proxy_port
        self._session_id = session_id
        self._policy_hash = policy_hash
        self._clearance_id = clearance_id
        self._conn = conn
        self._audit = audit
        self._budget_store = budget_store
        self._last_plan = None

    def check_readiness(self, spec: BurpConnectionSpec) -> BurpReadinessResult:
        if self._readiness_checker is not None:
            k_res = self._readiness_checker.check()
        else:
            from .kali_burp_readiness import KaliBurpReadinessChecker
            checker = KaliBurpReadinessChecker(
                supervisor_client=self._supervisor_client,
                expected_port=self._proxy_port,
            )
            k_res = checker.check()

        status_val = k_res.status.value
        try:
            status = BurpReadinessStatus(status_val)
        except ValueError:
            status = BurpReadinessStatus.READINESS_FAILED

        return BurpReadinessResult(
            status=status,
            detail=k_res.detail,
            version=k_res.version,
            edition=k_res.edition,
            app_path=k_res.installation_path,
            is_running=k_res.process_found,
            proxy_reachable=k_res.identity_match,
            control_reachable=False,
            observed_facts=k_res.observed_facts,
            live_verified=k_res.live_verified,
        )

    def _dispatch_leg(self, envelope: BurpRequestEnvelope) -> dict[str, Any]:
        guard = getattr(self, "_request_guard", None)
        if guard is None:
            raise BurpExecutionError("Live request authority unavailable")
        local_sup = getattr(self._supervisor_client, "_local_supervisor", None)
        if local_sup is not None or self._supervisor_client is None:
            from ..guest.burp_client import execute_request_via_proxy
            return execute_request_via_proxy(
                envelope,
                proxy_host="127.0.0.1",
                proxy_port=self._proxy_port,
                authorize=lambda: guard.authorize(envelope.target_url, envelope.method, experiment_id=envelope.experiment_id),
            )
        else:
            # A host approval is not a fresh guest-side permission at socket
            # dispatch through the authenticated, one-use live authority path.
            return self._execute_via_vmware(envelope)

    def _release_budget_if_needed(self, session_id: str, count: int = 1) -> None:
        if self._budget_store is not None:
            from ..budget.limits import BudgetScope
            try:
                self._budget_store.release([BudgetScope(session_id, "lab")], count=count)
            except Exception:
                pass

    def _execute(
        self,
        action: str,
        target_ref: str,
        parameters: Mapping[str, Any],
        limits: Mapping[str, Any],
    ) -> BurpResponse:
        import hashlib
        import time
        import uuid
        from urllib.parse import urlsplit
        from .burp_envelope import (
            ALLOWED_OUTBOUND_HEADERS,
            BurpExecutionOutcome,
            BurpRequestEnvelope,
            build_multi_leg_execution_plan,
        )

        if action == "compare.role_access":
            raise BurpExecutionError("compare.role_access is deferred in Step 35B: no in-guest credential vault")

        timeout_s = float(limits.get("timeout_s", 10.0))
        max_bytes = int(limits.get("max_response_bytes", MAX_OUTPUT_BYTES))

        headers: dict[str, str] = {}
        for k, v in parameters.items():
            if isinstance(k, str) and k.startswith("header:"):
                hdr_name = k[len("header:"):].strip()
                if hdr_name.lower() in ALLOWED_OUTBOUND_HEADERS:
                    headers[hdr_name] = str(v)

        session_id = self._session_id or str(parameters.get("session_id", "session_35a"))
        experiment_id = str(parameters.get("experiment_id", f"exp-{uuid.uuid4().hex[:8]}"))
        idempotency_key = str(parameters.get("idempotency_key", experiment_id))
        eff_policy_hash = str(parameters.get("policy_hash", "")) or self._policy_hash
        eff_clearance_id = str(parameters.get("clearance_id", "")) or self._clearance_id

        probe_param_name = str(parameters.get("probe_param_name") or parameters.get("param_name") or parameters.get("parameter") or "")
        probe_param_marker = str(parameters.get("probe_param_marker") or parameters.get("marker") or parameters.get("value") or "")
        leg2_url = str(parameters.get("comparison_target_url") or parameters.get("comparison_url") or parameters.get("target_ref_2") or parameters.get("target_url_2") or "")

        try:
            plan, env1, env2 = build_multi_leg_execution_plan(
                session_id=session_id,
                experiment_id=experiment_id,
                idempotency_key=idempotency_key,
                compiled_policy_hash=eff_policy_hash,
                action_type=action,
                leg1_url=target_ref,
                leg2_url=leg2_url,
                probe_param_name=probe_param_name,
                probe_param_marker=probe_param_marker,
                timeout_s=timeout_s,
                max_response_bytes=max_bytes,
                headers=headers,
                clearance_id=eff_clearance_id,
            )
        except Exception as exc:
            from .contracts import MalformedRequestError
            if isinstance(exc, MalformedRequestError):
                raise
            raise BurpExecutionError(f"Failed to build execution plan: {exc}") from exc

        self._last_plan = plan
        self._last_bound_envelope = env1

        # Gate 3 approval check / atomic consumption if conn available
        if self._conn is not None and experiment_id:
            try:
                from ..approval.gate import ApprovalGate
                gate = ApprovalGate(self._conn, session_id)
                appr_row = self._conn.execute(
                    "SELECT status FROM approvals WHERE session_id = ? AND experiment_id = ?",
                    (session_id, experiment_id),
                ).fetchone()
                if appr_row is not None:
                    st_appr = appr_row[0] if isinstance(appr_row, tuple) else appr_row["status"]
                    if st_appr == "CONSUMED":
                        raise BurpExecutionError("approval already consumed")
                    if st_appr != "GRANTED":
                        raise BurpExecutionError(f"approval not granted (status={st_appr})")
                    if not gate.consume_approval(experiment_id, plan.group_contract_hash):
                        raise BurpExecutionError("failed to atomically consume single-use approval bound to group contract")
            except Exception as exc:
                if isinstance(exc, BurpExecutionError):
                    raise
                raise BurpExecutionError("Approval verification failed") from None

        # ----------------------------------------------------
        # Leg 1 Dispatch
        # ----------------------------------------------------
        resp1_dict = self._dispatch_leg(env1)

        # If single-leg action (observe.response), process directly
        if plan.expected_requests == 1 or env2 is None:
            return self._process_response(resp1_dict, max_bytes)

        # Multi-leg handling (probe.parameter or compare.resource_access)
        status1 = resp1_dict.get("status")
        outcome1 = resp1_dict.get("outcome")
        status_code1 = int(resp1_dict.get("status_code", 0))

        # Check Leg 1 failures / redirects
        leg1_failed = (status1 == "FAILED")
        leg1_redirect = (outcome1 == BurpExecutionOutcome.REDIRECT_NOT_FOLLOWED.value or 300 <= status_code1 < 400)
        leg1_interrupted = (outcome1 == "INTERRUPTED")

        if leg1_interrupted:
            self._release_budget_if_needed(session_id, count=1)
            return BurpResponse(
                status_code=status_code1,
                headers=resp1_dict.get("headers", {}),
                body_bytes=resp1_dict.get("body", "").encode("utf-8")[:max_bytes],
                duration_ms=float(resp1_dict.get("duration_ms", 0.0)),
                outcome="comparison_aborted",
                detail="Leg 1 interrupted prior to completion",
            )

        if leg1_failed or leg1_redirect:
            self._release_budget_if_needed(session_id, count=1)
            err_detail = resp1_dict.get("error_detail", "")
            return BurpResponse(
                status_code=status_code1,
                headers=resp1_dict.get("headers", {}),
                body_bytes=resp1_dict.get("body", "").encode("utf-8")[:max_bytes],
                duration_ms=float(resp1_dict.get("duration_ms", 0.0)),
                outcome="comparison_incomplete",
                detail=f"Leg 1 incomplete: {err_detail or outcome1}",
            )

        # ----------------------------------------------------
        # Barrier 1: Host-Side Pre-Leg-2 Interruption Check
        # ----------------------------------------------------
        interrupted = False
        if self._conn is not None:
            try:
                row = self._conn.execute(
                    "SELECT state FROM sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                if row:
                    st_sess = row[0] if isinstance(row, tuple) else row["state"]
                    if st_sess in ("PAUSED", "STOPPED", "STOPPING", "EMERGENCY_STOPPED", "FAILED"):
                        interrupted = True
            except Exception:
                return BurpResponse(status_code=status_code1, headers=resp1_dict.get("headers", {}),
                    body_bytes=resp1_dict.get("body", "").encode("utf-8")[:max_bytes],
                    duration_ms=float(resp1_dict.get("duration_ms", 0.0)), outcome="comparison_aborted",
                    detail="Leg 1 already dispatched; session verification failed; leg 2 not sent")

        if not interrupted and hasattr(self, "_emergency_engaged") and self._emergency_engaged():
            interrupted = True

        if interrupted:
            self._release_budget_if_needed(session_id, count=1)
            return BurpResponse(
                status_code=status_code1,
                headers=resp1_dict.get("headers", {}),
                body_bytes=resp1_dict.get("body", "").encode("utf-8")[:max_bytes],
                duration_ms=float(resp1_dict.get("duration_ms", 0.0)),
                outcome="comparison_aborted",
                detail="Leg 1 already dispatched; leg 2 not sent due to session interruption (Barrier 1)",
            )

        # ----------------------------------------------------
        # Leg 2 Dispatch
        # ----------------------------------------------------
        self._last_bound_envelope = env2
        try:
            resp2_dict = self._dispatch_leg(env2)
        except Exception:
            return BurpResponse(status_code=status_code1, headers=resp1_dict.get("headers", {}),
                body_bytes=resp1_dict.get("body", "").encode("utf-8")[:max_bytes],
                duration_ms=float(resp1_dict.get("duration_ms", 0.0)), outcome="comparison_aborted",
                detail="Leg 1 was already dispatched; leg 2 not sent because live authority verification failed")

        status2 = resp2_dict.get("status")
        outcome2 = resp2_dict.get("outcome")
        status_code2 = int(resp2_dict.get("status_code", 0))

        # Check Leg 2 in-guest interruption (Barrier 2 cancel marker)
        if outcome2 == "INTERRUPTED":
            self._release_budget_if_needed(session_id, count=1)
            return BurpResponse(
                status_code=status_code2,
                headers=resp2_dict.get("headers", {}),
                body_bytes=b"",
                duration_ms=float(resp2_dict.get("duration_ms", 0.0)),
                outcome="comparison_aborted",
                detail="Leg 2 cancelled in guest prior to socket dispatch (Barrier 2)",
            )

        # If Leg 2 failed with timeout or redirect
        if status2 == "FAILED" or outcome2 == BurpExecutionOutcome.REDIRECT_NOT_FOLLOWED.value or 300 <= status_code2 < 400:
            err2 = resp2_dict.get("error_detail", "")
            return BurpResponse(
                status_code=status_code2,
                headers=resp2_dict.get("headers", {}),
                body_bytes=resp2_dict.get("body", "").encode("utf-8")[:max_bytes],
                duration_ms=float(resp2_dict.get("duration_ms", 0.0)),
                outcome="comparison_incomplete",
                detail=f"Leg 2 incomplete: {err2 or outcome2}",
            )

        # ----------------------------------------------------
        # 8-Level Outcome Precedence Order
        # ----------------------------------------------------
        trunc2 = resp2_dict.get("truncated", False)
        marker_obs = resp2_dict.get("marker_observed", False)
        if trunc2 and not marker_obs:
            final_outcome = "parameter_marker_not_observed_within_capture"
            final_detail = "Probe marker was not observed within the captured prefix of truncated response"

        elif status_code1 in (401, 403) or status_code2 in (401, 403):
            final_outcome = "access_denied"
            final_detail = f"Access denied (HTTP {status_code1} on Leg 1 / HTTP {status_code2} on Leg 2)"

        elif action == "probe.parameter" and marker_obs:
            final_outcome = "parameter_marker_reflected"
            final_detail = f"Probe marker reflected in response for parameter '{probe_param_name}'"

        elif action == "probe.parameter" and not marker_obs:
            final_outcome = "parameter_marker_not_reflected"
            final_detail = f"Probe marker not reflected in response for parameter '{probe_param_name}'"

        else:
            digest1 = resp1_dict.get("body_sha256") or hashlib.sha256(resp1_dict.get("body", "").encode("utf-8")).hexdigest()
            digest2 = resp2_dict.get("body_sha256") or hashlib.sha256(resp2_dict.get("body", "").encode("utf-8")).hexdigest()
            if status_code1 == status_code2 and digest1 == digest2:
                final_outcome = "response_equivalent"
                final_detail = "Responses are equivalent in status code and body digest"
            else:
                final_outcome = "response_difference_observed"
                final_detail = f"Response difference observed (HTTP {status_code1} vs {status_code2})"

        tot_duration = float(resp1_dict.get("duration_ms", 0.0)) + float(resp2_dict.get("duration_ms", 0.0))
        resp2_body = resp2_dict.get("body", "").encode("utf-8")

        return BurpResponse(
            status_code=status_code2,
            headers=resp2_dict.get("headers", {}),
            body_bytes=resp2_body[:max_bytes],
            truncated=trunc2,
            duration_ms=tot_duration,
            outcome=final_outcome,
            detail=final_detail,
        )

    def _execute_via_vmware(self, envelope: Any) -> dict[str, Any]:
        from .guest_send_authority import GuestSendAuthority, canonical
        from pathlib import Path
        import hmac
        import hashlib
        import uuid
        from ..core.actors import Actor
        import tempfile
        import json
        import time
        sup = self._supervisor_client
        if not sup or not getattr(sup, "guest_root", None) or not getattr(sup, "authority_bind_host", None):
            raise BurpExecutionError("Remote guest requires isolated job root and live authority interface")
        guard = getattr(self, "_request_guard", None)
        if guard is None:
            raise BurpExecutionError("Live request authority unavailable")
        if not getattr(self, "_deployed", False):
            sup.deploy_artifacts()
            self._deployed = True
        broker = GuestSendAuthority(guard, sup.authority_bind_host)
        job_id = "job-" + uuid.uuid4().hex
        root = sup._guest_jobs + "/" + job_id
        output = root + ".result.json"
        try:
            config = broker.register(envelope, job_id)
            config.update(certificate=root + ".pem", cancel_marker=root + ".cancel", activation=root + ".activate")
            self._prepare_guest_bootstrap(config, envelope)
            with tempfile.TemporaryDirectory(prefix="nova-guest-send-") as temporary:
                owned = Path(temporary)
                bootstrap = owned / "authority.json"
                bootstrap.write_text(json.dumps(config)); bootstrap.chmod(0o600)
                request = owned / "envelope.json"
                request.write_text(envelope.to_canonical_json(include_hash=True)); request.chmod(0o600)
                program, args = self._guest_command(root, output)
                if program == "nova-browser-client":
                    sup.copy_browser_bootstrap(root, broker.cert, bootstrap, request)
                else:
                    sup.copy_to_guest(broker.cert, config["certificate"])
                    sup.copy_to_guest(bootstrap, root + ".authority.json")
                    sup.copy_to_guest(request, root + ".envelope.json")
                rec = sup.start_job(conn=self._conn, session_id=envelope.session_id,
                    experiment_id=envelope.experiment_id, tool_id=envelope.tool_id,
                    action_type=envelope.action_type, policy_hash=envelope.policy_hash,
                    program=program, job_id=job_id, args=args, audit=self._audit)
                # A fresh supervisor status verifies boot/PID identity before activation.
                rec = sup.get_job_status(job_id, conn=self._conn, audit=self._audit)
                if rec.state.value != "RUNNING" or not rec.guest_boot_id or not rec.process_start_time:
                    raise BurpExecutionError("Worker identity not verified")
                activation = {"job_id": job_id, "guest_boot_id": rec.guest_boot_id, "pid": rec.pid, "process_start_time": rec.process_start_time}
                activation["signature"] = hmac.new(bytes.fromhex(config["key"]), canonical(activation), hashlib.sha256).hexdigest()
                active = owned / "activate.json"
                active.write_text(json.dumps(activation)); active.chmod(0o600)
                sup.copy_to_guest(active, config["activation"], atomic=True)
                deadline = time.monotonic() + envelope.timeout_s + 8
                while time.monotonic() < deadline:
                    try:
                        result = sup.read_guest_json(output)
                        signature = result.pop("signature", "")
                        expected = hmac.new(bytes.fromhex(config["key"]), canonical(result), hashlib.sha256).hexdigest()
                        if (not isinstance(signature,str) or not hmac.compare_digest(signature,expected)
                                or result.get("request_id") != envelope.request_id or result.get("job_id") != job_id
                                or result.get("contract_hash") != envelope.contract_hash):
                            raise BurpExecutionError("Guest result authentication mismatch; delivery unknown")
                        broker.result(envelope.request_id, result.get("delivery_state", "UNKNOWN"))
                        sup.get_job_status(job_id, conn=self._conn, audit=self._audit)
                        return result
                    except BurpExecutionError:
                        raise
                    except Exception:
                        time.sleep(0.1)
                broker.result(envelope.request_id, "UNKNOWN")
                return {"status":"FAILED", "outcome":"UNKNOWN", "status_code":0,"headers":{},"body":"",
                    "delivery_state":"UNKNOWN", "request_id":envelope.request_id,
                    "error_detail":"Guest result unavailable; request may have been sent; no retry"}
        finally:
            broker.close()
            # Only this freshly created, tracked job can be cancelled.
            terminated = False
            try:
                final_job = sup.cancel_job(job_id, conn=self._conn, reason="owned request finished", audit=self._audit)
                terminated = final_job.state.value in ("COMPLETED", "TERMINATED", "FAILED")
            except Exception:
                if self._audit:
                    self._audit.record(Actor.SYSTEM, "remote_job.termination_unconfirmed", envelope.session_id, {"job_id":job_id})
            self._finish_guest_bootstrap(root, terminated=terminated)

    def _guest_command(self, root, output):
        return "nova-burp-client", ["--request", root + ".envelope.json", "--out", output,
            "--proxy-port", str(self._proxy_port), "--authority-config", root + ".authority.json"]

    def _prepare_guest_bootstrap(self, config, envelope):
        pass

    def _finish_guest_bootstrap(self, root, *, terminated):
        pass

    def _process_response(self, resp_dict: dict[str, Any], max_bytes: int) -> BurpResponse:
        from .burp_envelope import BurpExecutionOutcome

        status = resp_dict.get("status")
        outcome = resp_dict.get("outcome")
        err_detail = resp_dict.get("error_detail", "")

        if status == "FAILED":
            if outcome == BurpExecutionOutcome.TIMEOUT.value:
                raise BurpExecutionError("Burp execution timed out")
            if outcome == BurpExecutionOutcome.RESPONSE_TOO_LARGE.value:
                raise BoundedOutputExceededError("Response exceeded byte ceiling")
            if outcome == BurpExecutionOutcome.CONTRACT_MISMATCH.value:
                raise BurpExecutionError(f"Burp contract verification failed: {err_detail}")
            if outcome == BurpExecutionOutcome.CONTRACT_EXPIRED.value:
                raise BurpExecutionError(f"Burp contract expired: {err_detail}")
            if outcome == BurpExecutionOutcome.PROXY_UNAVAILABLE.value:
                raise BurpExecutionError(f"Burp proxy listener unavailable: {err_detail}")
            raise BurpExecutionError(f"Burp execution failed ({outcome}): {err_detail}")

        # SUCCESS
        if outcome == BurpExecutionOutcome.REDIRECT_NOT_FOLLOWED.value:
            return BurpResponse(
                status_code=int(resp_dict.get("status_code", 302)),
                headers=resp_dict.get("headers", {}),
                body_bytes=resp_dict.get("body", "").encode("utf-8"),
                duration_ms=float(resp_dict.get("duration_ms", 0.0)),
                outcome="redirect_captured",
                detail="Redirect captured without following",
            )

        status_code = int(resp_dict.get("status_code", 200))
        resp_body = resp_dict.get("body", "").encode("utf-8")
        resp_outcome = "access_differs" if 200 <= status_code < 300 else ("no_difference" if status_code in (401, 403) else "unknown")

        return BurpResponse(
            status_code=status_code,
            headers=resp_dict.get("headers", {}),
            body_bytes=resp_body[:max_bytes],
            truncated=resp_dict.get("truncated", False) or len(resp_body) > max_bytes,
            duration_ms=float(resp_dict.get("duration_ms", 0.0)),
            outcome=resp_outcome,
            detail=f"Burp proxy execution completed (HTTP {status_code})",
        )

    def execute_observe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._execute("observe.response", target_ref, parameters, limits)

    def execute_probe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._execute("probe.parameter", target_ref, parameters, limits)

    def execute_resource_compare(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._execute("compare.resource_access", target_ref, parameters, limits)

    def execute_role_compare(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BurpResponse:
        return self._execute("compare.role_access", target_ref, parameters, limits)


class BurpControlledExecutor(ExperimentExecutor):
    """Routes gated experiments to the controlled Burp backend."""

    def __init__(
        self,
        *,
        config: Any,
        machine: Any = None,
    ) -> None:
        self._config = config
        self._machine = machine
        if config.transport is not None:
            self._transport = config.transport
            if isinstance(self._transport, KaliGuestBurpTransport) and machine is not None:
                if getattr(self._transport, "_conn", None) is None:
                    self._transport._conn = getattr(machine, "conn", None)
                if getattr(self._transport, "_audit", None) is None:
                    self._transport._audit = getattr(machine, "audit", None)
        else:
            self._transport = MockBurpTransport()
        if isinstance(self._transport, (RealBurpTransport, KaliGuestBurpTransport)):
            settings = getattr(machine, "settings", None)
            if settings is not None:
                from .network_request_guard import NetworkRequestGuard
                self._transport._request_guard = NetworkRequestGuard(settings, config.session_id)
                if isinstance(self._transport, KaliGuestBurpTransport) and self._transport._supervisor_client is not None:
                    machine.supervisor_client = self._transport._supervisor_client

    @property
    def real_execution_enabled(self) -> bool:
        return bool(self._config.enabled)

    @property
    def transport(self) -> BurpTransport:
        return self._transport

    def check_readiness(self) -> BurpReadinessResult:
        return self._transport.check_readiness(self._config.spec)

    def _emergency_engaged(self) -> bool:
        """Check existing SessionMachine emergency and operational state."""
        if self._machine is None:
            return False
        try:
            if self._machine.kill_switch_engaged():
                return True
            state = self._machine.state
            if state is SessionState.EMERGENCY_STOPPED:
                return True
            if state is not SessionState.RUNNING:
                return True
        except Exception:
            return True
        return False

    def execute(self, experiment: Experiment) -> SimulatedResult:
        """Execute a gated experiment through the controlled Burp backend.

        Fails closed on:
        - execution not enabled (feature flag OFF)
        - emergency stop engaged or session not RUNNING
        - session mismatch
        - unsupported action
        - target out of loopback scope (scope-before-wire)
        - parameter limit violations or banned keys
        """
        if not self.real_execution_enabled:
            raise BurpExecutorNotEnabledError(
                "Burp execution is not enabled: requires enabled=True with validated config; performs no I/O"
            )
        if self._emergency_engaged():
            raise BurpExecutionError("execution halted: emergency stop or non-running state is engaged")
        if experiment.session_id != self._config.session_id:
            raise BurpExecutionError(
                f"experiment session {experiment.session_id!r} does not match executor session {self._config.session_id!r}"
            )

        # Scope-Before-Wire pre-check
        from urllib.parse import urlsplit
        parsed_target = urlsplit(experiment.target_ref)
        if parsed_target.scheme not in ("http", "https"):
            raise BurpExecutionError(f"unsupported scheme {parsed_target.scheme!r} for Burp target")
        target_host = (parsed_target.hostname or "").lower()
        if target_host not in ("127.0.0.1", "localhost", "::1"):
            raise BurpExecutionError(f"target {target_host!r} is out of loopback scope: wire dispatch refused")

        if len(experiment.target_ref) > 2048:
            raise BurpExecutionError("target URL length exceeds maximum limit of 2048 characters")

        validate_action_type(experiment.action_type)
        params = dict(experiment.parameters or {})
        params.setdefault("experiment_id", experiment.experiment_id)
        params.setdefault("session_id", experiment.session_id)

        # Strict parameter boundary checks
        if len(params) > MAX_PARAM_COUNT:
            raise MalformedRequestError(
                f"parameter count ({len(params)}) exceeds limit of {MAX_PARAM_COUNT}"
            )
        for k, v in params.items():
            if not isinstance(k, str):
                raise MalformedRequestError(f"parameter key {k!r} must be a string")
            if k.lower() in BANNED_PARAMETER_KEYS:
                raise MalformedRequestError(f"arbitrary command parameter {k!r} is strictly rejected")
            if isinstance(v, str) and len(v) > MAX_PARAM_VALUE_LEN:
                raise MalformedRequestError(
                    f"parameter {k!r} length ({len(v)}) exceeds limit of {MAX_PARAM_VALUE_LEN}"
                )

        limits = {
            "timeout_s": self._config.timeout_s,
            "max_response_bytes": self._config.max_response_bytes,
        }

        conn = getattr(self._machine, "conn", None) or getattr(self._transport, "_conn", None)
        clearance_id = ""
        if conn is not None:
            row = conn.execute(
                "SELECT clearance_id FROM gate_clearances WHERE session_id = ? AND experiment_id = ? ORDER BY granted_at DESC LIMIT 1",
                (experiment.session_id, experiment.experiment_id),
            ).fetchone()
            if row:
                clearance_id = row[0] if isinstance(row, tuple) else row["clearance_id"]

        if hasattr(self._transport, "_policy_hash") and experiment.policy_hash:
            self._transport._policy_hash = experiment.policy_hash
        if hasattr(self._transport, "_clearance_id") and clearance_id:
            self._transport._clearance_id = clearance_id
        if hasattr(self._transport, "_conn") and getattr(self._transport, "_conn", None) is None and conn is not None:
            self._transport._conn = conn
        if hasattr(self._transport, "_audit") and self._machine is not None and getattr(self._machine, "audit", None) is not None:
            self._transport._audit = self._machine.audit
        if hasattr(self._transport, "_budget_store") and getattr(self._transport, "_budget_store", None) is None and self._machine is not None:
            if hasattr(self._machine, "budget_store"):
                self._transport._budget_store = self._machine.budget_store
            elif hasattr(self._machine, "_budget"):
                self._transport._budget_store = self._machine._budget

        # Capability-specific dispatch (NO generic send_http / raw_http)
        if experiment.action_type == "observe.response":
            resp = self._transport.execute_observe(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif experiment.action_type == "probe.parameter":
            resp = self._transport.execute_probe(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif experiment.action_type == "compare.resource_access":
            resp = self._transport.execute_resource_compare(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif experiment.action_type == "compare.role_access":
            resp = self._transport.execute_role_compare(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        else:
            raise BurpExecutionError(f"unsupported action {experiment.action_type!r} for Burp executor")

        # Outcome mapping: standard research critic vocabulary
        outcome = resp.outcome or "unknown"
        return SimulatedResult(
            experiment_id=experiment.experiment_id,
            observation_key=f"obs-burp-{experiment.experiment_id}",
            outcome=outcome,
            detail=resp.detail or f"Burp execution completed (status={resp.status_code})",
        )
