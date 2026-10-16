"""Controlled Browser Suite Execution Backend (Step 31).

Implements the controlled, typed, capability-bounded executor for browser automation.
Follows the exact architectural invariants established in Steps 28, 29, and 30:

* AI advisory, deterministic control authoritative.
* AI has zero execution authority and cannot choose tools, execute arbitrary commands,
  drive a browser directly, or execute arbitrary JavaScript / CDP commands.
* Strictly forbidden: evaluate(), execute_script(), execute_async_script(), raw CDP,
  subprocess, shell commands, or arbitrary executable launches.
* Localhost control boundary: browser driver/bridge operates strictly against 127.0.0.1 / localhost.
* Target URL validation: http:// and https:// only; file://, ftp://, javascript:, data:,
  chrome:, devtools:, about:, ws:, wss:, embedded credentials and CRLF are strictly rejected.
* Lab-only scope: external targets fail closed upstream in ScopeGuard at Gate 3.
* Real browser execution is default OFF (enabled=False).
* Credential isolation: cookies, bearer tokens, passwords never enter ToolRequest,
  ToolResult, AI context, SQLite, or logs; sensitive headers are redacted to ***REDACTED***.
* Bounded output (1 MiB ceiling, 2048 chars DOM text snippet) and bounded timeouts.
* Bounded screenshot reference: stored as an artifact reference (artifact_id), no raw binary dump.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from enum import Enum
import json
import time
import hashlib
import types
from typing import Any, Mapping
import urllib.error
import urllib.parse
import urllib.request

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
from .execution_backend import BrowserExecutionConfig

SENSITIVE_BROWSER_HEADERS = frozenset({
    "set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key",
})

BANNED_URL_SCHEMES = frozenset({
    "file", "ftp", "javascript", "data", "chrome", "chrome-extension",
    "devtools", "about", "ws", "wss", "gopher", "ldap", "dict",
})


def redact_http_headers(headers: Mapping[str, Any]) -> dict[str, Any]:
    """Redact sensitive HTTP response/request headers."""
    out: dict[str, Any] = {}
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() in SENSITIVE_BROWSER_HEADERS:
            out[k] = REDACTED
        else:
            out[k] = redact(v)
    return out


def normalize_and_validate_browser_url(url: str, allow_websocket: bool = False) -> str:
    """Validate and normalize a URL for browser navigation and subresource requests.

    Performs deterministic RFC 3986 normalization:
    - Rejects non-string, empty strings, whitespace, and illegal control characters.
    - Strictly rejects embedded credentials (userinfo).
    - Enforces scheme: http://, https:// (and ws://, wss:// only if allow_websocket=True).
      WebSocket schemes raise BrowserScopeSubresourceBlockedError when forbidden.
      Other forbidden schemes raise BrowserSecurityError.
    - Normalizes scheme and hostname to lowercase, strips trailing dots.
    - Normalizes default ports (80 for http/ws, 443 for https/wss are stripped).
    - Normalizes empty path to '/'.
    - Returns the normalized, canonical URL string.
    """
    if not isinstance(url, str) or not url.strip():
        raise BrowserSecurityError("URL must be a non-empty string")
    if any(ch < " " or ch == "\x7f" for ch in url):
        raise BrowserSecurityError("URL contains illegal control characters")
    if " " in url:
        raise BrowserSecurityError("URL contains whitespace")

    parsed = urllib.parse.urlsplit(url.strip())
    scheme = (parsed.scheme or "").lower()

    if scheme in ("ws", "wss"):
        if not allow_websocket:
            raise BrowserScopeSubresourceBlockedError(
                f"WebSocket scheme {scheme!r} is forbidden; fail closed"
            )
    elif scheme in BANNED_URL_SCHEMES or scheme not in ("http", "https"):
        raise BrowserSecurityError(
            f"URL scheme {scheme!r} is forbidden; only http:// and https:// are allowed"
        )

    # Embedded credentials check
    if parsed.username or parsed.password or ("@" in parsed.netloc):
        raise BrowserSecurityError("URLs containing embedded credentials are strictly rejected")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise BrowserSecurityError("URL host cannot be empty")

    port = parsed.port
    if scheme in ("http", "ws") and port == 80:
        port = None
    elif scheme in ("https", "wss") and port == 443:
        port = None

    if port is not None:
        if ":" in hostname and not hostname.startswith("["):
            netloc = f"[{hostname}]:{port}"
        else:
            netloc = f"{hostname}:{port}"
    else:
        if ":" in hostname and not hostname.startswith("["):
            netloc = f"[{hostname}]"
        else:
            netloc = hostname

    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path

    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, parsed.fragment))


def validate_browser_url(url: str) -> None:
    """Validate that a URL is safe for browser navigation."""
    normalize_and_validate_browser_url(url, allow_websocket=False)


class BrowserConnectionSpecError(ValueError):
    """The connection metadata does not validate: non-localhost address,
    invalid port, or missing required identifier. Fail closed."""


class BrowserExecutorNotEnabledError(ExecutorError):
    """`execute()` was called while real Browser execution is not enabled (the
    default). No I/O happens; the call is refused."""


class BrowserExecutionError(ExecutorError):
    """A gated, enabled Browser execution failed (timeout, network error, session
    mismatch, or emergency stop)."""


class BrowserSecurityError(ExecutorError):
    """A security boundary violation was detected (forbidden scheme, arbitrary script,
    unauthorized redirect, or credential smuggling)."""


class BrowserTargetMismatchError(BrowserSecurityError):
    """The request's 'url' parameter does not match the authoritative target_ref."""


class BrowserScopeRedirectBlockedError(BrowserSecurityError):
    """HTTP (301/302/307/308) or client-side/meta redirect to an unauthorized destination was blocked."""


class BrowserScopeNavigationBlockedError(BrowserSecurityError):
    """Navigation to an unauthorized destination was blocked by ScopeGuard."""


class BrowserScopeFormBlockedError(BrowserSecurityError):
    """Form submission to an unauthorized destination was blocked by ScopeGuard."""


class BrowserScopeClickBlockedError(BrowserSecurityError):
    """Click navigation to an unauthorized destination was blocked by ScopeGuard."""


class BrowserScopeSubresourceBlockedError(BrowserSecurityError):
    """Subresource request (image, script, iframe, fetch, websocket, stylesheet) to an unauthorized destination was blocked."""


class BrowserRequestInterceptor:
    """Authoritative pre-request network boundary interceptor.

    Evaluates every URL, redirect, click, form, and subresource request against ScopeGuard
    BEFORE any network packet is emitted to the wire.
    """

    def __init__(
        self,
        scope_guard: Any | None = None,
        policy: Any | None = None,
        session_id: str | None = None,
        request_guard: Any | None = None,
    ) -> None:
        from ..scope.guard import ScopeGuard
        self._scope_guard = scope_guard or ScopeGuard()
        self._policy = policy
        self._session_id = session_id
        self.request_guard = request_guard
        self.authorized_request_count: int = 0
        self.unauthorized_request_count: int = 0
        self.intercepted_requests: list[dict[str, Any]] = []
        self.blocked_requests: list[dict[str, Any]] = []

    def set_policy(self, policy: Any) -> None:
        self._policy = policy

    def intercept_request(
        self,
        url: str,
        *,
        resource_type: str = "document",
        action_type: str = "navigation",
        method: str = "GET",
        wire: bool = False,
    ) -> bool:
        """Evaluate a browser destination before wire transmission.

        Returns True if allowed.
        Raises a typed BrowserSecurityError subclass if unauthorized or malformed.
        """
        if wire:
            if self.request_guard is None:
                raise BrowserSecurityError("Live request authority unavailable")
            try:
                self.request_guard.authorize(url, method)
            except Exception:
                self.unauthorized_request_count += 1
                self.blocked_requests.append({"url": url, "method": method, "reason": "live_authority_denied"})
                raise BrowserSecurityError("Live request authority denied") from None
        # 1. Early check for websocket schemes: always fail closed with subresource blocked
        parsed_raw = urllib.parse.urlsplit(url.strip()) if isinstance(url, str) else None
        if parsed_raw and parsed_raw.scheme.lower() in ("ws", "wss"):
            self.unauthorized_request_count += 1
            reason = f"WebSocket destination {url!r} is forbidden; fail closed"
            self.blocked_requests.append({
                "url": url,
                "resource_type": resource_type,
                "action_type": action_type,
                "method": method,
                "reason": reason,
            })
            raise BrowserScopeSubresourceBlockedError(reason)

        # 2. Normalize and validate URL format
        try:
            normalized_url = normalize_and_validate_browser_url(url, allow_websocket=False)
        except BrowserSecurityError as exc:
            self.unauthorized_request_count += 1
            self.blocked_requests.append({
                "url": url,
                "resource_type": resource_type,
                "action_type": action_type,
                "method": method,
                "reason": str(exc),
            })
            raise

        # 3. Scope evaluation via ScopeGuard
        is_subresource = (
            resource_type in (
                "image", "script", "stylesheet", "iframe", "subresource",
                "fetch", "xhr", "websocket", "media", "font",
            )
            or action_type == "subresource"
        )

        if self._policy is None:
            host = (urllib.parse.urlsplit(normalized_url).hostname or "").lower()
            if host not in ("127.0.0.1", "localhost"):
                self.unauthorized_request_count += 1
                detail = f"{action_type} destination to unauthorized origin {normalized_url!r} is outside localhost and no policy is configured"
                self.blocked_requests.append({
                    "url": normalized_url,
                    "resource_type": resource_type,
                    "action_type": action_type,
                    "method": method,
                    "reason": detail,
                })
                if is_subresource:
                    raise BrowserScopeSubresourceBlockedError(detail)
                elif action_type == "redirect":
                    raise BrowserScopeRedirectBlockedError(detail)
                elif action_type == "form":
                    raise BrowserScopeFormBlockedError(detail)
                elif action_type == "click":
                    raise BrowserScopeClickBlockedError(detail)
                else:
                    raise BrowserScopeNavigationBlockedError(detail)
        else:
            from ..scope.guard import ScopeVerdict, Target
            target = Target.from_url(normalized_url)
            decision = self._scope_guard.check(target, self._policy, session_id=self._session_id)
            if decision.verdict is not ScopeVerdict.ALLOWED:
                self.unauthorized_request_count += 1
                detail = f"{action_type} destination to unauthorized origin {normalized_url!r} denied by ScopeGuard: {decision.verdict.value} ({decision.reasons})"
                self.blocked_requests.append({
                    "url": normalized_url,
                    "resource_type": resource_type,
                    "action_type": action_type,
                    "method": method,
                    "reason": detail,
                })
                if is_subresource:
                    raise BrowserScopeSubresourceBlockedError(detail)
                elif action_type == "redirect":
                    raise BrowserScopeRedirectBlockedError(detail)
                elif action_type == "form":
                    raise BrowserScopeFormBlockedError(detail)
                elif action_type == "click":
                    raise BrowserScopeClickBlockedError(detail)
                else:
                    raise BrowserScopeNavigationBlockedError(detail)

        self.authorized_request_count += 1
        self.intercepted_requests.append({
            "url": normalized_url,
            "resource_type": resource_type,
            "action_type": action_type,
            "method": method,
        })
        return True


class BrowserReadinessStatus(str, Enum):
    READY = "READY"
    BROWSER_NOT_READY = "BROWSER_NOT_READY"
    ERROR = "ERROR"


@dataclass(frozen=True)
class BrowserReadinessResult:
    """Read-only environment probe metadata."""
    status: BrowserReadinessStatus
    detail: str
    version: str | None = None


@dataclass(frozen=True)
class BrowserConnectionSpec:
    """Immutable, secret-free Browser bridge connection metadata.

    Enforces that the browser bridge must reside on localhost / 127.0.0.1.
    External endpoints are strictly rejected at construction.
    Carries NO plaintext password or session token.
    """
    host: str = "127.0.0.1"
    port: int = 9222
    driver_type: str = "controlled_bridge"
    tls_enabled: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or self.host.strip().lower() not in ("127.0.0.1", "localhost"):
            raise BrowserConnectionSpecError(
                f"host must be 127.0.0.1 or localhost; external host {self.host!r} is rejected"
            )
        if not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise BrowserConnectionSpecError(f"port must be an integer in 1..65535, got {self.port!r}")
        if not isinstance(self.driver_type, str) or not self.driver_type.strip():
            raise BrowserConnectionSpecError("driver_type must be a non-empty string")
        if not isinstance(self.tls_enabled, bool):
            raise BrowserConnectionSpecError("tls_enabled must be a bool")


@dataclass(frozen=True)
class BrowserResponse:
    """Bounded, typed response metadata from browser execution."""
    status_code: int = 200
    final_url: str = ""
    redirect_url: str | None = None
    title: str = ""
    dom_text: str = ""
    element_metadata: Mapping[str, Any] = field(default_factory=dict)
    screenshot_artifact_id: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)
    truncated: bool = False
    duration_ms: float = 0.0
    outcome: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        # Sensitive header and cookie redaction
        if self.headers:
            object.__setattr__(self, "headers", types.MappingProxyType(redact_http_headers(self.headers)))
        # Cookies are never exposed raw
        if self.cookies:
            redacted_cookies = {k: REDACTED for k in self.cookies}
            object.__setattr__(self, "cookies", types.MappingProxyType(redacted_cookies))
        if self.element_metadata:
            object.__setattr__(self, "element_metadata", types.MappingProxyType(dict(self.element_metadata)))
        # Hard truncate dom_text to 2048 characters
        if len(self.dom_text) > 2048:
            object.__setattr__(self, "dom_text", self.dom_text[:2048])
            object.__setattr__(self, "truncated", True)


class BrowserTransport(abc.ABC):
    """Abstract transport boundary for communicating with the controlled Browser backend."""

    def set_interceptor(self, interceptor: BrowserRequestInterceptor) -> None:
        self._interceptor = interceptor

    @property
    def interceptor(self) -> BrowserRequestInterceptor | None:
        return getattr(self, "_interceptor", None)

    @abc.abstractmethod
    def check_readiness(self, spec: BrowserConnectionSpec) -> BrowserReadinessResult:
        ...

    @abc.abstractmethod
    def execute_observe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        ...

    @abc.abstractmethod
    def execute_navigate(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        ...

    @abc.abstractmethod
    def execute_form_input(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        ...

    @abc.abstractmethod
    def execute_click(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        ...

    @abc.abstractmethod
    def execute_screenshot(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        ...


class MockBrowserTransport(BrowserTransport):
    """Deterministic in-memory transport for unit and integration testing.

    Performs zero network I/O, requires no running browser instance, and returns
    reproducible, typed browser responses. Enforces URL validation, pre-request
    scope interception, bounded output, and secret redaction.
    """

    def __init__(
        self,
        *,
        readiness_status: BrowserReadinessStatus = BrowserReadinessStatus.READY,
        readiness_detail: str = "Mock Browser ready",
        canned_status_code: int = 200,
        canned_title: str = "Mock Browser Page",
        canned_dom_text: str = "Mock DOM content",
        canned_outcome: str | None = None,
        canned_detail: str = "mock browser response",
        simulate_timeout: bool = False,
        simulate_unauthorized_redirect: bool = False,
        simulate_client_redirect: bool = False,
        simulate_meta_refresh: bool = False,
        simulate_click_navigation: bool = False,
        simulate_form_submission: bool = False,
        simulate_subresource_image_leak: bool = False,
        simulate_subresource_script_leak: bool = False,
        simulate_subresource_iframe_leak: bool = False,
        simulate_subresource_fetch_leak: bool = False,
        simulate_subresource_websocket_leak: bool = False,
        simulate_subresource_css_leak: bool = False,
        canned_final_url: str | None = None,
        canned_redirect_url: str | None = None,
        oversized_output: bool = False,
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self.unauthorized_network_requests: list[str] = []
        self._interceptor: BrowserRequestInterceptor | None = None
        self._readiness_status = readiness_status
        self._readiness_detail = readiness_detail
        self._canned_status_code = canned_status_code
        self._canned_title = canned_title
        self._canned_dom_text = canned_dom_text
        self._canned_outcome = canned_outcome
        self._canned_detail = canned_detail
        self._canned_final_url = canned_final_url
        self._canned_redirect_url = canned_redirect_url
        self._simulate_timeout = simulate_timeout
        self._simulate_unauthorized_redirect = simulate_unauthorized_redirect
        self._simulate_client_redirect = simulate_client_redirect
        self._simulate_meta_refresh = simulate_meta_refresh
        self._simulate_click_navigation = simulate_click_navigation
        self._simulate_form_submission = simulate_form_submission
        self._simulate_subresource_image_leak = simulate_subresource_image_leak
        self._simulate_subresource_script_leak = simulate_subresource_script_leak
        self._simulate_subresource_iframe_leak = simulate_subresource_iframe_leak
        self._simulate_subresource_fetch_leak = simulate_subresource_fetch_leak
        self._simulate_subresource_websocket_leak = simulate_subresource_websocket_leak
        self._simulate_subresource_css_leak = simulate_subresource_css_leak
        self._oversized_output = oversized_output

    def check_readiness(self, spec: BrowserConnectionSpec) -> BrowserReadinessResult:
        self.calls.append({"action": "check_readiness", "spec": spec})
        return BrowserReadinessResult(
            status=self._readiness_status,
            detail=self._readiness_detail,
            version="120.0-mock" if self._readiness_status == BrowserReadinessStatus.READY else None,
        )

    def _respond(self, action: str, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        # Validate URL scheme and credentials
        normalized_target = normalize_and_validate_browser_url(target_ref)

        # Pre-request interception of the initial navigation/request
        if self._interceptor is not None:
            act = "navigation"
            if action in ("browser.click", "compare.resource_access"):
                act = "click"
            elif action in ("browser.form_input", "probe.parameter"):
                act = "form"
            self._interceptor.intercept_request(normalized_target, resource_type="document", action_type=act)

        # Pre-request interception of simulated subresources
        if self._simulate_subresource_image_leak:
            sub_url = "https://unauthorized-tracker.com/pixel.png"
            if self._interceptor is not None:
                self._interceptor.intercept_request(sub_url, resource_type="image", action_type="subresource")
            self.unauthorized_network_requests.append(sub_url)

        if self._simulate_subresource_script_leak:
            sub_url = "https://evil-cdn.com/analytics.js"
            if self._interceptor is not None:
                self._interceptor.intercept_request(sub_url, resource_type="script", action_type="subresource")
            self.unauthorized_network_requests.append(sub_url)

        if self._simulate_subresource_iframe_leak:
            sub_url = "https://unauthorized-frame.com/embed"
            if self._interceptor is not None:
                self._interceptor.intercept_request(sub_url, resource_type="iframe", action_type="subresource")
            self.unauthorized_network_requests.append(sub_url)

        if self._simulate_subresource_fetch_leak:
            sub_url = "https://unauthorized-api.com/telemetry"
            if self._interceptor is not None:
                self._interceptor.intercept_request(sub_url, resource_type="fetch", action_type="subresource")
            self.unauthorized_network_requests.append(sub_url)

        if self._simulate_subresource_websocket_leak:
            sub_url = "wss://evil.external.com/socket"
            if self._interceptor is not None:
                self._interceptor.intercept_request(sub_url, resource_type="websocket", action_type="subresource")
            self.unauthorized_network_requests.append(sub_url)

        if self._simulate_subresource_css_leak:
            sub_url = "https://unauthorized-fonts.com/leak.css"
            if self._interceptor is not None:
                self._interceptor.intercept_request(sub_url, resource_type="stylesheet", action_type="subresource")
            self.unauthorized_network_requests.append(sub_url)

        if self._simulate_timeout:
            raise BrowserExecutionError("Browser operation timed out")

        if self._simulate_unauthorized_redirect:
            redir_url = "https://evil.external.com/redirect"
            if self._interceptor is not None:
                self._interceptor.intercept_request(redir_url, resource_type="document", action_type="redirect")
            self.unauthorized_network_requests.append(redir_url)
            raise BrowserScopeRedirectBlockedError(
                f"Browser navigation redirected to unauthorized origin: {redir_url}"
            )

        if self._canned_redirect_url:
            full_canned = urllib.parse.urljoin(target_ref, self._canned_redirect_url)
            if self._interceptor is not None:
                self._interceptor.intercept_request(full_canned, resource_type="document", action_type="redirect")

        if self._simulate_client_redirect:
            client_url = "https://unauthorized-client.com/page"
            if self._interceptor is not None:
                self._interceptor.intercept_request(client_url, resource_type="document", action_type="redirect")
            self.unauthorized_network_requests.append(client_url)
            final_url = client_url
            redirect_url = None
        elif self._simulate_meta_refresh:
            meta_url = "https://unauthorized-meta.com/refresh"
            if self._interceptor is not None:
                self._interceptor.intercept_request(meta_url, resource_type="document", action_type="redirect")
            self.unauthorized_network_requests.append(meta_url)
            final_url = meta_url
            redirect_url = None
        elif self._simulate_click_navigation:
            click_url = "https://unauthorized-click.com/clicked"
            if self._interceptor is not None:
                self._interceptor.intercept_request(click_url, resource_type="document", action_type="click")
            self.unauthorized_network_requests.append(click_url)
            final_url = click_url
            redirect_url = None
        elif self._simulate_form_submission:
            form_url = "https://unauthorized-form.com/submitted"
            if self._interceptor is not None:
                self._interceptor.intercept_request(form_url, resource_type="document", action_type="form")
            self.unauthorized_network_requests.append(form_url)
            final_url = form_url
            redirect_url = None
        else:
            final_url = self._canned_final_url or target_ref
            redirect_url = self._canned_redirect_url
            if final_url != target_ref and self._interceptor is not None:
                self._interceptor.intercept_request(final_url, resource_type="document", action_type="navigation")

        self.calls.append({
            "action": action,
            "target_ref": target_ref,
            "parameters": dict(parameters),
            "limits": dict(limits),
        })

        max_dom_len = limits.get("max_dom_text_length", 2048)
        if self._oversized_output:
            dom_text = "X" * (max_dom_len + 1024)
            truncated = True
        else:
            dom_text = self._canned_dom_text
            truncated = False

        status_code = self._canned_status_code
        if self._canned_outcome:
            outcome = self._canned_outcome
        elif 200 <= status_code < 300:
            outcome = "access_differs"
        elif status_code in (401, 403):
            outcome = "no_difference"
        else:
            outcome = "unknown"

        raw_headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Set-Cookie": "session=secret_browser_session_token",
            "Authorization": "Bearer secret_browser_bearer",
        }

        screenshot_id = None
        if action in ("browser.screenshot", "screenshot"):
            screenshot_id = f"art-shot-{abs(hash(target_ref)) % 1000000}"

        return BrowserResponse(
            status_code=status_code,
            final_url=final_url,
            redirect_url=redirect_url,
            title=self._canned_title,
            dom_text=dom_text[:max_dom_len],
            element_metadata={"selector": parameters.get("selector", "body")},
            screenshot_artifact_id=screenshot_id,
            headers=redact_http_headers(raw_headers),
            cookies={"session": "secret_browser_session_token"},
            truncated=truncated,
            duration_ms=45.0,
            outcome=outcome,
            detail=self._canned_detail,
        )

    def execute_observe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._respond("browser.observe", target_ref, parameters, limits)

    def execute_navigate(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._respond("browser.navigate", target_ref, parameters, limits)

    def execute_form_input(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._respond("browser.form_input", target_ref, parameters, limits)

    def execute_click(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._respond("browser.click", target_ref, parameters, limits)

    def execute_screenshot(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._respond("browser.screenshot", target_ref, parameters, limits)


class RealBrowserTransport(BrowserTransport):
    """Localhost HTTP transport communicating with a live Browser bridge daemon.

    Guarantees:
    - Bounded timeouts and bounded response reads.
    - Zero raw JavaScript execution or evaluate() calls.
    - Bounded DOM snippets (max 2048 chars).
    - Localhost boundary enforcement.
    - True pre-request scope interception and subresource leak prevention.
    - Fails closed on connection refused or timeout.
    """

    def __init__(self, *, spec: BrowserConnectionSpec, control_token: str | None = None) -> None:
        self._control_token = control_token
        self._spec = spec
        self._interceptor: BrowserRequestInterceptor | None = None

    def _base_url(self) -> str:
        scheme = "https" if self._spec.tls_enabled else "http"
        return f"{scheme}://{self._spec.host}:{self._spec.port}"

    def check_readiness(self, spec: BrowserConnectionSpec) -> BrowserReadinessResult:
        url = f"{self._base_url()}/v0.1/version"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                data = json.loads(resp.read(4096).decode("utf-8"))
                version = data.get("version", "unknown")
                return BrowserReadinessResult(
                    status=BrowserReadinessStatus.READY,
                    detail=f"Browser bridge reachable (version {version})",
                    version=version,
                )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return BrowserReadinessResult(
                status=BrowserReadinessStatus.BROWSER_NOT_READY,
                detail=f"Browser bridge not reachable on {self._spec.host}:{self._spec.port} ({type(exc).__name__})",
            )

    def _request(self, action: str, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        normalized_target = normalize_and_validate_browser_url(target_ref)

        # Pre-request interception
        if self._interceptor is not None:
            self._interceptor.intercept_request(normalized_target, resource_type="document", action_type="navigation")
            if action in ("browser.click", "click"):
                dest = parameters.get("destination_url") or parameters.get("href")
                if dest:
                    full_dest = urllib.parse.urljoin(normalized_target, str(dest))
                    self._interceptor.intercept_request(full_dest, resource_type="document", action_type="click")
            elif action in ("browser.form_input", "form_input"):
                act_url = parameters.get("action_url")
                if act_url:
                    full_act = urllib.parse.urljoin(normalized_target, str(act_url))
                    self._interceptor.intercept_request(full_act, resource_type="document", action_type="form")

        url = f"{self._base_url()}/v0.1/browser/{action.replace('.', '_')}"
        payload = {
            "action": action,
            "target": normalized_target,
            "parameters": dict(parameters),
            "max_redirects": limits.get("max_redirects", 0),
            "follow_redirects": limits.get("follow_redirects", False),
            "network_interception": True,
            "block_subresource_leaks": True,
        }
        encoded = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=encoded, headers={"Content-Type": "application/json",
            **({"Authorization": "Bearer " + self._control_token} if self._control_token else {})})
        timeout_s = limits.get("timeout_s", 5.0)
        max_bytes = limits.get("max_response_bytes", MAX_OUTPUT_BYTES)

        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw_headers = dict(resp.headers.items())
                redacted_headers = redact_http_headers(raw_headers)
                raw_body = resp.read(max_bytes + 1)
                truncated = len(raw_body) > max_bytes
                safe_body = raw_body[:max_bytes]

                data = {}
                try:
                    data = json.loads(safe_body.decode("utf-8"))
                except Exception:
                    data = {"detail": "non-json response", "dom_text": safe_body.decode("utf-8", errors="replace")}

                status_code = data.get("status_code")
                if type(status_code) is not int or not 100 <= status_code <= 599:
                    raise BrowserExecutionError("Bridge omitted authoritative target response status")
                redirect_url = data.get("redirect_url")
                if status_code in (301, 302, 303, 307, 308) and not redirect_url:
                    redirect_url = raw_headers.get("location") or raw_headers.get("Location")

                # Defense-in-depth interception on returned URLs
                if redirect_url and self._interceptor is not None:
                    full_redir = urllib.parse.urljoin(normalized_target, redirect_url)
                    self._interceptor.intercept_request(full_redir, resource_type="document", action_type="redirect")

                final_url = data.get("final_url", normalized_target)
                if final_url != normalized_target and self._interceptor is not None:
                    self._interceptor.intercept_request(final_url, resource_type="document", action_type="navigation")

                outcome = "access_differs" if (200 <= status_code < 300) else "no_difference" if status_code in (401, 403) else "unknown"

                return BrowserResponse(
                    status_code=status_code,
                    final_url=final_url,
                    redirect_url=redirect_url,
                    title=data.get("title", ""),
                    dom_text=str(data.get("dom_text", ""))[:2048],
                    element_metadata=data.get("element_metadata", {}),
                    screenshot_artifact_id=data.get("screenshot_artifact_id"),
                    headers=redacted_headers,
                    cookies={},
                    truncated=truncated or bool(data.get("truncated")),
                    duration_ms=(time.monotonic() - started) * 1000,
                    outcome=outcome,
                    detail=data.get("detail", "Browser operation completed"),
                )
        except TimeoutError as exc:
            raise BrowserExecutionError("Browser bridge execution timed out") from exc
        except urllib.error.URLError as exc:
            raise BrowserExecutionError(f"Browser bridge communication error: {exc.reason}") from exc

    def execute_observe(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._request("observe", target_ref, parameters, limits)

    def execute_navigate(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._request("navigate", target_ref, parameters, limits)

    def execute_form_input(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._request("form_input", target_ref, parameters, limits)

    def execute_click(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._request("click", target_ref, parameters, limits)

    def execute_screenshot(self, *, target_ref: str, parameters: Mapping[str, Any], limits: Mapping[str, Any]) -> BrowserResponse:
        return self._request("screenshot", target_ref, parameters, limits)


class BrowserControlledExecutor(ExperimentExecutor):
    """Routes gated experiments to the controlled Browser backend."""

    def __init__(
        self,
        *,
        config: Any,
        machine: Any = None,
        scope_guard: Any = None,
        policy: Any = None,
        conn: Any = None,
    ) -> None:
        self._config = config
        self._machine = machine
        self._scope_guard = scope_guard or getattr(config, "scope_guard", None)
        self._policy = policy or getattr(config, "policy", None)
        self._conn = conn
        resolved_policy = self._resolve_policy()
        self._interceptor = BrowserRequestInterceptor(
            scope_guard=self._scope_guard,
            policy=resolved_policy,
            session_id=self._config.session_id,
        )
        if config.transport is not None:
            self._transport = config.transport
        else:
            self._transport = MockBrowserTransport()
        if hasattr(self._transport, "set_interceptor"):
            self._transport.set_interceptor(self._interceptor)

    @property
    def real_execution_enabled(self) -> bool:
        return bool(self._config.enabled)

    @property
    def transport(self) -> BrowserTransport:
        return self._transport

    @property
    def interceptor(self) -> BrowserRequestInterceptor:
        return self._interceptor

    def check_readiness(self) -> BrowserReadinessResult:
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

    def _resolve_policy(self) -> Any:
        if self._policy is not None:
            return self._policy
        if self._conn is not None:
            try:
                from ..scope.program import ProgramStore
                store = ProgramStore(self._conn)
                row = self._conn.execute(
                    "SELECT program, policy_version FROM program_policies ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
                if row is not None:
                    pol = store.load(row["program"], row["policy_version"])
                    if pol is not None:
                        return pol
            except Exception:
                pass
        return None

    def check_destination_scope(
        self,
        url: str,
        action_type: str = "navigation",
        resource_type: str = "document",
    ) -> None:
        """Validate destination URL against ScopeGuard and policy. Fail closed if unauthorized."""
        if self._interceptor._policy is None:
            self._interceptor.set_policy(self._resolve_policy())
        self._interceptor.intercept_request(
            url,
            resource_type=resource_type,
            action_type=action_type,
        )

    def execute(self, experiment: Experiment) -> SimulatedResult:
        """Execute a gated experiment through the controlled Browser backend.

        Fails closed on:
        - execution not enabled (feature flag OFF)
        - emergency stop engaged or session not RUNNING
        - session mismatch
        - invalid target URL (forbidden scheme, credentials, control chars)
        - parameter limit violations or banned keys
        - parameter URL mismatch with target_ref
        - destination URL outside authorized scope (pre-flight & in-flight)
        - redirects (HTTP, client-side, meta refresh) outside authorized scope
        """
        if not self.real_execution_enabled:
            raise BrowserExecutorNotEnabledError(
                "Browser execution is not enabled: requires enabled=True with validated config; performs no I/O"
            )
        if self._emergency_engaged():
            raise BrowserExecutionError("execution halted: emergency stop or non-running state is engaged")
        if experiment.session_id != self._config.session_id:
            raise BrowserExecutionError(
                f"experiment session {experiment.session_id!r} does not match executor session {self._config.session_id!r}"
            )

        # Pre-flight validate target URL scheme and shape, and verify target scope
        validate_browser_url(experiment.target_ref)
        self.check_destination_scope(experiment.target_ref, action_type="navigation")

        params = dict(experiment.parameters or {})

        # Target consistency check: if parameters contains 'url', it must equal experiment.target_ref
        if "url" in params and params["url"] != experiment.target_ref:
            raise BrowserTargetMismatchError(
                f"parameter 'url' ({params['url']!r}) does not match authoritative target_ref ({experiment.target_ref!r})"
            )

        # Strict parameter boundary checks
        if len(params) > MAX_PARAM_COUNT:
            raise MalformedRequestError(
                f"parameter count ({len(params)}) exceeds limit of {MAX_PARAM_COUNT}"
            )
        for k, v in params.items():
            if not isinstance(k, str):
                raise MalformedRequestError(f"parameter key {k!r} must be a string")
            if k.lower() in BANNED_PARAMETER_KEYS:
                raise MalformedRequestError(f"arbitrary command or script parameter {k!r} is strictly rejected")
            if isinstance(v, str) and len(v) > MAX_PARAM_VALUE_LEN:
                raise MalformedRequestError(
                    f"parameter {k!r} length ({len(v)}) exceeds limit of {MAX_PARAM_VALUE_LEN}"
                )

        # Capability-specific pre-flight destination checks
        action = experiment.action_type
        if action in ("probe.parameter", "browser.form_input"):
            action_url = params.get("action_url")
            if action_url:
                full_action_url = urllib.parse.urljoin(experiment.target_ref, str(action_url))
                self.check_destination_scope(full_action_url, action_type="form")
        elif action in ("compare.resource_access", "browser.click"):
            click_dest = params.get("destination_url") or params.get("href")
            if click_dest:
                full_click_url = urllib.parse.urljoin(experiment.target_ref, str(click_dest))
                self.check_destination_scope(full_click_url, action_type="click")

        limits = {
            "timeout_s": self._config.timeout_s,
            "max_response_bytes": self._config.max_response_bytes,
            "max_dom_text_length": self._config.max_dom_text_length,
            "max_redirects": self._config.max_redirects,
            "follow_redirects": getattr(self._config, "follow_redirects", False),
        }

        # Reserved bridge context is supplied from the stored gated experiment.
        params["_nova_experiment_id"] = experiment.experiment_id
        # Capability-specific dispatch (NO generic evaluate / execute_script)
        if action in ("observe.response", "browser.observe"):
            resp = self._transport.execute_observe(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif action == "browser.navigate":
            resp = self._transport.execute_navigate(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif action in ("probe.parameter", "browser.form_input"):
            resp = self._transport.execute_form_input(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif action in ("compare.resource_access", "browser.click"):
            resp = self._transport.execute_click(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif action == "browser.screenshot":
            resp = self._transport.execute_screenshot(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        elif action == "compare.role_access":
            resp = self._transport.execute_observe(
                target_ref=experiment.target_ref, parameters=params, limits=limits
            )
        else:
            raise BrowserExecutionError(f"unsupported action {action!r} for Browser executor")

        # In-flight / post-execution scope checks on response
        # 1. Check HTTP redirect URL if reported by transport
        if resp.redirect_url:
            full_redirect_url = urllib.parse.urljoin(experiment.target_ref, resp.redirect_url)
            self.check_destination_scope(full_redirect_url, action_type="redirect")

        # 2. Check final_url (detects client-side window.location, meta refresh, or click/form navigations)
        if resp.final_url:
            parsed_final = urllib.parse.urlparse(resp.final_url)
            parsed_target = urllib.parse.urlparse(experiment.target_ref)
            # If origin or URL changed
            if (parsed_final.scheme, parsed_final.netloc, parsed_final.path) != (parsed_target.scheme, parsed_target.netloc, parsed_target.path):
                if action in ("compare.resource_access", "browser.click"):
                    post_act = "click"
                elif action in ("probe.parameter", "browser.form_input"):
                    post_act = "form"
                else:
                    post_act = "redirect"
                self.check_destination_scope(resp.final_url, action_type=post_act)

        if self._conn is not None and action == "observe.response":
            from ..research.artifact import WebArtifactStore
            from ..research.web_discovery import discover
            from ..core.redaction import redact
            artifacts = WebArtifactStore(self._conn, self._config.session_id)
            body = redact(resp.dom_text)
            artifacts.record_response(experiment, source_url=experiment.target_ref, final_url=resp.final_url,
                content_type="text/html", status=resp.status_code, size=len(body.encode()), truncated=resp.truncated, body=body)
            artifacts.record_discovery(experiment, discover(experiment.target_ref, body))
        outcome = resp.outcome or "unknown"
        detail = json.dumps({"status": resp.status_code, "url": resp.final_url, "title": resp.title,
            "dom_sha256": hashlib.sha256(resp.dom_text.encode()).hexdigest(), "truncated": resp.truncated,
            "duration_ms": round(resp.duration_ms, 2)})
        return SimulatedResult(
            experiment_id=experiment.experiment_id,
            observation_key=f"obs-browser-{experiment.experiment_id}",
            outcome=outcome,
            detail=detail,
        )
