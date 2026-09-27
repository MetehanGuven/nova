"""Read-only HTTP observation primitive (Step 10) -- Nova's first real tool.

This is NOT a security scanner and NOT a general HTTP client. It performs one
thing: a single, bounded, anonymous, read-only GET against a target the gate
pipeline has ALREADY authorised, and reports typed metadata about the response.

    ExecutionBoundary -> ExperimentRunner (seven gates) -> HttpObserverExecutor
                      -> HttpTransport.observe() -> HttpObservationResult
                      -> SimulatedResult -> Observation

Hard boundaries, enforced by construction here:

* GET only. `HttpMethod` has one member; there is no field for another verb.
* One URL: whatever the executor passes from the already-scope-checked
  experiment. There is no `request(url, method, headers, body, ...)` surface,
  so nothing can aim this anywhere the gates did not approve.
* No credentials: no Authorization header, no cookie jar, no API key -- there
  is nowhere to put one.
* No arbitrary headers: the request carries a fixed, minimal, deterministic
  set, and CR/LF anywhere in the URL is refused (header-injection guard).
* Redirects are NOT followed: a 3xx is reported as-is, so a redirect can never
  carry the observation out of the authorised scope.
* Bounded timeout and bounded response: neither can be made unlimited, and the
  body is never held in full -- only its size, whether it was truncated, the
  status, the content type, the final URL and a header COUNT are kept. No
  response body, no header values (which could carry Set-Cookie / tokens), no
  secret is ever stored.

Scope is NOT decided here (Step 10 §6): the transport trusts that the gate
pipeline already authorised the target, and adds only the redirect/CRLF/bound
guards above. It makes no scope or SSRF decision of its own.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass
from enum import Enum

from ..research.executor import ExecutorError
from .execution_backend import ExecutionBackend
from .registry import ToolCapability, ToolDefinition, ToolRegistry, default_lab_registry

# The one tool name this module is about. The registry has no `category` column,
# so the "HTTP" category the spec describes lives in the name and description;
# the enforced capability is READ_ONLY_OBSERVATION, which covers observe.response.
HTTP_OBSERVER_NAME = "http_observer"
_OBSERVE_ACTION = "observe.response"

# Hard ceilings. A caller may ask for less, never more.
_MAX_TIMEOUT_S = 30.0
_MAX_RESPONSE_BYTES = 1024 * 1024      # 1 MiB
_DEFAULT_TIMEOUT_S = 5.0
_DEFAULT_RESPONSE_BYTES = 64 * 1024    # 64 KiB


class HttpObserverError(ExecutorError):
    """The read-only observation could not be made: a bad request shape, a
    refused method, a transport failure, or a bound that could not hold.
    Carries no response body and no secret."""


class HttpMethod(str, Enum):
    """The only verb this primitive performs. Deliberately a single member: a
    read-only observer never writes, so there is no POST/PUT/DELETE to select."""
    GET = "GET"


@dataclass(frozen=True)
class ObservationLimits:
    """Typed, bounded, deterministic limits. Neither can be made unlimited:
    values are clamped to the hard ceilings and rejected if non-positive."""
    timeout_s: float = _DEFAULT_TIMEOUT_S
    max_response_bytes: int = _DEFAULT_RESPONSE_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.timeout_s, (int, float)) or self.timeout_s <= 0:
            raise HttpObserverError("timeout_s must be a positive number")
        if type(self.max_response_bytes) is not int or self.max_response_bytes <= 0:
            raise HttpObserverError("max_response_bytes must be a positive int")
        # Clamp down to the ceilings; a caller can never widen past them.
        object.__setattr__(self, "timeout_s", float(min(self.timeout_s, _MAX_TIMEOUT_S)))
        object.__setattr__(self, "max_response_bytes",
                           min(self.max_response_bytes, _MAX_RESPONSE_BYTES))


DEFAULT_LIMITS = ObservationLimits()


def _is_text(content_type: str | None) -> bool:
    """Only text/* bodies are decoded and handed to the parser. Binary content
    (images, octet-stream, pdf, ...) is never decoded or parsed."""
    if not content_type:
        return False
    return content_type.split(";")[0].strip().lower().startswith("text/")


@dataclass(frozen=True)
class HttpObservationRequest:
    """A validated intent to observe ONE url with GET. No headers, no body."""
    url: str
    method: HttpMethod = HttpMethod.GET

    def __post_init__(self) -> None:
        if self.method is not HttpMethod.GET:
            raise HttpObserverError("http_observer performs GET only")
        if not isinstance(self.url, str) or not self.url:
            raise HttpObserverError("url must be a non-empty string")
        # http/https only: file://, gopher://, ftp:// and friends are refused.
        lowered = self.url.lower()
        if not (lowered.startswith("http://") or lowered.startswith("https://")):
            raise HttpObserverError("url must be http:// or https://")
        # CR/LF (and other control chars) would enable request/header injection.
        if any(ch < " " or ch == "\x7f" for ch in self.url):
            raise HttpObserverError("url contains control characters")
        if " " in self.url:
            raise HttpObserverError("url contains whitespace")


@dataclass(frozen=True)
class HttpObservationResult:
    """What a read-only GET observed. No body, no header values, no secret.

    `body_bytes` is the number of bytes actually read (capped at the limit);
    `truncated` is True when the body exceeded the limit and was not fully read.
    `header_count` is a count only -- header VALUES are never stored, because
    they can carry Set-Cookie, tokens or other sensitive data.
    """
    status: int
    content_type: str | None
    body_bytes: int
    truncated: bool
    final_url: str
    header_count: int
    # Step 11: a BOUNDED, TEXT-ONLY decode of the (already size-capped) body,
    # captured only for text/* content types so the discovery parser has
    # something to read. None for binary content. Header values are still never
    # stored, and the byte cap still governs how much was read.
    body_text: str | None = None


class HttpTransport(abc.ABC):
    """The seam a real or a fixture transport both implement. Given a validated
    request and limits, return typed metadata -- or raise HttpObserverError."""

    @abc.abstractmethod
    def observe(self, request: HttpObservationRequest,
                limits: ObservationLimits) -> HttpObservationResult:
        ...


class FixtureHttpTransport(HttpTransport):
    """Deterministic transport for LAB and tests -- no network, ever.

    Maps an exact URL to a fixture (status, content_type, body_size). An
    unmapped URL yields the `default` fixture, or raises when there is none, so
    a test can model a connection failure explicitly. Nothing here opens a
    socket; importing it cannot reach the network.
    """

    def __init__(self, fixtures: dict[str, dict] | None = None,
                 default: dict | None = None) -> None:
        self._fixtures = dict(fixtures or {})
        self._default = default

    def observe(self, request: HttpObservationRequest,
                limits: ObservationLimits) -> HttpObservationResult:
        fixture = self._fixtures.get(request.url, self._default)
        if fixture is None:
            raise HttpObserverError("no fixture for target (simulated connection failure)")
        status = int(fixture.get("status", 200))
        content_type = fixture.get("content_type", "text/html")
        body = fixture.get("body")
        if body is not None:
            size = len(body.encode("utf-8"))
        else:
            size = int(fixture.get("body_size", 0))
        truncated = size > limits.max_response_bytes
        body_bytes = min(size, limits.max_response_bytes)
        body_text = None
        if body is not None and _is_text(content_type):
            # Bounded to the byte cap, character-wise (a safe over-approximation).
            body_text = body[:limits.max_response_bytes]
        return HttpObservationResult(
            status=status, content_type=content_type, body_bytes=body_bytes,
            truncated=truncated, final_url=request.url,
            header_count=int(fixture.get("header_count", 2)), body_text=body_text)


class LoopbackHttpTransport(HttpTransport):
    """A real, minimal GET transport over the standard library.

    It exists for genuinely local targets that the gate pipeline authorised
    (e.g. a loopback lab service). It:

    * uses `http.client` with a bounded connect/read timeout;
    * sends a fixed, minimal, deterministic header set and no credentials;
    * does NOT follow redirects -- a 3xx is returned verbatim;
    * reads at most `max_response_bytes + 1` and never keeps the body, only its
      size and a truncation flag;
    * stores no header values -- only a count.

    It resolves and connects to whatever host the (already scope-checked) URL
    names; it makes no scope decision itself. It is never pointed at a URL that
    did not come through the gates.
    """

    _USER_AGENT = "nova-http-observer/1.0"

    def observe(self, request: HttpObservationRequest,
                limits: ObservationLimits) -> HttpObservationResult:
        # Imported here, not at module load: a module that merely describes the
        # tool must not pull in the network stack just by being imported.
        import http.client
        from urllib.parse import urlsplit

        parts = urlsplit(request.url)
        if parts.scheme not in ("http", "https"):
            raise HttpObserverError("url must be http:// or https://")
        host = parts.hostname
        if not host:
            raise HttpObserverError("url has no host")
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        connection_cls = (http.client.HTTPSConnection if parts.scheme == "https"
                          else http.client.HTTPConnection)
        conn = connection_cls(host, parts.port, timeout=limits.timeout_s)
        try:
            # No credentials, no cookies, no caller-supplied headers.
            conn.request("GET", path, headers={
                "User-Agent": self._USER_AGENT, "Accept": "*/*",
                "Connection": "close"})
            response = conn.getresponse()
            # Read one byte past the cap to detect truncation without holding
            # the whole body; the bytes are counted, then discarded.
            chunk = response.read(limits.max_response_bytes + 1)
            truncated = len(chunk) > limits.max_response_bytes
            body_bytes = min(len(chunk), limits.max_response_bytes)
            headers = response.getheaders()
            content_type = response.getheader("Content-Type")
            # Decode ONLY text content; binary is never decoded or parsed. The
            # slice is already bounded by max_response_bytes above.
            body_text = None
            if _is_text(content_type):
                body_text = chunk[:limits.max_response_bytes].decode(
                    "utf-8", errors="replace")
            return HttpObservationResult(
                status=int(response.status), content_type=content_type,
                body_bytes=body_bytes, truncated=truncated, final_url=request.url,
                header_count=len(headers), body_text=body_text)
        except HttpObserverError:
            raise
        except Exception as exc:  # noqa: BLE001 - a category, never a raw trace
            raise HttpObserverError(
                f"http observation failed ({type(exc).__name__})") from None
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


# --- tool definition + registry wiring --------------------------------------

def http_observer_definition() -> ToolDefinition:
    """The registered metadata for http_observer. Read-only, LOW risk, LAB,
    no approval -- all DERIVED by the registry from the capability/action, not
    declared here (risk cannot be set by a tool)."""
    return ToolDefinition(
        name=HTTP_OBSERVER_NAME, version="1.0",
        capabilities=frozenset({ToolCapability.READ_ONLY_OBSERVATION}),
        action_types=frozenset({_OBSERVE_ACTION}),
        supported_backends=frozenset({ExecutionBackend.LAB}),
        description="Read-only HTTP GET observation (status, content type, size).")


def register_http_observer(registry: ToolRegistry) -> ToolDefinition:
    """Add http_observer to a registry. If a LAB observation tool already holds
    the observe.response slot, it is replaced, so the action resolves to exactly
    one tool and selection stays deterministic."""
    definition = http_observer_definition()
    for existing in registry.supporting(_OBSERVE_ACTION):
        if existing.tool_id != definition.tool_id:
            registry.unregister(existing.tool_id)
    return registry.register(definition)


def default_http_observer_registry() -> ToolRegistry:
    """A fresh LAB registry whose observe.response slot is http_observer.

    Same as `default_lab_registry` for the comparison/probe actions; the
    read-only observation tool is http_observer instead of the deterministic
    lab.observer. Returns a NEW registry every call -- no shared mutable state.
    """
    registry = default_lab_registry()
    register_http_observer(registry)
    return registry
