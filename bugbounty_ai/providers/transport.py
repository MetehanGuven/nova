"""HTTP transport abstraction (spec 2e/9,15).

Adapters talk to a transport, never to urllib/sockets directly, so tests inject a
FakeTransport and no real network call is ever a mandatory part of a test. The
real transport uses only the standard library (urllib) -- no new dependency.
"""
from __future__ import annotations

import abc
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .errors import MalformedResponse, ProviderTimeout, ProviderUnavailable


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: dict


class HttpTransport(abc.ABC):
    @abc.abstractmethod
    def post_json(
        self,
        url: str,
        payload: Mapping[str, Any],
        headers: Mapping[str, str] | None = None,
        timeout_s: float = 30.0,
    ) -> HttpResponse:
        ...

    def get_json(self, url, headers=None, timeout_s=5.0) -> HttpResponse:
        raise ProviderUnavailable("transport does not support GET")


class UrllibTransport(HttpTransport):
    """Real transport built on stdlib urllib. Not exercised by the test suite."""

    def post_json(self, url, payload, headers=None, timeout_s=30.0) -> HttpResponse:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read().decode("utf-8")
                try:
                    body = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise MalformedResponse("non-JSON response body") from exc
                return HttpResponse(status=resp.status, body=body)
        except TimeoutError as exc:  # socket timeout
            raise ProviderTimeout("request timed out") from exc
        except urllib.error.URLError as exc:
            # Connection refused / DNS / not running -> unavailable.
            raise ProviderUnavailable("transport error") from exc

    def get_json(self, url, headers=None, timeout_s=5.0) -> HttpResponse:
        req = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = resp.read(1048577)
                if len(raw) > 1048576:
                    raise MalformedResponse("health response exceeds size limit")
                try:
                    body = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise MalformedResponse("non-JSON health response") from exc
                return HttpResponse(status=resp.status, body=body)
        except TimeoutError as exc:
            raise ProviderTimeout("request timed out") from exc
        except urllib.error.URLError as exc:
            raise ProviderUnavailable("transport error") from exc


class FakeTransport(HttpTransport):
    """Deterministic transport for tests. Returns canned responses or raises.

    `handler(url, payload, headers)` returns an HttpResponse or raises a provider
    error. No real network access.
    """

    def __init__(self, handler: Callable[[str, Mapping[str, Any], Mapping[str, str]], HttpResponse]) -> None:
        self._handler = handler
        self.calls: list[dict] = []

    def post_json(self, url, payload, headers=None, timeout_s=30.0) -> HttpResponse:
        # Record what was sent so tests can assert on egress (redaction etc.).
        self.calls.append({"url": url, "payload": dict(payload), "headers": dict(headers or {})})
        return self._handler(url, payload, headers or {})

    def get_json(self, url, headers=None, timeout_s=5.0) -> HttpResponse:
        self.calls.append({"url": url, "method": "GET", "payload": {}, "headers": dict(headers or {})})
        return self._handler(url, {}, headers or {})
