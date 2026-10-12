"""Controlled Program Rules Acquisition & SSRF Guard (Step 33).

This module provides bounded, deterministic acquisition of bug bounty program rules
from external URLs or local text snapshots. It enforces strict SSRF protections:
- Scheme validation (HTTP/HTTPS only)
- Credential prohibition in URLs
- Destination IP range blocking (RFC 1918 private IPs, loopback, link-local, cloud metadata)
- Internal bridge port blocking (CDP 9222, internal service 1337, etc.)
- Pre-request destination check on every redirect hop
- Resource bounds: response size limit (default 1 MiB, hard ceiling 2 MiB),
  timeout limit (default 5.0s, hard ceiling 10.0s), and redirect count limit (default 3, hard ceiling 5).
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from ..core.actors import utc_now_iso


class AcquisitionStatus(str, Enum):
    SUCCESS = "SUCCESS"
    DYNAMIC_CONTENT_REQUIRED = "DYNAMIC_CONTENT_REQUIRED"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    PARSING_FAILED = "PARSING_FAILED"
    SSRF_BLOCKED = "SSRF_BLOCKED"
    REDIRECT_LIMIT_EXCEEDED = "REDIRECT_LIMIT_EXCEEDED"


def is_javascript_shell(text, content_type):
    """Diagnose a JS-only document, not absence of program scope.

    Only a short visible shell is classified. A substantive rules document
    containing a JavaScript notice is still read normally. This never executes
    scripts or turns a rendered page into testing authority.
    """
    if 'html' not in content_type.lower():
        return False
    from html.parser import HTMLParser
    import re
    class Visible(HTMLParser):
        def __init__(self):
            super().__init__(); self.hidden=0; self.parts=[]
        def handle_starttag(self, tag, attrs):
            if tag in ('script', 'style', 'head'): self.hidden += 1
        def handle_endtag(self, tag):
            if tag in ('script', 'style', 'head'): self.hidden=max(0,self.hidden-1)
        def handle_data(self, data):
            if not self.hidden: self.parts.append(data)
    parser=Visible(); parser.feed(text)
    visible=' '.join(' '.join(parser.parts).split())
    return len(visible)<600 and bool(re.search(
        r'(?:enable|requires?|disabled|turn on).{0,60}javascript|javascript.{0,60}(?:disabled|required|enable)',
        visible, re.I))


@dataclass(frozen=True)
class AcquisitionResult:
    status: AcquisitionStatus
    source_url: str
    final_url: str
    raw_content: str | None
    content_hash: str
    content_type: str
    fetched_at: str
    error_message: str | None = None
    redirect_history: tuple[str, ...] = field(default_factory=tuple)
    document_metadata: dict | None = None


class SSRFGuard:
    """Deterministic destination validator blocking internal and sensitive destinations."""

    BLOCKED_PORTS = {9222, 1337}
    BLOCKED_NETWORKS = (
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("224.0.0.0/4"),  # Multicast
        ipaddress.ip_network("240.0.0.0/4"),  # Reserved
        ipaddress.ip_network("255.255.255.255/32"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),      # Unique local
        ipaddress.ip_network("fe80::/10"),     # Link-local unicast
    )
    METADATA_HOSTS = {
        "metadata.google.internal",
        "169.254.169.254",
        "metadata.internal",
        "instance-data",
    }

    def __init__(
        self,
        allow_local_test: bool = False,
        blocked_ports: set[int] | None = None,
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.allow_local_test = allow_local_test
        self.blocked_ports = blocked_ports if blocked_ports is not None else set(self.BLOCKED_PORTS)
        self.resolver = resolver

    def validate_url(self, url: str) -> tuple[bool, str | None]:
        """Validate a target URL before connection.

        Returns (is_valid, error_reason).
        """
        try:
            parsed = urllib.parse.urlparse(url)
        except Exception as exc:
            return False, f"Malformed URL: {exc}"

        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return False, f"Prohibited scheme: {scheme or 'missing'}"

        if parsed.username or parsed.password:
            return False, "Embedded credentials prohibited in target URL"

        host = parsed.hostname
        if not host:
            return False, "Missing hostname in target URL"

        port = parsed.port or (443 if scheme == "https" else 80)
        if port in self.blocked_ports:
            return False, f"Prohibited internal port: {port}"

        host_lower = host.lower().strip(".")
        if host_lower in self.METADATA_HOSTS:
            return False, f"Cloud metadata destination blocked: {host}"

        # Direct IP validation
        try:
            ip = ipaddress.ip_address(host_lower)
            if self._is_blocked_ip(ip):
                return False, f"Prohibited IP destination: {ip}"
            return True, None
        except ValueError:
            pass

        # Hostname resolution
        if host_lower == "localhost" and not self.allow_local_test:
            return False, "Localhost destination blocked by SSRF policy"

        ips: list[str] = []
        if self.resolver is not None:
            resolved = self.resolver(host_lower)
            if resolved is None:
                return False, f"DNS resolution yielded no addresses for {host}"
            ips = list(resolved)
        else:
            try:
                addr_info = socket.getaddrinfo(host_lower, port, proto=socket.IPPROTO_TCP)
                ips = [ai[4][0] for ai in addr_info]
            except socket.gaierror as exc:
                return False, f"DNS resolution failed: {exc}"

        if not ips:
            return False, f"DNS resolution returned empty address set for {host}"

        for ip_str in ips:
            try:
                ip = ipaddress.ip_address(ip_str)
                if self._is_blocked_ip(ip):
                    return False, f"Resolved IP destination blocked by SSRF policy: {ip}"
            except ValueError:
                return False, f"Invalid resolved IP: {ip_str}"

        return True, None

    def _is_blocked_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if self.allow_local_test and (ip.is_loopback or str(ip) in ("127.0.0.1", "::1")):
            return False
        if ip.is_loopback:
            return True
        for net in self.BLOCKED_NETWORKS:
            if ip in net:
                return True
        return False


class SSRFConnectTimeError(OSError):
    """Raised when the connected socket peer IP violates SSRF policy."""


class _SSRFCheckingHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        self._ssrf_guard: SSRFGuard | None = kwargs.pop("ssrf_guard", None)
        super().__init__(*args, **kwargs)

    def _validate_peer_sock(self) -> None:
        if self._ssrf_guard is not None and self.sock is not None:
            peer = self.sock.getpeername()
            peer_ip_str = peer[0]
            if peer_ip_str.startswith("[") and peer_ip_str.endswith("]"):
                peer_ip_str = peer_ip_str[1:-1]
            try:
                ip_obj = ipaddress.ip_address(peer_ip_str)
                if self._ssrf_guard._is_blocked_ip(ip_obj):
                    self.sock.close()
                    raise SSRFConnectTimeError(
                        f"Connect-time peer IP {peer_ip_str} blocked by SSRF policy (DNS rebinding detected)"
                    )
            except ValueError as exc:
                self.sock.close()
                raise SSRFConnectTimeError(f"Invalid connect-time peer IP: {exc}")

    def connect(self) -> None:
        super().connect()
        self._validate_peer_sock()


class _SSRFCheckingHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        self._ssrf_guard: SSRFGuard | None = kwargs.pop("ssrf_guard", None)
        super().__init__(*args, **kwargs)

    def _validate_peer_sock(self) -> None:
        if self._ssrf_guard is not None and self.sock is not None:
            peer = self.sock.getpeername()
            peer_ip_str = peer[0]
            if peer_ip_str.startswith("[") and peer_ip_str.endswith("]"):
                peer_ip_str = peer_ip_str[1:-1]
            try:
                ip_obj = ipaddress.ip_address(peer_ip_str)
                if self._ssrf_guard._is_blocked_ip(ip_obj):
                    self.sock.close()
                    raise SSRFConnectTimeError(
                        f"Connect-time peer IP {peer_ip_str} blocked by SSRF policy (DNS rebinding detected)"
                    )
            except ValueError as exc:
                self.sock.close()
                raise SSRFConnectTimeError(f"Invalid connect-time peer IP: {exc}")

    def connect(self) -> None:
        super().connect()
        self._validate_peer_sock()


class _SSRFHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, guard: SSRFGuard):
        super().__init__()
        self.guard = guard

    def http_open(self, req):
        return self.do_open(
            lambda host, **kwargs: _SSRFCheckingHTTPConnection(host, ssrf_guard=self.guard, **kwargs),
            req,
        )


class _SSRFHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, guard: SSRFGuard):
        super().__init__()
        self.guard = guard

    def https_open(self, req):
        return self.do_open(
            lambda host, **kwargs: _SSRFCheckingHTTPSConnection(host, ssrf_guard=self.guard, **kwargs),
            req,
        )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not automatically follow redirects; we validate every hop explicitly.
        return None


class RulesAcquisitionClient:
    """Safe, bounded HTTP client for acquiring program policies."""

    DEFAULT_MAX_BYTES = 1024 * 1024       # 1 MiB
    HARD_CEILING_BYTES = 2 * 1024 * 1024   # 2 MiB
    DEFAULT_TIMEOUT_S = 5.0
    HARD_CEILING_TIMEOUT_S = 10.0
    DEFAULT_MAX_REDIRECTS = 3
    HARD_CEILING_REDIRECTS = 5

    def __init__(self, ssrf_guard: SSRFGuard | None = None) -> None:
        self.guard = ssrf_guard or SSRFGuard()
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler,
            _SSRFHTTPHandler(self.guard),
            _SSRFHTTPSHandler(self.guard),
        )

    def load_snapshot(
        self,
        content: str,
        source_url: str = "direct_snapshot",
        content_type: str = "text/html; charset=utf-8",
    ) -> AcquisitionResult:
        """Ingest a directly provided program rules snapshot without network activity."""
        now = utc_now_iso()
        content_bytes = content.encode("utf-8")
        chash = hashlib.sha256(content_bytes).hexdigest()
        return AcquisitionResult(
            status=AcquisitionStatus.SUCCESS,
            source_url=source_url,
            final_url=source_url,
            raw_content=content,
            content_hash=chash,
            content_type=content_type,
            fetched_at=now,
            error_message=None,
            redirect_history=(),
        )

    def fetch_rules(
        self,
        url: str,
        max_bytes: int | None = None,
        timeout_s: float | None = None,
        max_redirects: int | None = None,
    ) -> AcquisitionResult:
        """Acquire program rules text with strict bounded streaming and redirect validation."""
        now = utc_now_iso()
        effective_max_bytes = min(
            max_bytes if max_bytes is not None else self.DEFAULT_MAX_BYTES,
            self.HARD_CEILING_BYTES,
        )
        effective_timeout = min(
            timeout_s if timeout_s is not None else self.DEFAULT_TIMEOUT_S,
            self.HARD_CEILING_TIMEOUT_S,
        )
        effective_max_redirects = min(
            max_redirects if max_redirects is not None else self.DEFAULT_MAX_REDIRECTS,
            self.HARD_CEILING_REDIRECTS,
        )

        from .platform_documents import match_hackerone, acquire_hackerone
        if match_hackerone(url):
            return acquire_hackerone(self, url, max_bytes=effective_max_bytes, timeout_s=effective_timeout)

        current_url = url
        redirect_history: list[str] = []

        while True:
            # 1. SSRF check before connection
            is_valid, reason = self.guard.validate_url(current_url)
            if not is_valid:
                return AcquisitionResult(
                    status=AcquisitionStatus.SSRF_BLOCKED,
                    source_url=url,
                    final_url=current_url,
                    raw_content=None,
                    content_hash="",
                    content_type="",
                    fetched_at=now,
                    error_message=reason,
                    redirect_history=tuple(redirect_history),
                )

            req = urllib.request.Request(
                current_url,
                headers={
                    "User-Agent": "Nova-Rules-Observer/1.0 (Automated Policy Ingestion; Read-Only)",
                    "Accept": "text/html,text/plain,application/json;q=0.9,*/*;q=0.8",
                },
                method="GET",
            )

            try:
                with self._opener.open(req, timeout=effective_timeout) as resp:
                    code = resp.status if hasattr(resp, "status") else resp.code
                    content_type = resp.headers.get("Content-Type", "text/html")

                    # Read bounded content
                    chunks: list[bytes] = []
                    total_bytes = 0
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > effective_max_bytes:
                            return AcquisitionResult(
                                status=AcquisitionStatus.PARSING_FAILED,
                                source_url=url,
                                final_url=current_url,
                                raw_content=None,
                                content_hash="",
                                content_type=content_type,
                                fetched_at=now,
                                error_message=f"Response exceeded maximum allowed size of {effective_max_bytes} bytes",
                                redirect_history=tuple(redirect_history),
                            )
                        chunks.append(chunk)

                    raw_bytes = b"".join(chunks)
                    chash = hashlib.sha256(raw_bytes).hexdigest()

                    charset = resp.headers.get_content_charset() or "utf-8"
                    try:
                        raw_text = raw_bytes.decode(charset, errors="replace")
                    except Exception:
                        raw_text = raw_bytes.decode("utf-8", errors="replace")

                    return AcquisitionResult(
                        status=AcquisitionStatus.DYNAMIC_CONTENT_REQUIRED if is_javascript_shell(raw_text, content_type) else AcquisitionStatus.SUCCESS,
                        source_url=url,
                        final_url=current_url,
                        raw_content=raw_text,
                        content_hash=chash,
                        content_type=content_type,
                        fetched_at=now,
                        error_message=None,
                        redirect_history=tuple(redirect_history),
                    )

            except urllib.error.HTTPError as exc:
                # Handle redirects (301, 302, 303, 307, 308)
                if exc.code in (301, 302, 303, 307, 308):
                    location = exc.headers.get("Location")
                    if not location:
                        return AcquisitionResult(
                            status=AcquisitionStatus.SOURCE_UNAVAILABLE,
                            source_url=url,
                            final_url=current_url,
                            raw_content=None,
                            content_hash="",
                            content_type="",
                            fetched_at=now,
                            error_message=f"HTTP {exc.code} redirect missing Location header",
                            redirect_history=tuple(redirect_history),
                        )

                    redirect_history.append(current_url)
                    if len(redirect_history) > effective_max_redirects:
                        return AcquisitionResult(
                            status=AcquisitionStatus.REDIRECT_LIMIT_EXCEEDED,
                            source_url=url,
                            final_url=current_url,
                            raw_content=None,
                            content_hash="",
                            content_type="",
                            fetched_at=now,
                            error_message=f"Redirect limit exceeded ({effective_max_redirects})",
                            redirect_history=tuple(redirect_history),
                        )

                    current_url = urllib.parse.urljoin(current_url, location)
                    continue

                if exc.code in (401, 403):
                    return AcquisitionResult(
                        status=AcquisitionStatus.AUTHENTICATION_REQUIRED,
                        source_url=url,
                        final_url=current_url,
                        raw_content=None,
                        content_hash="",
                        content_type="",
                        fetched_at=now,
                        error_message=f"HTTP {exc.code} Authentication Required",
                        redirect_history=tuple(redirect_history),
                    )

                return AcquisitionResult(
                    status=AcquisitionStatus.SOURCE_UNAVAILABLE,
                    source_url=url,
                    final_url=current_url,
                    raw_content=None,
                    content_hash="",
                    content_type="",
                    fetched_at=now,
                    error_message=f"HTTP Error {exc.code}: {exc.reason}",
                    redirect_history=tuple(redirect_history),
                )

            except SSRFConnectTimeError as exc:
                return AcquisitionResult(
                    status=AcquisitionStatus.SSRF_BLOCKED,
                    source_url=url,
                    final_url=current_url,
                    raw_content=None,
                    content_hash="",
                    content_type="",
                    fetched_at=now,
                    error_message=str(exc),
                    redirect_history=tuple(redirect_history),
                )

            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, SSRFConnectTimeError):
                    return AcquisitionResult(
                        status=AcquisitionStatus.SSRF_BLOCKED,
                        source_url=url,
                        final_url=current_url,
                        raw_content=None,
                        content_hash="",
                        content_type="",
                        fetched_at=now,
                        error_message=str(exc.reason),
                        redirect_history=tuple(redirect_history),
                    )
                return AcquisitionResult(
                    status=AcquisitionStatus.SOURCE_UNAVAILABLE,
                    source_url=url,
                    final_url=current_url,
                    raw_content=None,
                    content_hash="",
                    content_type="",
                    fetched_at=now,
                    error_message=str(exc),
                    redirect_history=tuple(redirect_history),
                )
