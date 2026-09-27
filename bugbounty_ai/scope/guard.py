"""Deterministic ScopeGuard (spec section 36; Phase 3a).

Answers one question deterministically and without any LLM: may this target be
touched under this program's scope? Verdicts are ALLOWED / DENIED /
REQUIRE_HUMAN. Ambiguity is NEVER resolved to ALLOWED: if a relevant signal is
missing (an IP/CIDR rule that needs resolution we don't have, an unresolved
redirect), the verdict is REQUIRE_HUMAN.

Rules:
  * Exclusions (out-of-scope rules) always win over inclusions.
  * A target is in-scope only if it matches an in-scope inclusion rule AND
    satisfies any protocol/port constraints AND matches no exclusion.
  * Safe harbor never widens scope.
  * Target-controlled content is DATA: the guard only accepts a structured
    Target, never free text, so a path/host string can never act as an
    instruction that changes policy (spec sections 39,40).

No real network call is made. DNS/redirect resolution is an injectable Resolver;
tests use a StaticResolver. A real networked resolver is intentionally NOT part
of this phase.
"""
from __future__ import annotations

import abc
import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse

from ..core.actors import Actor
from ..core.redaction import redact
from .program import ProgramPolicy, ScopeRule, ScopeRuleKind


class ScopeVerdict(str, Enum):
    ALLOWED = "ALLOWED"
    DENIED = "DENIED"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int | None = None
    path: str = "/"
    ip: str | None = None                 # known IP, if any (no lookup performed)
    final_destination: "Target | None" = None   # e.g. resolved redirect target
    redirect_unresolved: bool = False     # caller couldn't follow a redirect

    @classmethod
    def from_url(cls, url: str, ip: str | None = None) -> "Target":
        p = urlparse(url)
        host = (p.hostname or "").lower().rstrip(".")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        try:
            host = host.encode("idna").decode("ascii")
        except Exception:
            pass
        return cls(
            scheme=(p.scheme or "").lower(),
            host=host,
            port=p.port,
            path=p.path or "/",
            ip=ip,
        )


@dataclass(frozen=True)
class ScopeDecision:
    verdict: ScopeVerdict
    program: str
    scope_version: str
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def allowed(self) -> bool:
        return self.verdict is ScopeVerdict.ALLOWED


class Resolver(abc.ABC):
    @abc.abstractmethod
    def resolve(self, host: str) -> list[str] | None:
        """Return known IPs for host, or None if unknown. Never hits the network
        in this phase; implementations are static/injected."""


class StaticResolver(Resolver):
    def __init__(self, mapping: dict[str, list[str]] | None = None) -> None:
        self._map = mapping or {}

    def resolve(self, host: str) -> list[str] | None:
        return self._map.get(host)


# --- matching helpers (pure) -------------------------------------------------

def _host_matches_domain(host: str, value: str) -> bool:
    host = host.lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    value = value.lower().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        host = host.encode("idna").decode("ascii")
    except Exception:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except Exception:
        pass

    if value.startswith("*."):
        return host.endswith(value[1:]) and host != value[2:]
    return host == value


def _ip_matches(ip: str, rule: ScopeRule) -> bool:
    try:
        clean_ip = ip.strip()
        if clean_ip.startswith("[") and clean_ip.endswith("]"):
            clean_ip = clean_ip[1:-1]
        addr = ipaddress.ip_address(clean_ip)
        rule_val = rule.value.strip()
        if rule_val.startswith("[") and rule_val.endswith("]"):
            rule_val = rule_val[1:-1]
        if rule.kind is ScopeRuleKind.IP:
            return addr == ipaddress.ip_address(rule_val)
        if rule.kind is ScopeRuleKind.CIDR:
            return addr in ipaddress.ip_network(rule_val, strict=False)
    except ValueError:
        return False
    return False


def _candidate_ips(target: Target, resolver: Resolver | None) -> tuple[list[str], bool]:
    """Return (ips, unknown). If the target IP is known, use it. Otherwise try
    the resolver. unknown=True means we could not obtain an IP."""
    if target.ip:
        return [target.ip], False
    if resolver is not None:
        resolved = resolver.resolve(target.host)
        if resolved:
            return list(resolved), False
    return [], True


class ScopeGuard:
    def __init__(self, resolver: Resolver | None = None, audit=None) -> None:
        self._resolver = resolver
        self._audit = audit

    def check(self, target: Target, policy: ProgramPolicy, session_id: str | None = None) -> ScopeDecision:
        decision = self._evaluate(target, policy)
        if self._audit is not None:
            # Record a redacted summary; a path could carry a token, so redact.
            self._audit.record(
                Actor.SYSTEM, "scope.decision", session_id,
                redact({
                    "program": policy.program, "scope_version": policy.scope_version,
                    "verdict": decision.verdict.value,
                    "target": {"scheme": target.scheme, "host": target.host,
                               "port": target.port, "path": target.path},
                    "reasons": list(decision.reasons),
                }),
            )
        return decision

    # --- core evaluation ----------------------------------------------------

    def _evaluate(self, target: Target, policy: ProgramPolicy) -> ScopeDecision:
        reasons: list[str] = []

        def decide(verdict: ScopeVerdict) -> ScopeDecision:
            return ScopeDecision(verdict, policy.program, policy.scope_version, tuple(reasons))

        # Evaluate the final destination first; the most restrictive wins.
        if target.final_destination is not None:
            fd = self._evaluate(target.final_destination, policy)
            if fd.verdict is ScopeVerdict.DENIED:
                reasons.append("final_destination_denied")
                return decide(ScopeVerdict.DENIED)
            if fd.verdict is ScopeVerdict.REQUIRE_HUMAN:
                reasons.append("final_destination_ambiguous")
                return decide(ScopeVerdict.REQUIRE_HUMAN)

        if target.redirect_unresolved:
            reasons.append("redirect_unresolved")
            return decide(ScopeVerdict.REQUIRE_HUMAN)

        incl = [r for r in policy.rules if r.in_scope]
        excl = [r for r in policy.rules if not r.in_scope]

        # (1) Exclusions win. If an exclusion matches -> DENIED. If an exclusion
        # *might* match but we can't tell (unknown IP) -> REQUIRE_HUMAN.
        ex_match, ex_unknown = self._match_any(target, excl)
        if ex_match:
            reasons.append("exclusion_match")
            return decide(ScopeVerdict.DENIED)
        if ex_unknown:
            reasons.append("exclusion_undecidable_ip")
            return decide(ScopeVerdict.REQUIRE_HUMAN)

        # (2) Protocol / port constraints (only if such in-scope rules exist).
        proto_rules = [r for r in incl if r.kind is ScopeRuleKind.PROTOCOL]
        if proto_rules and target.scheme not in {r.value.lower() for r in proto_rules}:
            reasons.append("protocol_not_allowed")
            return decide(ScopeVerdict.DENIED)
        port_rules = [r for r in incl if r.kind is ScopeRuleKind.PORT]
        if port_rules:
            allowed_ports = {int(r.value) for r in port_rules}
            if target.port is None or target.port not in allowed_ports:
                reasons.append("port_not_allowed")
                return decide(ScopeVerdict.DENIED)

        # (3) Inclusion. host-level (DOMAIN/IP/CIDR) OR url-prefix.
        host_incl = [r for r in incl if r.kind in
                     (ScopeRuleKind.DOMAIN, ScopeRuleKind.IP, ScopeRuleKind.CIDR)]
        matched, unknown = self._match_any(target, host_incl)
        url_incl = [r for r in incl if r.kind is ScopeRuleKind.URL_PREFIX]
        url_matched = any(self._url_prefix_matches(target, r.value) for r in url_incl)

        if matched or url_matched:
            reasons.append("in_scope_match")
            return decide(ScopeVerdict.ALLOWED)
        if unknown:
            reasons.append("inclusion_undecidable_ip")
            return decide(ScopeVerdict.REQUIRE_HUMAN)

        # (4) Nothing matched, nothing ambiguous -> definitively out of scope.
        reasons.append("no_in_scope_match")
        return decide(ScopeVerdict.DENIED)

    # --- rule matching ------------------------------------------------------

    def _match_any(self, target: Target, rules: list[ScopeRule]) -> tuple[bool, bool]:
        """Return (matched, unknown) for host/ip/cidr/domain/url rules."""
        unknown = False
        needs_ip_rules = [r for r in rules if r.kind in (ScopeRuleKind.IP, ScopeRuleKind.CIDR)]
        ips, ip_unknown = ([], False)
        if needs_ip_rules:
            ips, ip_unknown = _candidate_ips(target, self._resolver)

        for r in rules:
            if r.kind is ScopeRuleKind.DOMAIN:
                if _host_matches_domain(target.host, r.value):
                    return True, unknown
            elif r.kind in (ScopeRuleKind.IP, ScopeRuleKind.CIDR):
                if ips:
                    if any(_ip_matches(ip, r) for ip in ips):
                        return True, unknown
                elif ip_unknown:
                    unknown = True
            elif r.kind is ScopeRuleKind.URL_PREFIX:
                if self._url_prefix_matches(target, r.value):
                    return True, unknown
        return False, unknown

    @staticmethod
    def _url_prefix_matches(target: Target, prefix: str) -> bool:
        port = f":{target.port}" if target.port else ""
        candidate = f"{target.scheme}://{target.host}{port}{target.path}"
        if prefix.endswith("/"):
            return candidate.startswith(prefix)
        if candidate == prefix:
            return True
        if candidate.startswith(prefix):
            remainder = candidate[len(prefix):]
            return remainder.startswith(("/", "?", "#"))
        return False
