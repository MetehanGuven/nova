"""Strict Immutable Request Envelope and Typed Outcomes for Burp Integration (Step 35A-R).

Enforces:
- Canonical JSON serialization with SHA-256 contract_hash binding.
- Double-validation: Host binds canonical contract hash, Guest client verifies before socket.
- Expiration check and replay defense.
- Fixed action (observe.response) and method (GET) for initial acceptance.
- Rejection of dangerous headers, smuggling ambiguity, and loopback escapes.
- Typed outcome taxonomy.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping
from urllib.parse import urlsplit
import uuid

try:
    from .contracts import MalformedRequestError, MAX_OUTPUT_BYTES
except (ImportError, ValueError):
    class MalformedRequestError(ValueError):  # type: ignore
        pass
    MAX_OUTPUT_BYTES = 1048576

_GROUP_NS = uuid.UUID("e3f2d1c0-b5a4-4968-9876-543210fedcba")
BANNED_PROBE_PARAM_KEYS = frozenset({
    "cmd", "exec", "shell", "eval", "system", "argv", "popen", "spawn",
})
_PROBE_PARAM_REGEX = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


class BurpExecutionOutcome(str, Enum):
    """Authoritative typed outcomes for Burp Suite proxy execution."""
    READINESS_BLOCKED = "READINESS_BLOCKED"
    PROXY_IDENTITY_MISMATCH = "PROXY_IDENTITY_MISMATCH"
    PROXY_UNAVAILABLE = "PROXY_UNAVAILABLE"
    CONTRACT_MISMATCH = "CONTRACT_MISMATCH"
    CONTRACT_EXPIRED = "CONTRACT_EXPIRED"
    REPLAY_REJECTED = "REPLAY_REJECTED"
    TRANSPORT_FAILED = "TRANSPORT_FAILED"
    RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
    TIMEOUT = "TIMEOUT"
    REDIRECT_NOT_FOLLOWED = "REDIRECT_NOT_FOLLOWED"
    EXECUTED = "EXECUTED"
    INTERRUPTED = "INTERRUPTED"


# Headers that callers must NOT supply arbitrarily (client derives Host, forbids auth/proxy headers)
FORBIDDEN_OUTBOUND_HEADERS = frozenset({
    "host",
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "connection",
    "transfer-encoding",
    "content-length",
    "forwarded",
    "x-forwarded-for",
    "x-real-ip",
})

# Allowed safe outbound headers for observe.response and multi-leg actions
ALLOWED_OUTBOUND_HEADERS = frozenset({
    "accept",
    "accept-language",
    "accept-encoding",
    "user-agent",
    "x-nova-request-id",
})

# Characters forbidden in header names/values to block CRLF injection / smuggling
_DANGEROUS_HEADER_CHARS = re.compile(r"[\r\n\x00]")


def make_action_group_id(
    session_id: str,
    experiment_id: str,
    idempotency_key: str,
    compiled_policy_hash: str,
    action_type: str,
) -> str:
    """Generate deterministic UUIDv5 action group ID."""
    seed = f"{session_id}|{experiment_id}|{idempotency_key}|{compiled_policy_hash}|{action_type}"
    return f"grp-{uuid.uuid5(_GROUP_NS, seed).hex[:16]}"


@dataclass(frozen=True)
class MultiLegExecutionPlan:
    """An immutable precommitted execution plan for multi-leg operations (Step 35B)."""
    action_group_id: str
    session_id: str
    experiment_id: str
    idempotency_key: str
    compiled_policy_hash: str
    action_type: str
    leg1_url: str
    leg2_url: str = ""
    probe_param_name: str = ""
    probe_param_marker: str = ""
    expected_requests: int = 1
    timeout_s: float = 10.0
    max_response_bytes: int = 1048576
    leg1_request_id: str = ""
    leg2_request_id: str = ""
    leg1_contract_hash: str = ""
    leg2_contract_hash: str = ""
    expires_at: str = ""
    group_contract_hash: str = ""

    def canonical_dict(self, include_hash: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "action_group_id": self.action_group_id,
            "action_type": self.action_type,
            "compiled_policy_hash": self.compiled_policy_hash,
            "expected_requests": int(self.expected_requests),
            "experiment_id": self.experiment_id,
            "expires_at": self.expires_at,
            "idempotency_key": self.idempotency_key,
            "leg1_contract_hash": self.leg1_contract_hash,
            "leg1_request_id": self.leg1_request_id,
            "leg1_url": self.leg1_url,
            "leg2_contract_hash": self.leg2_contract_hash,
            "leg2_request_id": self.leg2_request_id,
            "leg2_url": self.leg2_url,
            "max_response_bytes": int(self.max_response_bytes),
            "probe_param_marker": self.probe_param_marker,
            "probe_param_name": self.probe_param_name,
            "session_id": self.session_id,
            "timeout_s": float(self.timeout_s),
        }
        if include_hash:
            d["group_contract_hash"] = self.group_contract_hash
        return d

    def to_canonical_json(self, include_hash: bool = False) -> str:
        return json.dumps(self.canonical_dict(include_hash=include_hash), sort_keys=True, separators=(",", ":"))

    def compute_group_contract_hash(self) -> str:
        canonical_bytes = self.to_canonical_json(include_hash=False).encode("utf-8")
        return hashlib.sha256(canonical_bytes).hexdigest()

    def with_computed_hash(self) -> MultiLegExecutionPlan:
        gh = self.compute_group_contract_hash()
        return MultiLegExecutionPlan(
            action_group_id=self.action_group_id,
            session_id=self.session_id,
            experiment_id=self.experiment_id,
            idempotency_key=self.idempotency_key,
            compiled_policy_hash=self.compiled_policy_hash,
            action_type=self.action_type,
            leg1_url=self.leg1_url,
            leg2_url=self.leg2_url,
            probe_param_name=self.probe_param_name,
            probe_param_marker=self.probe_param_marker,
            expected_requests=self.expected_requests,
            timeout_s=self.timeout_s,
            max_response_bytes=self.max_response_bytes,
            leg1_request_id=self.leg1_request_id,
            leg2_request_id=self.leg2_request_id,
            leg1_contract_hash=self.leg1_contract_hash,
            leg2_contract_hash=self.leg2_contract_hash,
            expires_at=self.expires_at,
            group_contract_hash=gh,
        )


@dataclass(frozen=True)
class BurpRequestEnvelope:
    """An immutable, cryptographically bound execution envelope for Burp proxy requests."""
    request_id: str
    session_id: str
    experiment_id: str
    tool_id: str
    action_type: str
    method: str
    target_url: str
    policy_hash: str
    clearance_id: str
    issued_at: str
    expires_at: str
    max_response_bytes: int = 1048576  # 1 MiB default ceiling
    timeout_s: float = 10.0
    headers: Mapping[str, str] = field(default_factory=dict)
    action_group_id: str = ""
    group_contract_hash: str = ""
    leg_number: int = 1
    total_legs: int = 1
    probe_param_name: str = ""
    probe_param_marker: str = ""
    contract_hash: str = ""

    def canonical_dict(self, include_hash: bool = False) -> dict[str, Any]:
        """Produce deterministic dictionary for canonical serialization."""
        d: dict[str, Any] = {
            "action_type": self.action_type,
            "clearance_id": self.clearance_id,
            "experiment_id": self.experiment_id,
            "expires_at": self.expires_at,
            "headers": dict(sorted(self.headers.items())),
            "issued_at": self.issued_at,
            "max_response_bytes": self.max_response_bytes,
            "method": self.method,
            "policy_hash": self.policy_hash,
            "request_id": self.request_id,
            "session_id": self.session_id,
            "target_url": self.target_url,
            "timeout_s": float(self.timeout_s),
            "tool_id": self.tool_id,
        }
        if self.action_group_id:
            d["action_group_id"] = self.action_group_id
            d["leg_number"] = int(self.leg_number)
            d["probe_param_marker"] = self.probe_param_marker
            d["probe_param_name"] = self.probe_param_name
            d["total_legs"] = int(self.total_legs)
        if include_hash:
            d["contract_hash"] = self.contract_hash
        return d

    def to_canonical_json(self, include_hash: bool = False) -> str:
        """Produce canonical JSON string: sorted keys, compact separators."""
        return json.dumps(self.canonical_dict(include_hash=include_hash), sort_keys=True, separators=(",", ":"))

    def compute_contract_hash(self) -> str:
        """Compute SHA-256 over all security-relevant fields."""
        canonical_bytes = self.to_canonical_json(include_hash=False).encode("utf-8")
        return hashlib.sha256(canonical_bytes).hexdigest()

    def with_computed_hash(self) -> BurpRequestEnvelope:
        """Return a copy with contract_hash set to the exact computed SHA-256."""
        h = self.compute_contract_hash()
        return BurpRequestEnvelope(
            request_id=self.request_id,
            session_id=self.session_id,
            experiment_id=self.experiment_id,
            tool_id=self.tool_id,
            action_type=self.action_type,
            method=self.method,
            target_url=self.target_url,
            policy_hash=self.policy_hash,
            clearance_id=self.clearance_id,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            max_response_bytes=self.max_response_bytes,
            timeout_s=self.timeout_s,
            headers=dict(self.headers),
            action_group_id=self.action_group_id,
            group_contract_hash=self.group_contract_hash,
            leg_number=self.leg_number,
            total_legs=self.total_legs,
            probe_param_name=self.probe_param_name,
            probe_param_marker=self.probe_param_marker,
            contract_hash=h,
        )

    def validate_content(self, current_time_iso: str | None = None) -> tuple[bool, BurpExecutionOutcome | None, str]:
        """Validate all security invariants of the envelope before opening any socket.

        Returns (is_valid, failure_outcome, failure_reason).
        """
        # 1. Non-empty required identifiers
        for f_name in (
            "request_id", "session_id", "experiment_id", "tool_id",
            "policy_hash", "clearance_id", "issued_at", "expires_at",
        ):
            val = getattr(self, f_name)
            if not isinstance(val, str) or not val.strip():
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Missing or empty required field {f_name!r}"

        # 2. Contract hash verification
        expected_hash = self.compute_contract_hash()
        if not self.contract_hash or self.contract_hash != expected_hash:
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"Contract hash mismatch: expected {expected_hash!r}, got {self.contract_hash!r}"
            )

        # 3. Action type & method restriction for Step 35B
        if self.action_type == "compare.role_access":
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                "Action 'compare.role_access' is deferred/blocked in Step 35B"
            )
        if self.action_type not in ("observe.response", "probe.parameter", "compare.resource_access"):
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"Action {self.action_type!r} is not allowed; must be one of 'observe.response', 'probe.parameter', 'compare.resource_access'"
            )
        if self.method != "GET":
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"Method {self.method!r} is not allowed; must be 'GET'"
            )

        # 4. Target URL syntax and loopback-only scope validation
        parsed = urlsplit(self.target_url)
        if parsed.scheme != "http":
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"Unsupported URL scheme {parsed.scheme!r}; only 'http' is permitted for loopback acceptance"
            )
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"Target host {host!r} is not loopback; wire dispatch refused"
            )
        if parsed.port is None:
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Target URL must specify an explicit port"
        if not (1024 <= parsed.port <= 65535):
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Port {parsed.port} is outside valid unprivileged range"
        if parsed.username or parsed.password:
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Target URL must not contain embedded userinfo credentials"
        if parsed.fragment:
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Target URL must not contain URL fragments"
        if any(c in self.target_url for c in ("\r", "\n", "\0", " ")):
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Target URL contains illegal whitespace or control characters"

        # probe.parameter base URL (Leg 1) must not have pre-existing query
        if self.action_type == "probe.parameter" and self.leg_number == 1 and parsed.query:
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Base URL for probe.parameter must not have pre-existing query parameters"

        # Mutation parameter validation
        if self.probe_param_name:
            if not _PROBE_PARAM_REGEX.match(self.probe_param_name):
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Invalid probe parameter name {self.probe_param_name!r}"
            if self.probe_param_name.lower() in BANNED_PROBE_PARAM_KEYS:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Banned probe parameter name {self.probe_param_name!r}"
        if self.probe_param_marker:
            if len(self.probe_param_marker) > 128:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Probe marker length exceeds maximum limit of 128 characters"

        # Multi-leg group parameters validation
        if self.action_group_id:
            if self.total_legs not in (1, 2):
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"total_legs {self.total_legs} must be 1 or 2"
            if self.leg_number not in (1, 2) or self.leg_number > self.total_legs:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Invalid leg_number {self.leg_number} for total_legs {self.total_legs}"
            if self.group_contract_hash and len(self.group_contract_hash) != 64:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "group_contract_hash must be a 64-character hex hash"

        # 5. Header validation: no CRLF, strict allowlist only
        for k, v in self.headers.items():
            if not isinstance(k, str) or not isinstance(v, str):
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, "Headers must be string keys and string values"
            k_lower = k.lower().strip()
            if _DANGEROUS_HEADER_CHARS.search(k) or _DANGEROUS_HEADER_CHARS.search(v):
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Header {k!r} contains dangerous CRLF or null bytes"
            if k_lower in FORBIDDEN_OUTBOUND_HEADERS:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                    f"Outbound header {k!r} is in forbidden headers set"
                )
            if k_lower not in ALLOWED_OUTBOUND_HEADERS:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                    f"Outbound header {k!r} is not in allowed headers allowlist"
                )
            if len(v) > 256:
                return False, BurpExecutionOutcome.CONTRACT_MISMATCH, f"Header {k!r} value exceeds limit of 256 characters"

        # 6. Expiration check
        if current_time_iso and current_time_iso > self.expires_at:
            return False, BurpExecutionOutcome.CONTRACT_EXPIRED, (
                f"Envelope expired at {self.expires_at} (current: {current_time_iso})"
            )

        # 7. Numerical bounds
        if not (1024 <= self.max_response_bytes <= 10485760):  # 1 KB to 10 MB
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"max_response_bytes {self.max_response_bytes} outside permitted range"
            )
        if not (0.5 <= self.timeout_s <= 60.0):
            return False, BurpExecutionOutcome.CONTRACT_MISMATCH, (
                f"timeout_s {self.timeout_s} outside permitted range [0.5, 60.0]"
            )

        return True, None, "Valid envelope"


def build_multi_leg_execution_plan(
    *,
    session_id: str,
    experiment_id: str,
    idempotency_key: str,
    compiled_policy_hash: str,
    action_type: str,
    leg1_url: str,
    leg2_url: str = "",
    probe_param_name: str = "",
    probe_param_marker: str = "",
    timeout_s: float = 10.0,
    max_response_bytes: int = MAX_OUTPUT_BYTES,
    headers: Mapping[str, str] | None = None,
    clearance_id: str = "",
    issued_at: str = "",
    expires_at: str = "",
) -> tuple[MultiLegExecutionPlan, BurpRequestEnvelope, BurpRequestEnvelope | None]:
    """Construct an immutable, canonical precommitted execution plan and leg envelopes."""
    import time
    from urllib.parse import urlsplit

    if action_type not in ("observe.response", "probe.parameter", "compare.resource_access"):
        raise MalformedRequestError(f"Unsupported action type {action_type!r} for execution plan")

    expected_requests = 1 if action_type == "observe.response" else 2

    p1 = urlsplit(leg1_url)
    if p1.scheme != "http":
        raise MalformedRequestError(f"Unsupported scheme {p1.scheme!r}; must be 'http'")
    h1 = (p1.hostname or "").lower()
    if h1 not in ("127.0.0.1", "localhost", "::1"):
        raise MalformedRequestError(f"Target host {h1!r} is not loopback")
    if p1.port is None or not (1024 <= p1.port <= 65535):
        raise MalformedRequestError(f"Port {p1.port} must be an unprivileged loopback port in 1024..65535")
    if p1.username or p1.password or p1.fragment:
        raise MalformedRequestError("Target URL must not contain credentials or fragments")

    if action_type == "probe.parameter":
        if p1.query:
            raise MalformedRequestError("Base URL for probe.parameter must not have pre-existing query parameters")
        if not probe_param_name or not _PROBE_PARAM_REGEX.match(probe_param_name):
            raise MalformedRequestError(f"Invalid probe parameter name {probe_param_name!r}")
        if probe_param_name.lower() in BANNED_PROBE_PARAM_KEYS:
            raise MalformedRequestError(f"Banned probe parameter name {probe_param_name!r}")
        if len(probe_param_marker) > 128:
            raise MalformedRequestError("Probe marker exceeds maximum limit of 128 characters")
        leg2_url = f"{leg1_url}?{probe_param_name}={probe_param_marker}"

    elif action_type == "compare.resource_access":
        if not leg2_url:
            raise MalformedRequestError("Leg 2 target URL required for compare.resource_access")
        p2 = urlsplit(leg2_url)
        if p2.scheme != "http":
            raise MalformedRequestError(f"Unsupported scheme {p2.scheme!r}; must be 'http'")
        h2 = (p2.hostname or "").lower()
        if h2 not in ("127.0.0.1", "localhost", "::1"):
            raise MalformedRequestError(f"Target host {h2!r} is not loopback")
        if p2.port is None or not (1024 <= p2.port <= 65535):
            raise MalformedRequestError(f"Port {p2.port} must be an unprivileged loopback port in 1024..65535")
        if p2.username or p2.password or p2.fragment:
            raise MalformedRequestError("Target URL must not contain credentials or fragments")

    now_ts = time.time()
    now_iso = issued_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts))
    exp_iso = expires_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts + timeout_s * expected_requests + 30.0))

    group_id = make_action_group_id(session_id, experiment_id, idempotency_key, compiled_policy_hash, action_type)
    req1_id = f"req-{group_id}-leg1"
    req2_id = f"req-{group_id}-leg2" if expected_requests == 2 else ""

    hdrs = dict(headers or {})

    # Construct Leg 1 Envelope
    env1 = BurpRequestEnvelope(
        request_id=req1_id,
        session_id=session_id,
        experiment_id=experiment_id,
        tool_id="burp_controlled",
        action_type=action_type,
        method="GET",
        target_url=leg1_url,
        policy_hash=compiled_policy_hash,
        clearance_id=clearance_id,
        issued_at=now_iso,
        expires_at=exp_iso,
        max_response_bytes=max_response_bytes,
        timeout_s=timeout_s,
        headers=hdrs,
        action_group_id=group_id,
        leg_number=1,
        total_legs=expected_requests,
        probe_param_name=probe_param_name if action_type == "probe.parameter" else "",
        probe_param_marker=probe_param_marker if action_type == "probe.parameter" else "",
    ).with_computed_hash()

    env2: BurpRequestEnvelope | None = None
    leg2_contract_hash = ""
    if expected_requests == 2:
        env2 = BurpRequestEnvelope(
            request_id=req2_id,
            session_id=session_id,
            experiment_id=experiment_id,
            tool_id="burp_controlled",
            action_type=action_type,
            method="GET",
            target_url=leg2_url,
            policy_hash=compiled_policy_hash,
            clearance_id=clearance_id,
            issued_at=now_iso,
            expires_at=exp_iso,
            max_response_bytes=max_response_bytes,
            timeout_s=timeout_s,
            headers=hdrs,
            action_group_id=group_id,
            leg_number=2,
            total_legs=expected_requests,
            probe_param_name=probe_param_name if action_type == "probe.parameter" else "",
            probe_param_marker=probe_param_marker if action_type == "probe.parameter" else "",
        ).with_computed_hash()
        leg2_contract_hash = env2.contract_hash

    plan = MultiLegExecutionPlan(
        action_group_id=group_id,
        session_id=session_id,
        experiment_id=experiment_id,
        idempotency_key=idempotency_key,
        compiled_policy_hash=compiled_policy_hash,
        action_type=action_type,
        leg1_url=leg1_url,
        leg2_url=leg2_url,
        probe_param_name=probe_param_name,
        probe_param_marker=probe_param_marker,
        expected_requests=expected_requests,
        timeout_s=timeout_s,
        max_response_bytes=max_response_bytes,
        leg1_request_id=req1_id,
        leg2_request_id=req2_id,
        leg1_contract_hash=env1.contract_hash,
        leg2_contract_hash=leg2_contract_hash,
        expires_at=exp_iso,
    ).with_computed_hash()

    # Bind plan's group_contract_hash to envelopes
    env1 = BurpRequestEnvelope(
        request_id=env1.request_id,
        session_id=env1.session_id,
        experiment_id=env1.experiment_id,
        tool_id=env1.tool_id,
        action_type=env1.action_type,
        method=env1.method,
        target_url=env1.target_url,
        policy_hash=env1.policy_hash,
        clearance_id=env1.clearance_id,
        issued_at=env1.issued_at,
        expires_at=env1.expires_at,
        max_response_bytes=env1.max_response_bytes,
        timeout_s=env1.timeout_s,
        headers=env1.headers,
        action_group_id=env1.action_group_id,
        group_contract_hash=plan.group_contract_hash,
        leg_number=env1.leg_number,
        total_legs=env1.total_legs,
        probe_param_name=env1.probe_param_name,
        probe_param_marker=env1.probe_param_marker,
        contract_hash=env1.contract_hash,
    )
    if env2 is not None:
        env2 = BurpRequestEnvelope(
            request_id=env2.request_id,
            session_id=env2.session_id,
            experiment_id=env2.experiment_id,
            tool_id=env2.tool_id,
            action_type=env2.action_type,
            method=env2.method,
            target_url=env2.target_url,
            policy_hash=env2.policy_hash,
            clearance_id=env2.clearance_id,
            issued_at=env2.issued_at,
            expires_at=env2.expires_at,
            max_response_bytes=env2.max_response_bytes,
            timeout_s=env2.timeout_s,
            headers=env2.headers,
            action_group_id=env2.action_group_id,
            group_contract_hash=plan.group_contract_hash,
            leg_number=env2.leg_number,
            total_legs=env2.total_legs,
            probe_param_name=env2.probe_param_name,
            probe_param_marker=env2.probe_param_marker,
            contract_hash=env2.contract_hash,
        )

    return plan, env1, env2


