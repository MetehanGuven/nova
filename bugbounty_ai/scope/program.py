"""Program policy + scope rules (spec sections 37, 38; Phase 3a).

Input is STRUCTURED ONLY: a dict/JSON already prepared by a human or an offline
step. There is deliberately no live web/HTML scraping here (that would be an
untrusted-content path). Parsing validates required fields and rejects anything
malformed rather than guessing. Program-specific rules are the source of truth;
generic assumptions never override them.

Nothing here contacts the network. Values are opaque strings; no secrets stored.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from enum import Enum

from ..core.actors import utc_now_iso
from ..core.redaction import redact
from .authorization import AuthorizationContext


class ScopeRuleKind(str, Enum):
    DOMAIN = "DOMAIN"          # exact host, or "*.example.com" for subdomains
    IP = "IP"                 # exact IPv4/IPv6 address
    CIDR = "CIDR"             # network range
    URL_PREFIX = "URL_PREFIX"  # scheme://host[:port]/path prefix
    PORT = "PORT"             # numeric port
    PROTOCOL = "PROTOCOL"      # e.g. http / https


@dataclass(frozen=True)
class ScopeRule:
    kind: ScopeRuleKind
    value: str
    in_scope: bool  # True = in-scope; False = explicit exclusion (out-of-scope)


class PolicyParseError(ValueError):
    """Structured policy input was missing required fields or malformed."""


@dataclass(frozen=True)
class ProgramPolicy:
    program: str
    policy_version: str
    scope_version: str
    authorization_source: str
    rules: tuple[ScopeRule, ...]
    platform: str | None = None
    safe_harbor: bool = False
    allowed_actions: frozenset[str] = field(default_factory=frozenset)
    forbidden_actions: frozenset[str] = field(default_factory=frozenset)
    metadata: dict | None = None

    def authorization(self) -> AuthorizationContext:
        policy_hash = None
        attestation = None
        if self.metadata:
            policy_hash = self.metadata.get("policy_hash") or self.metadata.get("compiled_policy_hash")
            raw_att = self.metadata.get("user_attestation")
            if raw_att is not None:
                if isinstance(raw_att, dict):
                    from .rules_model import UserAuthorizationAttestation
                    attestation = UserAuthorizationAttestation.from_dict(raw_att)
                elif hasattr(raw_att, "user_id"):
                    attestation = raw_att

        return AuthorizationContext(
            program=self.program,
            program_version=self.policy_version,
            scope_version=self.scope_version,
            policy_version=self.policy_version,
            authorization_source=self.authorization_source,
            allowed_actions=self.allowed_actions,
            forbidden_actions=self.forbidden_actions,
            safe_harbor=self.safe_harbor,
            policy_hash=policy_hash,
            user_attestation=attestation,
        )


_REQUIRED = ("program", "policy_version", "scope_version", "authorization_source")


def parse_program_policy(data: dict) -> ProgramPolicy:
    """Build a ProgramPolicy from a STRUCTURED dict. Raises PolicyParseError on
    missing/invalid fields. Does not fetch anything."""
    if not isinstance(data, dict):
        raise PolicyParseError("policy input must be a dict")
    for key in _REQUIRED:
        if not data.get(key):
            raise PolicyParseError(f"missing required field: {key}")

    rules: list[ScopeRule] = []
    for raw in data.get("rules", []):
        try:
            kind = ScopeRuleKind(raw["kind"])
            value = str(raw["value"])
            in_scope = bool(raw["in_scope"])
        except (KeyError, ValueError) as exc:
            raise PolicyParseError(f"invalid scope rule: {raw!r}") from exc
        rules.append(ScopeRule(kind=kind, value=value, in_scope=in_scope))

    if not rules:
        # A policy with zero rules would make nothing in-scope; that is allowed
        # (everything will be refused), but never implicitly in-scope.
        pass

    return ProgramPolicy(
        program=str(data["program"]),
        policy_version=str(data["policy_version"]),
        scope_version=str(data["scope_version"]),
        authorization_source=str(data["authorization_source"]),
        rules=tuple(rules),
        platform=data.get("platform"),
        safe_harbor=bool(data.get("safe_harbor", False)),
        allowed_actions=frozenset(data.get("allowed_actions", [])),
        forbidden_actions=frozenset(data.get("forbidden_actions", [])),
    )


class ProgramStore:
    """Durable storage for policies and their scope rules (spec section 72)."""

    def __init__(self, conn) -> None:
        self._conn = conn

    def save(self, policy: ProgramPolicy) -> None:
        now = utc_now_iso()
        raw_payload = {
            "program": policy.program,
            "policy_version": policy.policy_version,
            "scope_version": policy.scope_version,
            "authorization_source": policy.authorization_source,
            "platform": policy.platform,
            "safe_harbor": policy.safe_harbor,
            "allowed_actions": sorted(policy.allowed_actions),
            "forbidden_actions": sorted(policy.forbidden_actions),
            "rules": [
                {"kind": r.kind.value, "value": r.value, "in_scope": r.in_scope}
                for r in policy.rules
            ],
        }
        if policy.metadata is not None:
            raw_payload["metadata"] = policy.metadata
        raw = redact(raw_payload)

        # Invariant check: do not silently overwrite an existing policy version with conflicting hash
        existing = self._conn.execute(
            "SELECT raw_policy FROM program_policies WHERE program=? AND policy_version=?",
            (policy.program, policy.policy_version),
        ).fetchone()
        if existing is not None:
            old_raw = json.loads(existing[0] or "{}")
            old_meta = old_raw.get("metadata") or {}
            new_meta = policy.metadata or {}
            old_hash = old_meta.get("compiled_policy_hash") or old_meta.get("policy_hash")
            new_hash = new_meta.get("compiled_policy_hash") or new_meta.get("policy_hash")
            if old_hash and new_hash and old_hash != new_hash:
                raise ValueError(
                    f"Cannot overwrite policy '{policy.program}:{policy.policy_version}' with conflicting hash "
                    f"('{new_hash}' != '{old_hash}'). Mint a new policy version instead."
                )

        self._conn.execute(
            """INSERT OR REPLACE INTO program_policies
               (program, policy_version, scope_version, authorization_source, platform,
                safe_harbor, allowed_actions, forbidden_actions, raw_policy, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                policy.program, policy.policy_version, policy.scope_version,
                policy.authorization_source, policy.platform, int(policy.safe_harbor),
                json.dumps(sorted(policy.allowed_actions)),
                json.dumps(sorted(policy.forbidden_actions)),
                json.dumps(raw), now,
            ),
        )
        # Replace scope rules for this (program, scope_version).
        self._conn.execute(
            "DELETE FROM scope_rules WHERE program=? AND scope_version=?",
            (policy.program, policy.scope_version),
        )
        for r in policy.rules:
            self._conn.execute(
                """INSERT INTO scope_rules
                   (rule_id, program, scope_version, kind, value, in_scope, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (str(uuid.uuid4()), policy.program, policy.scope_version,
                 r.kind.value, r.value, int(r.in_scope), now),
            )
        self._conn.commit()

    def load(self, program: str, policy_version: str) -> ProgramPolicy | None:
        row = self._conn.execute(
            "SELECT * FROM program_policies WHERE program=? AND policy_version=?",
            (program, policy_version),
        ).fetchone()
        if row is None:
            return None
        rules = self.rules_for(program, row["scope_version"])
        meta = None
        if "raw_policy" in row.keys() and row["raw_policy"]:
            try:
                raw_loaded = json.loads(row["raw_policy"])
                if isinstance(raw_loaded, dict):
                    meta = raw_loaded.get("metadata")
            except Exception:
                pass
        return ProgramPolicy(
            program=row["program"],
            policy_version=row["policy_version"],
            scope_version=row["scope_version"],
            authorization_source=row["authorization_source"],
            rules=tuple(rules),
            platform=row["platform"],
            safe_harbor=bool(row["safe_harbor"]),
            allowed_actions=frozenset(json.loads(row["allowed_actions"])),
            forbidden_actions=frozenset(json.loads(row["forbidden_actions"])),
            metadata=meta,
        )

    def rules_for(self, program: str, scope_version: str) -> list[ScopeRule]:
        rows = self._conn.execute(
            "SELECT kind, value, in_scope FROM scope_rules WHERE program=? AND scope_version=? "
            "ORDER BY rowid ASC",
            (program, scope_version),
        ).fetchall()
        return [ScopeRule(ScopeRuleKind(r["kind"]), r["value"], bool(r["in_scope"])) for r in rows]
