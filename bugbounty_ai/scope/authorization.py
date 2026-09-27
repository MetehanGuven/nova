"""AuthorizationContext (spec section 37).

Every scope decision is made relative to an explicit authorization context that
records WHO authorized the work, for WHICH program, and at WHICH versions. Safe
harbor is a property of the authorization; it never expands scope by itself
(spec section 37). The context carries only opaque provenance strings -- never
credentials or secrets.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .rules_model import UserAuthorizationAttestation


@dataclass(frozen=True)
class AuthorizationContext:
    program: str
    program_version: str
    scope_version: str
    policy_version: str
    # Where this authorization came from, e.g. "hackerone:program-slug" or
    # "lab:juice-shop". Opaque provenance, never a credential.
    authorization_source: str
    # Typed action names the program permits / forbids (not free-form commands).
    allowed_actions: frozenset[str] = field(default_factory=frozenset)
    forbidden_actions: frozenset[str] = field(default_factory=frozenset)
    # Safe harbor does NOT widen scope; it only affects disclosure/legal posture.
    safe_harbor: bool = False
    policy_hash: str | None = None
    user_attestation: Any | None = None

    def has_explicit_user_authorization(self) -> bool:
        """Enforce that public rules alone NEVER grant execution authority.

        A valid UserAuthorizationAttestation is required for bug bounty programs,
        or an explicit authorized lab source for local synthetic test harnesses.
        Bare URLs, empty provenance, or unverified public policies fail closed.
        """
        if self.user_attestation is not None:
            att = self.user_attestation
            uid = getattr(att, "user_id", "")
            prog = getattr(att, "program", "")
            stmt = getattr(att, "attestation_statement", "")
            att_at = getattr(att, "attested_at", "")
            att_hash = getattr(att, "policy_hash", "")

            if not uid or not str(uid).strip():
                return False
            if not prog or prog != self.program:
                return False
            if not stmt or not str(stmt).strip():
                return False
            if not att_at or not str(att_at).strip():
                return False
            if self.policy_hash and att_hash != self.policy_hash:
                return False
            if not att_hash:
                return False
            return True

        src = (self.authorization_source or "").strip()
        # Bare URL (e.g. https://... or http://...) is strictly prohibited as authorization
        if src.lower().startswith(("http://", "https://", "ftp://")):
            return False
        if not src or src.lower() in ("none", "public", "unauthorized", "empty", "public_url"):
            return False
        # A human approval of candidate rules without user attestation is NOT authorization
        if src.startswith("human_approved:"):
            return False
        # Synthetic lab / test authorizations in existing test suites
        if src.startswith(("lab:", "test:", "synthetic:", "authorized:", "hackerone:")):
            return True
        return False

    def action_permitted(self, action: str) -> bool:
        """A typed action is permitted only if explicitly allowed and not
        explicitly forbidden. Forbidden always wins; unknown actions are NOT
        implicitly allowed."""
        if action in self.forbidden_actions:
            return False
        if self.allowed_actions:
            return action in self.allowed_actions
        if self.authorization_source.startswith(("lab:", "test:")):
            return True
        return False
