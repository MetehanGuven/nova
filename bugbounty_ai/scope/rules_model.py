"""Structured candidate program rules, provenance, and policy lifecycle models (Step 33).

This module defines typed models for candidate bug bounty rules acquired from
program documentation or operator input. All extracted items carry field-level
provenance tying them to immutable source content. The lifecycle state machine
ensures that candidate policies cannot grant execution clearance without explicit
human approval bound to a cryptographic policy hash.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AssetType(str, Enum):
    DOMAIN = "DOMAIN"
    WILDCARD_DOMAIN = "WILDCARD_DOMAIN"
    URL_PREFIX = "URL_PREFIX"
    IP_ADDRESS = "IP_ADDRESS"
    CIDR = "CIDR"
    MOBILE_APP = "MOBILE_APP"
    OTHER = "OTHER"


class CandidateStatus(str, Enum):
    EXPLICIT = "EXPLICIT"
    AMBIGUOUS = "AMBIGUOUS"
    CONFLICTED = "CONFLICTED"
    NOT_STATED = "NOT_STATED"
    UNSUPPORTED = "UNSUPPORTED"
    # An asset the human OPERATOR typed in, not extracted from a verified source.
    # It is a claim, never authority: the compiler maps only EXPLICIT in-scope
    # assets into active scope, so an OPERATOR_DRAFT asset authorizes nothing
    # until it is corroborated against the acquired source and promoted.
    OPERATOR_DRAFT = "OPERATOR_DRAFT"


class PolicyLifecycleState(str, Enum):
    DRAFT = "DRAFT"
    VALIDATED = "VALIDATED"
    CONFLICTED = "CONFLICTED"
    AWAITING_HUMAN_APPROVAL = "AWAITING_HUMAN_APPROVAL"
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    STALE = "STALE"
    SUPERSEDED = "SUPERSEDED"


@dataclass(frozen=True)
class RuleProvenance:
    field: str
    normalized_value: str
    source_id: str
    source_location: str
    bounded_supporting_excerpt: str
    confidence: float = 1.0

    def __post_init__(self) -> None:
        if len(self.bounded_supporting_excerpt) > 256:
            object.__setattr__(
                self,
                "bounded_supporting_excerpt",
                self.bounded_supporting_excerpt[:256],
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "normalized_value": self.normalized_value,
            "source_id": self.source_id,
            "source_location": self.source_location,
            "bounded_supporting_excerpt": self.bounded_supporting_excerpt,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuleProvenance:
        return cls(
            field=str(data["field"]),
            normalized_value=str(data["normalized_value"]),
            source_id=str(data["source_id"]),
            source_location=str(data["source_location"]),
            bounded_supporting_excerpt=str(data.get("bounded_supporting_excerpt", "")),
            confidence=float(data.get("confidence", 1.0)),
        )


@dataclass(frozen=True)
class CandidateAsset:
    raw_text: str
    normalized_value: str
    asset_type: AssetType
    in_scope: bool
    provenance: RuleProvenance
    status: CandidateStatus = CandidateStatus.EXPLICIT
    notes: str = ""
    scheme_constraint: str | None = None
    host_constraint: str | None = None
    port_constraint: int | None = None
    path_constraint: str | None = None
    wildcard_semantics: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_text": self.raw_text,
            "normalized_value": self.normalized_value,
            "asset_type": self.asset_type.value,
            "in_scope": self.in_scope,
            "provenance": self.provenance.to_dict(),
            "status": self.status.value,
            "notes": self.notes,
            "scheme_constraint": self.scheme_constraint,
            "host_constraint": self.host_constraint,
            "port_constraint": self.port_constraint,
            "path_constraint": self.path_constraint,
            "wildcard_semantics": self.wildcard_semantics,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CandidateAsset:
        return cls(
            raw_text=str(data["raw_text"]),
            normalized_value=str(data["normalized_value"]),
            asset_type=AssetType(data["asset_type"]),
            in_scope=bool(data["in_scope"]),
            provenance=RuleProvenance.from_dict(data["provenance"]),
            status=CandidateStatus(data.get("status", CandidateStatus.EXPLICIT.value)),
            notes=str(data.get("notes", "")),
            scheme_constraint=data.get("scheme_constraint"),
            host_constraint=data.get("host_constraint"),
            port_constraint=data.get("port_constraint"),
            path_constraint=data.get("path_constraint"),
            wildcard_semantics=data.get("wildcard_semantics"),
        )


@dataclass(frozen=True)
class CandidateTestingRule:
    category: str
    action_or_condition: str
    allowed: bool
    provenance: RuleProvenance
    status: CandidateStatus = CandidateStatus.EXPLICIT
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "action_or_condition": self.action_or_condition,
            "allowed": self.allowed,
            "provenance": self.provenance.to_dict(),
            "status": self.status.value,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CandidateTestingRule:
        return cls(
            category=str(data["category"]),
            action_or_condition=str(data["action_or_condition"]),
            allowed=bool(data["allowed"]),
            provenance=RuleProvenance.from_dict(data["provenance"]),
            status=CandidateStatus(data.get("status", CandidateStatus.EXPLICIT.value)),
            notes=str(data.get("notes", "")),
        )


@dataclass(frozen=True)
class HumanApprovalRecord:
    approver_id: str
    approved_at: str
    policy_hash: str
    scope_narrowing: tuple[str, ...] | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "approver_id": self.approver_id,
            "approved_at": self.approved_at,
            "policy_hash": self.policy_hash,
            "scope_narrowing": list(self.scope_narrowing) if self.scope_narrowing is not None else None,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HumanApprovalRecord:
        narrowing = data.get("scope_narrowing")
        return cls(
            approver_id=str(data["approver_id"]),
            approved_at=str(data["approved_at"]),
            policy_hash=str(data["policy_hash"]),
            scope_narrowing=tuple(str(x) for x in narrowing) if narrowing is not None else None,
            notes=str(data.get("notes", "")),
        )


@dataclass(frozen=True)
class UserAuthorizationAttestation:
    user_id: str
    program: str
    policy_hash: str
    attestation_statement: str = "User explicitly asserts that this research session is authorized under the referenced program/policy."
    attested_at: str = ""
    authorized_actions: tuple[str, ...] = ()
    forbidden_actions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "program": self.program,
            "policy_hash": self.policy_hash,
            "attestation_statement": self.attestation_statement,
            "attested_at": self.attested_at,
            "authorized_actions": list(self.authorized_actions),
            "forbidden_actions": list(self.forbidden_actions),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UserAuthorizationAttestation:
        return cls(
            user_id=str(data["user_id"]),
            program=str(data["program"]),
            policy_hash=str(data["policy_hash"]),
            attestation_statement=str(data.get("attestation_statement", "")),
            attested_at=str(data.get("attested_at", "")),
            authorized_actions=tuple(str(x) for x in data.get("authorized_actions", ())),
            forbidden_actions=tuple(str(x) for x in data.get("forbidden_actions", ())),
        )


@dataclass(frozen=True)
class CandidateProgramPolicy:
    program: str
    policy_version: str
    scope_version: str
    source_url: str | None
    source_content_hash: str
    fetch_timestamp: str
    parser_version: str
    lifecycle_state: PolicyLifecycleState
    candidate_assets: tuple[CandidateAsset, ...]
    testing_rules: tuple[CandidateTestingRule, ...]
    safe_harbor: bool = False
    conflicts: tuple[str, ...] = field(default_factory=tuple)
    ambiguities: tuple[str, ...] = field(default_factory=tuple)
    human_approval: HumanApprovalRecord | None = None
    source_documents: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    @property
    def policy_hash(self) -> str:
        """Deterministic cryptographic hash over all authoritative candidate elements."""
        hasher = hashlib.sha256()
        payload = {
            "program": self.program,
            "policy_version": self.policy_version,
            "scope_version": self.scope_version,
            "source_url": self.source_url or "",
            "source_content_hash": self.source_content_hash,
            "parser_version": self.parser_version,
            "safe_harbor": self.safe_harbor,
            "candidate_assets": sorted(
                [
                    (
                        a.asset_type.value,
                        a.normalized_value,
                        bool(a.in_scope),
                        a.status.value,
                        a.scheme_constraint or "",
                        a.host_constraint or "",
                        a.port_constraint or 0,
                        a.path_constraint or "",
                        a.wildcard_semantics or "",
                    )
                    for a in self.candidate_assets
                ]
            ),
            "testing_rules": sorted(
                [
                    (
                        r.category,
                        r.action_or_condition,
                        bool(r.allowed),
                        r.status.value,
                    )
                    for r in self.testing_rules
                ]
            ),
        }
        hasher.update(json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode("utf-8"))
        return hasher.hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "policy_version": self.policy_version,
            "scope_version": self.scope_version,
            "source_url": self.source_url,
            "source_content_hash": self.source_content_hash,
            "fetch_timestamp": self.fetch_timestamp,
            "parser_version": self.parser_version,
            "lifecycle_state": self.lifecycle_state.value,
            "policy_hash": self.policy_hash,
            "safe_harbor": self.safe_harbor,
            "candidate_assets": [a.to_dict() for a in self.candidate_assets],
            "testing_rules": [r.to_dict() for r in self.testing_rules],
            "conflicts": list(self.conflicts),
            "ambiguities": list(self.ambiguities),
            "human_approval": self.human_approval.to_dict() if self.human_approval is not None else None,
            "source_documents": list(self.source_documents),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CandidateProgramPolicy:
        approval_data = data.get("human_approval")
        return cls(
            program=str(data["program"]),
            policy_version=str(data["policy_version"]),
            scope_version=str(data["scope_version"]),
            source_url=data.get("source_url"),
            source_content_hash=str(data["source_content_hash"]),
            fetch_timestamp=str(data["fetch_timestamp"]),
            parser_version=str(data.get("parser_version", "1.0.0")),
            lifecycle_state=PolicyLifecycleState(data.get("lifecycle_state", PolicyLifecycleState.DRAFT.value)),
            candidate_assets=tuple(CandidateAsset.from_dict(x) for x in data.get("candidate_assets", [])),
            testing_rules=tuple(CandidateTestingRule.from_dict(x) for x in data.get("testing_rules", [])),
            safe_harbor=bool(data.get("safe_harbor", False)),
            conflicts=tuple(str(x) for x in data.get("conflicts", [])),
            ambiguities=tuple(str(x) for x in data.get("ambiguities", [])),
            human_approval=HumanApprovalRecord.from_dict(approval_data) if approval_data else None,
            source_documents=tuple(data.get("source_documents", ())),
        )


def compute_compiled_policy_hash(
    candidate_hash: str,
    approver_id: str,
    scope_rules: tuple[tuple[str, str, bool], ...],
    allowed_actions: tuple[str, ...],
    forbidden_actions: tuple[str, ...],
    scope_narrowing: tuple[str, ...] | None = None,
    execution_constraints: dict[str, Any] | None = None,
) -> str:
    """Deterministic cryptographic hash over compiled active policy identity."""
    hasher = hashlib.sha256()
    payload = {
        "candidate_hash": candidate_hash,
        "approver_id": approver_id,
        "scope_rules": sorted(list(scope_rules)),
        "allowed_actions": sorted(list(allowed_actions)),
        "forbidden_actions": sorted(list(forbidden_actions)),
        "scope_narrowing": sorted(list(scope_narrowing)) if scope_narrowing is not None else None,
        "execution_constraints": execution_constraints or {},
    }
    hasher.update(json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode("utf-8"))
    return hasher.hexdigest()
