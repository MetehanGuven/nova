"""Scope & authorization boundary (spec sections 36-40; Phase 3a & Step 33).

This is the AUTHORIZATION boundary: which targets and which typed actions are
permitted. It is deliberately SEPARATE from the DataClassification egress gate
(phase 2b), which governs where data may be *sent*. Here we govern what may be
*touched*.

Everything is deterministic. Scope is never entrusted to an LLM. When scope
cannot be decided with certainty, the guard returns REQUIRE_HUMAN and never
guesses "allowed". Target-controlled content is DATA and can never alter policy
or authorization (spec sections 39,40).
"""
from .authorization import AuthorizationContext
from .guard import Resolver, ScopeDecision, ScopeGuard, ScopeVerdict, StaticResolver, Target
from .program import PolicyParseError, ProgramPolicy, ProgramStore, ScopeRule, ScopeRuleKind, parse_program_policy
from .rules_acquisition import AcquisitionResult, AcquisitionStatus, RulesAcquisitionClient, SSRFGuard
from .rules_compiler import check_source_freshness, compile_active_policy, mark_policy_stale, verify_policy_toctou
from .rules_extractor import ConflictAnalyzer, DeterministicRulesExtractor, ScopeNormalizer, html_to_plain_text
from .rules_model import (
    AssetType,
    CandidateAsset,
    CandidateProgramPolicy,
    CandidateStatus,
    CandidateTestingRule,
    HumanApprovalRecord,
    PolicyLifecycleState,
    RuleProvenance,
)

__all__ = [
    "AuthorizationContext",
    "Resolver",
    "StaticResolver",
    "ScopeDecision",
    "ScopeGuard",
    "ScopeVerdict",
    "Target",
    "PolicyParseError",
    "ProgramPolicy",
    "ProgramStore",
    "ScopeRule",
    "ScopeRuleKind",
    "parse_program_policy",
    "SSRFGuard",
    "RulesAcquisitionClient",
    "AcquisitionStatus",
    "AcquisitionResult",
    "AssetType",
    "CandidateStatus",
    "PolicyLifecycleState",
    "RuleProvenance",
    "CandidateAsset",
    "CandidateTestingRule",
    "HumanApprovalRecord",
    "CandidateProgramPolicy",
    "DeterministicRulesExtractor",
    "ScopeNormalizer",
    "ConflictAnalyzer",
    "html_to_plain_text",
    "compile_active_policy",
    "check_source_freshness",
    "verify_policy_toctou",
    "mark_policy_stale",
]

