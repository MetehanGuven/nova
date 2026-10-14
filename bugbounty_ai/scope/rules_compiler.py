"""Program Policy Compilation, Human Confirmation, and TOCTOU Protection (Step 33).

This module compiles validated candidate policies into authoritative ProgramPolicy
instances upon explicit human approval. It enforces:
- Strict state machine validation (only VALIDATED / AWAITING_APPROVAL can be compiled)
- Policy hash verification (approval record must bind to candidate.policy_hash)
- Invariance: Human can narrow scope, but cannot widen scope beyond source evidence
- Exclusions are always preserved
- Freshness and TOCTOU protection against stale source modifications
"""
from __future__ import annotations

from typing import Any

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact
from .authorization import AuthorizationContext
from .program import ProgramPolicy, ProgramStore, ScopeRule, ScopeRuleKind
from .rules_model import (
    AssetType,
    CandidateProgramPolicy,
    CandidateStatus,
    HumanApprovalRecord,
    PolicyLifecycleState,
    UserAuthorizationAttestation,
    compute_compiled_policy_hash,
)


def compile_active_policy(
    candidate: CandidateProgramPolicy,
    approval: HumanApprovalRecord,
    store: ProgramStore | None = None,
    audit: Any | None = None,
    user_attestation: UserAuthorizationAttestation | None = None,
    action_allowlist: frozenset[str] | None = None,
    execution_constraints: dict[str, Any] | None = None,
) -> ProgramPolicy:
    """Compile an approved candidate policy into an authoritative active ProgramPolicy."""
    # 1. State machine check
    if candidate.lifecycle_state not in (
        PolicyLifecycleState.VALIDATED,
        PolicyLifecycleState.AWAITING_HUMAN_APPROVAL,
    ):
        raise ValueError(
            f"Cannot compile candidate policy in lifecycle state '{candidate.lifecycle_state.value}'. "
            f"Only VALIDATED or AWAITING_HUMAN_APPROVAL candidate policies may be compiled."
        )

    # 2. Cryptographic policy hash verification
    if approval.policy_hash != candidate.policy_hash:
        raise ValueError(
            f"Approval record hash mismatch: expected '{candidate.policy_hash}', "
            f"got '{approval.policy_hash}'."
        )

    # 3. Conflict resolution verification
    if candidate.conflicts:
        raise ValueError(
            f"Cannot compile candidate policy with unresolved conflicts: {candidate.conflicts}"
        )

    from .request_constraints import source_limits
    operator = (execution_constraints or {}).get("operator_review")
    limits = source_limits(candidate, partial=operator is not None)
    if operator is not None:
        from .request_constraints import validate_limits
        chosen = {k:operator[k] for k in ('methods','min_interval_ms','max_concurrent','max_requests')}
        validate_limits(chosen)
        source = limits or {}
        if (not set(chosen['methods']).issubset(source.get('methods',chosen['methods'])) or
            chosen['min_interval_ms'] < source.get('min_interval_ms',0) or
            chosen['max_requests'] > source.get('max_requests',100)):
            raise ValueError('Operator limits relax source policy')
        limits = chosen
    if limits:
        if not execution_constraints or execution_constraints.get("environment") != "KALI":
            raise ValueError("Source request limits require the durable Kali send protocol")
        execution_constraints = {**execution_constraints, "http": limits}

    if execution_constraints and execution_constraints.get("environment") == "KALI":
        from .traffic_quota import quota_identity
        execution_constraints = {**execution_constraints,
            "traffic_quota": quota_identity(candidate.source_url)}

    # 3b. Unsupported testing rules verification (temporal rate limits fail closed)
    for tr in candidate.testing_rules:
        if tr.status == CandidateStatus.UNSUPPORTED:
            raise ValueError(
                f"Cannot compile candidate policy with unsupported testing rule: '{tr.action_or_condition}' "
                "(temporal rate limits are unsupported; fail closed)."
            )

    # 4. User authorization attestation verification (if provided)
    if user_attestation is not None:
        if user_attestation.program != candidate.program:
            raise ValueError(
                f"User authorization program mismatch: expected '{candidate.program}', "
                f"got '{user_attestation.program}'."
            )
        if user_attestation.policy_hash != candidate.policy_hash:
            raise ValueError(
                f"User authorization policy hash mismatch: expected '{candidate.policy_hash}', "
                f"got '{user_attestation.policy_hash}'."
            )

    # 5. Scope narrowing vs. widening invariants
    allowed_in_scope_candidates = {
        a.normalized_value: a
        for a in candidate.candidate_assets
        if a.in_scope and a.status == CandidateStatus.EXPLICIT
    }

    selected_in_scope_values: set[str]
    if approval.scope_narrowing is not None:
        selected_in_scope_values = set(approval.scope_narrowing)
        # Check for unauthorized scope widening
        for val in selected_in_scope_values:
            if val not in allowed_in_scope_candidates:
                raise ValueError(
                    f"Scope widening rejected: asset '{val}' has no supporting provenance in source evidence."
                )
    else:
        selected_in_scope_values = set(allowed_in_scope_candidates.keys())

    # 6. Compile ScopeRules
    rules: list[ScopeRule] = []

    # Map candidate in-scope assets
    for val in sorted(selected_in_scope_values):
        asset = allowed_in_scope_candidates[val]
        kind: ScopeRuleKind | None = None
        if asset.asset_type in (AssetType.DOMAIN, AssetType.WILDCARD_DOMAIN):
            kind = ScopeRuleKind.DOMAIN
        elif asset.asset_type is AssetType.URL_PREFIX:
            kind = ScopeRuleKind.URL_PREFIX
        elif asset.asset_type is AssetType.IP_ADDRESS:
            kind = ScopeRuleKind.IP
        elif asset.asset_type is AssetType.CIDR:
            kind = ScopeRuleKind.CIDR

        if kind is not None:
            rules.append(ScopeRule(kind=kind, value=asset.normalized_value, in_scope=True))

    # All candidate exclusions (out-of-scope assets) MUST be preserved
    for asset in candidate.candidate_assets:
        if not asset.in_scope and asset.status in (CandidateStatus.EXPLICIT, CandidateStatus.CONFLICTED):
            kind = None
            if asset.asset_type in (AssetType.DOMAIN, AssetType.WILDCARD_DOMAIN):
                kind = ScopeRuleKind.DOMAIN
            elif asset.asset_type is AssetType.URL_PREFIX:
                kind = ScopeRuleKind.URL_PREFIX
            elif asset.asset_type is AssetType.IP_ADDRESS:
                kind = ScopeRuleKind.IP
            elif asset.asset_type is AssetType.CIDR:
                kind = ScopeRuleKind.CIDR

            if kind is not None:
                rules.append(ScopeRule(kind=kind, value=asset.normalized_value, in_scope=False))

    # 7. Action allowlist and denylist compilation
    # Base safe actions include Nova research allowlisted actions
    allowed_actions: set[str] = {
        "observe.response",
        "compare.resource_access",
        "compare.role_access",
        "probe.parameter",
        "http_get",
        "observe",
        "port_scan",
    }
    forbidden_actions: set[str] = set()

    for tr in candidate.testing_rules:
        if tr.category == "request_constraint":
            continue
        if not tr.allowed:
            forbidden_actions.add(tr.action_or_condition)
            allowed_actions.discard(tr.action_or_condition)
            if tr.action_or_condition in ("dos", "denial_of_service"):
                forbidden_actions.add("dos")
            if tr.action_or_condition in ("data_modification", "modify_data"):
                forbidden_actions.add("data_modification")
        else:
            allowed_actions.add(tr.action_or_condition)

    if user_attestation is not None:
        for fa in user_attestation.forbidden_actions:
            forbidden_actions.add(fa)
            allowed_actions.discard(fa)
        for aa in user_attestation.authorized_actions:
            if aa not in forbidden_actions:
                allowed_actions.add(aa)

    if action_allowlist is not None:
        if not action_allowlist or not action_allowlist.issubset(allowed_actions):
            raise ValueError("Action narrowing must select supported source-authorized actions.")
        allowed_actions.intersection_update(action_allowlist)

    if execution_constraints is not None:
        from .rule_meaning import compiled_lineage
        execution_constraints = {**execution_constraints, "source_meaning": compiled_lineage(candidate)}

    # 8. Compute compiled policy hash
    raw_scope_tuples = tuple(
        (r.kind.value, r.value, r.in_scope)
        for r in rules
    )
    compiled_hash = compute_compiled_policy_hash(
        candidate_hash=candidate.policy_hash,
        approver_id=approval.approver_id,
        scope_rules=raw_scope_tuples,
        allowed_actions=tuple(sorted(allowed_actions)),
        forbidden_actions=tuple(sorted(forbidden_actions)),
        scope_narrowing=approval.scope_narrowing,
        execution_constraints=execution_constraints,
    )

    now = utc_now_iso()
    metadata: dict[str, Any] = {
        "source_url": candidate.source_url,
        "source_fetched_at": candidate.fetch_timestamp,
        "source_content_hash": candidate.source_content_hash,
        "candidate_hash": candidate.policy_hash,
        "policy_hash": candidate.policy_hash,
        "compiled_policy_hash": compiled_hash,
        "lifecycle_state": PolicyLifecycleState.ACTIVE.value,
        "human_approval": approval.to_dict(),
        "user_attestation": user_attestation.to_dict() if user_attestation is not None else None,
        "history": [
            {
                "state": PolicyLifecycleState.ACTIVE.value,
                "transitioned_at": now,
                "reason": "compiled_from_human_approval",
                "approver_id": approval.approver_id,
                "compiled_hash": compiled_hash,
            }
        ],
        "candidate_summary": {
            "total_candidates": len(candidate.candidate_assets),
            "in_scope_count": len(selected_in_scope_values),
            "exclusions_count": sum(1 for a in candidate.candidate_assets if not a.in_scope),
            "safe_harbor": candidate.safe_harbor,
        },
        "compiled_at": now,
        **({"execution_constraints": dict(execution_constraints)} if execution_constraints else {}),
    }

    policy = ProgramPolicy(
        program=candidate.program,
        policy_version=candidate.policy_version,
        scope_version=candidate.scope_version,
        authorization_source=f"human_approved:{approval.approver_id}:{candidate.policy_hash[:12]}",
        rules=tuple(rules),
        platform="bugbounty_ai",
        safe_harbor=candidate.safe_harbor,
        allowed_actions=frozenset(allowed_actions),
        forbidden_actions=frozenset(forbidden_actions),
        metadata=metadata,
    )

    if store is not None:
        store.save(policy)

    if audit is not None:
        audit.record(
            Actor.HUMAN,
            "scope.policy_activated",
            session_id=None,
            details=redact(
                {
                    "program": policy.program,
                    "policy_version": policy.policy_version,
                    "scope_version": policy.scope_version,
                    "candidate_hash": candidate.policy_hash,
                    "policy_hash": candidate.policy_hash,
                    "compiled_policy_hash": compiled_hash,
                    "previous_state": candidate.lifecycle_state.value,
                    "new_state": PolicyLifecycleState.ACTIVE.value,
                    "approver_id": approval.approver_id,
                    "authorization_attestation_ref": user_attestation.user_id if user_attestation else None,
                    "timestamp": now,
                    "reason": "human_approval",
                    "rules_count": len(policy.rules),
                }
            ),
        )

    return policy


def check_source_freshness(active_policy: ProgramPolicy, current_source_hash: str) -> bool:
    """Return True if the source content hash matches the active policy, False if stale."""
    if not active_policy.metadata:
        return False
    active_source_hash = active_policy.metadata.get("source_content_hash")
    if not active_source_hash:
        return False
    return active_source_hash == current_source_hash


def verify_policy_toctou(
    active_policy: ProgramPolicy,
    expected_version: str,
    expected_hash: str | None = None,
) -> bool:
    """Verify that execution is occurring against an active, non-stale policy version and hash."""
    if active_policy.policy_version != expected_version:
        return False

    if not active_policy.metadata:
        return True

    state = active_policy.metadata.get("lifecycle_state")
    if state != PolicyLifecycleState.ACTIVE.value:
        return False

    constraints = active_policy.metadata.get("execution_constraints")
    if constraints:
        approval = active_policy.metadata.get("human_approval") or {}
        actual = compute_compiled_policy_hash(
            candidate_hash=active_policy.metadata.get("candidate_hash"),
            approver_id=approval.get("approver_id"),
            scope_rules=tuple((r.kind.value,r.value,r.in_scope) for r in active_policy.rules),
            allowed_actions=tuple(active_policy.allowed_actions), forbidden_actions=tuple(active_policy.forbidden_actions),
            scope_narrowing=approval.get("scope_narrowing"), execution_constraints=constraints)
        if actual != active_policy.metadata.get("compiled_policy_hash"):
            return False
    if expected_hash is not None:
        candidate_h = active_policy.metadata.get("candidate_hash") or active_policy.metadata.get("policy_hash")
        compiled_h = active_policy.metadata.get("compiled_policy_hash")
        if expected_hash not in (candidate_h, compiled_h):
            return False

    return True


def mark_policy_stale(
    active_policy: ProgramPolicy,
    store: ProgramStore | None = None,
    audit: Any | None = None,
) -> ProgramPolicy:
    """Mark an active policy as STALE due to upstream source change."""
    now = utc_now_iso()
    new_meta = dict(active_policy.metadata or {})
    new_meta["lifecycle_state"] = PolicyLifecycleState.STALE.value
    new_meta["stale_at"] = now
    hist = list(new_meta.get("history") or [])
    hist.append({
        "state": PolicyLifecycleState.STALE.value,
        "transitioned_at": now,
        "reason": "upstream_source_drift",
    })
    new_meta["history"] = hist

    stale_policy = ProgramPolicy(
        program=active_policy.program,
        policy_version=active_policy.policy_version,
        scope_version=active_policy.scope_version,
        authorization_source=active_policy.authorization_source,
        rules=active_policy.rules,
        platform=active_policy.platform,
        safe_harbor=active_policy.safe_harbor,
        allowed_actions=active_policy.allowed_actions,
        forbidden_actions=active_policy.forbidden_actions,
        metadata=new_meta,
    )

    if store is not None:
        store.save(stale_policy)

    if audit is not None:
        cand_hash = active_policy.metadata.get("candidate_hash") or active_policy.metadata.get("policy_hash")
        comp_hash = active_policy.metadata.get("compiled_policy_hash")
        app_id = (active_policy.metadata.get("human_approval") or {}).get("approver_id")
        att_ref = (active_policy.metadata.get("user_attestation") or {}).get("user_id")
        audit.record(
            Actor.SYSTEM,
            "scope.policy_marked_stale",
            session_id=None,
            details=redact(
                {
                    "program": active_policy.program,
                    "policy_version": active_policy.policy_version,
                    "scope_version": active_policy.scope_version,
                    "candidate_hash": cand_hash,
                    "compiled_policy_hash": comp_hash,
                    "previous_state": active_policy.metadata.get("lifecycle_state", PolicyLifecycleState.ACTIVE.value),
                    "new_state": PolicyLifecycleState.STALE.value,
                    "approver_id": app_id,
                    "authorization_attestation_ref": att_ref,
                    "timestamp": now,
                    "reason": "upstream_source_drift",
                }
            ),
        )

    return stale_policy


def mark_policy_superseded(
    active_policy: ProgramPolicy,
    superseding_policy_version: str,
    superseding_policy_hash: str,
    store: ProgramStore | None = None,
    audit: Any | None = None,
) -> ProgramPolicy:
    """Mark an active policy as SUPERSEDED by a newer approved policy version."""
    now = utc_now_iso()
    new_meta = dict(active_policy.metadata or {})
    new_meta["lifecycle_state"] = PolicyLifecycleState.SUPERSEDED.value
    new_meta["superseded_at"] = now
    new_meta["superseded_by_version"] = superseding_policy_version
    new_meta["superseded_by_hash"] = superseding_policy_hash
    hist = list(new_meta.get("history") or [])
    hist.append({
        "state": PolicyLifecycleState.SUPERSEDED.value,
        "transitioned_at": now,
        "reason": f"superseded_by_{superseding_policy_version}",
        "superseded_by_hash": superseding_policy_hash,
    })
    new_meta["history"] = hist

    superseded_policy = ProgramPolicy(
        program=active_policy.program,
        policy_version=active_policy.policy_version,
        scope_version=active_policy.scope_version,
        authorization_source=active_policy.authorization_source,
        rules=active_policy.rules,
        platform=active_policy.platform,
        safe_harbor=active_policy.safe_harbor,
        allowed_actions=active_policy.allowed_actions,
        forbidden_actions=active_policy.forbidden_actions,
        metadata=new_meta,
    )

    if store is not None:
        store.save(superseded_policy)

    if audit is not None:
        cand_hash = active_policy.metadata.get("candidate_hash") or active_policy.metadata.get("policy_hash")
        comp_hash = active_policy.metadata.get("compiled_policy_hash")
        app_id = (active_policy.metadata.get("human_approval") or {}).get("approver_id")
        att_ref = (active_policy.metadata.get("user_attestation") or {}).get("user_id")
        audit.record(
            Actor.SYSTEM,
            "scope.policy_marked_superseded",
            session_id=None,
            details=redact(
                {
                    "program": active_policy.program,
                    "policy_version": active_policy.policy_version,
                    "scope_version": active_policy.scope_version,
                    "candidate_hash": cand_hash,
                    "compiled_policy_hash": comp_hash,
                    "previous_state": active_policy.metadata.get("lifecycle_state", PolicyLifecycleState.ACTIVE.value),
                    "new_state": PolicyLifecycleState.SUPERSEDED.value,
                    "approver_id": app_id,
                    "authorization_attestation_ref": att_ref,
                    "superseded_by_version": superseding_policy_version,
                    "superseded_by_hash": superseding_policy_hash,
                    "timestamp": now,
                    "reason": f"superseded_by_{superseding_policy_version}",
                }
            ),
        )

    return superseded_policy
