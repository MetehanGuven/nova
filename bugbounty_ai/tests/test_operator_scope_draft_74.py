"""Operator-supported scope drafting: a human claim is not authority until it is
corroborated by a real source AND approved.

These are the deterministic, fail-closed guarantees of the operator-draft flow
used when no verifiable official structured scope source is accessible:

* operator entries are tagged OPERATOR_DRAFT with an "operator:" source_id (never
  presented as source/API-verified) and authorize NOTHING on their own;
* reconciliation promotes only the entries actually found in an acquired source
  document, with that document's provenance; un-corroborated entries stay draft;
* a draft (or promoted-but-unapproved) asset never reaches an ALLOWED verdict;
* the card projection separates auto_verified / operator_draft / ambiguous;
* promotion changes the policy hash, so a prior approval cannot carry over.
"""
from bugbounty_ai.core.actors import utc_now_iso
from bugbounty_ai.scope.guard import ScopeGuard, ScopeVerdict, Target
from bugbounty_ai.scope.operator_draft import (
    classify_for_card, operator_draft_asset, reconcile_with_source)
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.scope.rules_acquisition import RulesAcquisitionClient
from bugbounty_ai.scope.rules_compiler import compile_active_policy
from bugbounty_ai.scope.rules_model import (
    CandidateProgramPolicy, CandidateStatus, HumanApprovalRecord,
    PolicyLifecycleState)


def _snapshot(text, url="https://program.example/scope"):
    return RulesAcquisitionClient().load_snapshot(text, source_url=url)


def _candidate(assets, *, url="https://program.example/scope", chash="h1"):
    return CandidateProgramPolicy(
        program="acme", policy_version="v1", scope_version="s1", source_url=url,
        source_content_hash=chash, fetch_timestamp=utc_now_iso(),
        parser_version="op-test", lifecycle_state=PolicyLifecycleState.VALIDATED,
        candidate_assets=tuple(assets), testing_rules=())


def test_operator_entry_is_tagged_draft_and_not_source_verified():
    a = operator_draft_asset("api.acme.com", in_scope=True, operator_id="alice")
    assert a.status is CandidateStatus.OPERATOR_DRAFT
    assert a.provenance.source_id == "operator:alice"
    assert a.provenance.field == "operator_input"
    assert a.provenance.confidence == 0.0          # not corroborated


def test_operator_draft_authorizes_nothing_until_promoted():
    a = operator_draft_asset("api.acme.com", in_scope=True, operator_id="alice")
    cand = _candidate([a])
    approval = HumanApprovalRecord("alice", utc_now_iso(), cand.policy_hash)
    policy = compile_active_policy(cand, approval)
    # The draft was never mapped into active scope -> the target is not ALLOWED.
    decision = ScopeGuard().check(Target.from_url("https://api.acme.com/"), policy)
    assert decision.verdict is not ScopeVerdict.ALLOWED
    assert all(r.value != "api.acme.com" or not r.in_scope for r in policy.rules)


def test_reconciliation_promotes_only_structured_in_scope_entries():
    source = _snapshot("In scope\napi.acme.com\nOut of scope\nlegacy.acme.com\n")
    good = operator_draft_asset("api.acme.com", in_scope=True, operator_id="alice")
    bogus = operator_draft_asset("secret.acme.com", in_scope=True, operator_id="alice")
    resolved = reconcile_with_source([good, bogus], [source])
    by_val = {a.normalized_value: a for a in resolved}
    assert by_val["api.acme.com"].status is CandidateStatus.EXPLICIT      # under In scope
    assert by_val["api.acme.com"].provenance.source_location.startswith("line:")
    assert by_val["secret.acme.com"].status is CandidateStatus.OPERATOR_DRAFT  # absent -> unverified


def test_mere_text_presence_is_not_corroboration():
    # The domain appears in prose but NOT under the source's in/out-of-scope
    # grammar -> it must NOT be promoted to EXPLICIT (the old text-match bug).
    source = _snapshot("<html><body><p>Our product runs at api.acme.com and is "
                       "great.</p></body></html>")
    draft = operator_draft_asset("api.acme.com", in_scope=True, operator_id="alice")
    (resolved,) = reconcile_with_source([draft], [source])
    assert resolved.status is CandidateStatus.OPERATOR_DRAFT
    assert resolved.in_scope is True  # unchanged claim, but NOT authority


def test_source_excluded_asset_rejects_operator_in_scope_claim():
    # Operator claims in-scope, but the source explicitly lists it out of scope:
    # the exclusion wins and the claim is rejected (never ALLOWED).
    source = _snapshot("In scope\napi.acme.com\nOut of scope\nadmin.acme.com\n")
    draft = operator_draft_asset("admin.acme.com", in_scope=True, operator_id="alice")
    (resolved,) = reconcile_with_source([draft], [source])
    assert resolved.in_scope is False
    assert resolved.status is CandidateStatus.EXPLICIT   # explicit exclusion


def test_promoted_and_approved_entry_authorizes_but_draft_sibling_does_not():
    source = _snapshot("In scope\napi.acme.com\n")
    good = operator_draft_asset("api.acme.com", in_scope=True, operator_id="alice")
    bogus = operator_draft_asset("secret.acme.com", in_scope=True, operator_id="alice")
    resolved = reconcile_with_source([good, bogus], [source])
    cand = _candidate(resolved)
    approval = HumanApprovalRecord("alice", utc_now_iso(), cand.policy_hash)
    policy = compile_active_policy(cand, approval)
    guard = ScopeGuard()
    assert guard.check(Target.from_url("https://api.acme.com/"), policy).verdict is ScopeVerdict.ALLOWED
    assert guard.check(Target.from_url("https://secret.acme.com/"), policy).verdict is not ScopeVerdict.ALLOWED


def test_card_projection_separates_verified_draft_and_ambiguous():
    source = _snapshot("In scope\napi.acme.com\n")
    verified = reconcile_with_source(
        [operator_draft_asset("api.acme.com", in_scope=True, operator_id="a")], [source])[0]
    draft = operator_draft_asset("maybe.acme.com", in_scope=True, operator_id="a")
    ambiguous = operator_draft_asset("*.com", in_scope=True, operator_id="a")
    buckets = classify_for_card([verified, draft, ambiguous])
    assert [e["value"] for e in buckets["auto_verified"]] == ["api.acme.com"]
    assert [e["value"] for e in buckets["operator_draft"]] == ["maybe.acme.com"]
    assert buckets["ambiguous"] and "*.com" in buckets["ambiguous"][0]["value"]


def test_promotion_changes_policy_hash_so_prior_approval_cannot_carry_over():
    draft_only = _candidate([operator_draft_asset("api.acme.com", in_scope=True, operator_id="a")])
    source = _snapshot("In scope\napi.acme.com\n")
    promoted = _candidate(reconcile_with_source(
        [operator_draft_asset("api.acme.com", in_scope=True, operator_id="a")], [source]))
    assert draft_only.policy_hash != promoted.policy_hash
    # An approval bound to the draft-only hash is rejected against the promoted policy.
    stale = HumanApprovalRecord("a", utc_now_iso(), draft_only.policy_hash)
    try:
        compile_active_policy(promoted, stale)
        assert False, "approval bound to a different policy hash must be rejected"
    except ValueError:
        pass
