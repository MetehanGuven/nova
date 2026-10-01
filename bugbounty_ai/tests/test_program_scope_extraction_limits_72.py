"""Deterministic program-scope onboarding: structured HTML tables + honest limits.

Prior turn pinned the gap (real pages put scope in tables -> 0 assets). This turn
teaches the extractor to read scope from HTML `<table>` layouts (the #1 structured
format in server-rendered program pages), keeping everything deterministic and
fail-closed. These tests pin the NEW capability and the REMAINING limits:

* a labelled scope table (membership column OR in/out-of-scope heading) is
  extracted through the SAME normalizer -> wildcard/CIDR/URL-prefix distinctions
  and exclusion precedence still apply;
* a table with no identifiable asset column AND no in/out label extracts nothing
  and is surfaced as an ambiguity (not VALIDATED);
* genuinely unstructured prose still extracts no scope (fail closed);
* safe harbor without scope stays benign.
"""
from bugbounty_ai.scope.guard import ScopeGuard, Target, ScopeVerdict
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.scope.rules_acquisition import RulesAcquisitionClient
from bugbounty_ai.scope.rules_extractor import DeterministicRulesExtractor
from bugbounty_ai.scope.rules_model import AssetType, CandidateStatus, PolicyLifecycleState

_EXTRACTOR = DeterministicRulesExtractor()


def _extract(snapshot: str):
    result = RulesAcquisitionClient().load_snapshot(
        snapshot, source_url="https://program.example/policy")
    return _EXTRACTOR.extract(result, program_name="example")


# A real-shaped program page: scope in a table with a membership column.
_TABLE_MEMBERSHIP = """<html><body>
<h1>Acme Security Program</h1>
<p>We welcome good-faith research. Safe harbor applies.</p>
<h2>Targets</h2>
<table>
  <tr><th>Asset</th><th>Scope</th></tr>
  <tr><td>api.acme.com</td><td>In scope</td></tr>
  <tr><td>*.acme.io</td><td>In scope</td></tr>
  <tr><td>legacy.acme.com</td><td>Out of scope</td></tr>
</table>
</body></html>"""

# Scope split across two tables under in/out-of-scope headings (no membership col).
_TABLE_HEADINGS = """<html><body>
<h2>In scope</h2>
<table><tr><th>Domain</th></tr><tr><td>api.foo.com</td></tr><tr><td>*.foo.dev</td></tr></table>
<h2>Out of scope</h2>
<table><tr><th>Domain</th></tr><tr><td>blog.foo.com</td></tr></table>
</body></html>"""


def test_table_with_membership_column_is_extracted():
    cand = _extract(_TABLE_MEMBERSHIP)
    by_val = {a.normalized_value: a for a in cand.candidate_assets}
    assert "api.acme.com" in by_val and by_val["api.acme.com"].in_scope is True
    wildcard = next(a for a in cand.candidate_assets if a.asset_type is AssetType.WILDCARD_DOMAIN)
    assert "acme.io" in wildcard.normalized_value and wildcard.in_scope is True
    assert by_val["legacy.acme.com"].in_scope is False      # out-of-scope row honored
    # Provenance points at the table row, not a vague blob.
    assert by_val["api.acme.com"].provenance.source_location.startswith("table:")
    assert cand.lifecycle_state is PolicyLifecycleState.VALIDATED
    assert cand.human_approval is None                      # never auto-authorized


def test_table_under_in_out_headings_is_extracted():
    cand = _extract(_TABLE_HEADINGS)
    in_scope = {a.normalized_value for a in cand.candidate_assets if a.in_scope}
    out_scope = {a.normalized_value for a in cand.candidate_assets if not a.in_scope}
    assert "api.foo.com" in in_scope
    assert any("foo.dev" in v for v in in_scope)            # wildcard captured
    assert "blog.foo.com" in out_scope


def test_table_same_asset_in_and_out_is_conflicted_exclusion_wins():
    cand = _extract("""<html><body><table>
      <tr><th>Asset</th><th>Eligibility</th></tr>
      <tr><td>shop.acme.com</td><td>In scope</td></tr>
      <tr><td>shop.acme.com</td><td>Out of scope</td></tr></table></body></html>""")
    assert cand.lifecycle_state is PolicyLifecycleState.CONFLICTED
    # Exclusion precedence: every surviving view of the asset is out-of-scope.
    assert all(a.in_scope is False for a in cand.candidate_assets
               if a.normalized_value == "shop.acme.com")


def test_unlabelled_table_extracts_nothing_and_is_ambiguous():
    cand = _extract("""<html><body><table>
      <tr><th>Name</th><th>Owner</th></tr>
      <tr><td>Project X</td><td>Team A</td></tr></table></body></html>""")
    assert [a for a in cand.candidate_assets if a.in_scope] == []
    assert cand.ambiguities != ()                           # surfaced for review
    assert cand.lifecycle_state is not PolicyLifecycleState.VALIDATED


def test_unstructured_prose_scope_still_fails_closed():
    # No table, no section header: scope mentioned only in a sentence. The
    # deterministic grammar must extract nothing rather than guess.
    cand = _extract("""<html><body><p>You may test our main website and its
      API as long as you are gentle. Please avoid the internal admin panel.</p>
      <p>Safe harbor applies to good-faith research.</p></body></html>""")
    in_scope = [a for a in cand.candidate_assets if a.in_scope]
    assert in_scope == []
    policy = ProgramPolicy(
        program="example", policy_version="1", scope_version="1",
        authorization_source="test",
        rules=tuple(ScopeRule(ScopeRuleKind.DOMAIN, a.normalized_value, a.in_scope)
                    for a in cand.candidate_assets if a.status is CandidateStatus.EXPLICIT),
        safe_harbor=cand.safe_harbor)
    decision = ScopeGuard().check(Target.from_url("https://www.example.com/"), policy)
    assert decision.verdict is not ScopeVerdict.ALLOWED


def test_safe_harbor_without_scope_is_benign():
    cand = _extract("""<html><body><p>Safe harbor applies to good-faith
      research.</p></body></html>""")
    assert cand.safe_harbor is True
    assert [a for a in cand.candidate_assets if a.in_scope] == []
