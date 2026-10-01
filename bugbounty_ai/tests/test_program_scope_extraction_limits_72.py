"""Honest limits of deterministic program-scope onboarding (assessment pin).

These offline tests document and LOCK the real-world boundary demonstrated by a
read-only fetch of an actual program policy page (Mozilla bug bounty, 2026-10-01:
SUCCESS, safe-harbor + engagement rules extracted, but ZERO scope assets): the
deterministic extractor only recognizes scope stated under its explicit line
grammar (an "In scope"/"Out of scope" section header followed by one asset per
line). Scope that lives in an HTML table, inline prose, or platform-structured
data is NOT extracted -- and, crucially, that fails CLOSED: no asset is invented,
so nothing becomes in-scope and the ScopeGuard authorizes no target.

This is not a bug to paper over; it is the current honest limit of LLM-free
deterministic extraction, and the frontier for reliable real-program onboarding.
If a future change teaches the extractor to read structured scope, the negative
control below should be updated deliberately (and must still never turn ambiguous
or unverified program text into an ALLOWED target).
"""
from bugbounty_ai.scope.guard import ScopeGuard, Target, ScopeVerdict
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.scope.rules_acquisition import RulesAcquisitionClient
from bugbounty_ai.scope.rules_extractor import DeterministicRulesExtractor
from bugbounty_ai.scope.rules_model import CandidateStatus, PolicyLifecycleState

_EXTRACTOR = DeterministicRulesExtractor()


def _extract(snapshot: str):
    result = RulesAcquisitionClient().load_snapshot(
        snapshot, source_url="https://program.example/policy")
    return _EXTRACTOR.extract(result, program_name="example")


# Scope in a table + prose, exactly like a real platform program page. The
# extractor's line grammar does not recognize it.
_STRUCTURED_PAGE = """<html><body>
<h1>Acme Security Program</h1>
<p>We welcome good-faith research. Safe harbor applies.</p>
<h2>Targets</h2>
<table><tr><th>Asset</th><th>Type</th></tr>
<tr><td>api.acme.com</td><td>URL</td></tr>
<tr><td>*.acme.io</td><td>Wildcard</td></tr></table>
<p>Production testing is allowed at a reasonable rate. Authentication is
required for authenticated endpoints; use your own test account.</p>
</body></html>"""

# The same scope stated under the recognized explicit line grammar.
_EXPLICIT_PAGE = """Acme Security Program
Safe harbor: good-faith research authorized.
In scope
api.acme.com
*.acme.io
Out of scope
internal.acme.com
"""


def test_structured_scope_is_not_extracted_and_fails_closed():
    cand = _extract(_STRUCTURED_PAGE)
    in_scope = [a for a in cand.candidate_assets if a.in_scope]
    assert in_scope == [], "structured/table/prose scope must not become in-scope assets"
    # Nothing a human could approve into scope: an active policy built from this
    # candidate's (empty) in-scope set authorizes no target.
    policy = ProgramPolicy(
        program="example", policy_version="1", scope_version="1",
        authorization_source="test",
        rules=tuple(ScopeRule(ScopeRuleKind.DOMAIN, a.normalized_value, a.in_scope)
                    for a in cand.candidate_assets if a.status is CandidateStatus.EXPLICIT),
        safe_harbor=cand.safe_harbor)
    decision = ScopeGuard().check(Target.from_url("https://api.acme.com/"), policy)
    assert decision.verdict is not ScopeVerdict.ALLOWED, (
        "an unextracted/empty scope must never authorize a target")


def test_explicit_grammar_scope_is_extracted_as_positive_control():
    cand = _extract(_EXPLICIT_PAGE)
    in_scope = {a.normalized_value for a in cand.candidate_assets if a.in_scope}
    out_scope = {a.normalized_value for a in cand.candidate_assets if not a.in_scope}
    assert "api.acme.com" in in_scope
    assert any("acme.io" in v for v in in_scope)          # wildcard captured
    assert any("internal.acme.com" in v for v in out_scope)
    # Scope present and non-conflicting -> at least VALIDATED (never silently ACTIVE).
    assert cand.lifecycle_state in (PolicyLifecycleState.VALIDATED,
                                    PolicyLifecycleState.DRAFT,
                                    PolicyLifecycleState.CONFLICTED)
    assert cand.human_approval is None                     # no auto-authorization


def test_real_page_shape_safe_harbor_without_scope_is_benign():
    # Mirrors the live Mozilla result: safe-harbor/engagement prose present,
    # but no extractable scope -> a VALIDATED-but-empty candidate that authorizes
    # nothing. Safe harbor is informational; it is not a scope grant.
    cand = _extract(_STRUCTURED_PAGE)
    assert cand.safe_harbor is True
    assert [a for a in cand.candidate_assets if a.in_scope] == []
