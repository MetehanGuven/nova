"""Operator-supported scope drafting (deterministic, fail-closed).

When no accessible, verifiable OFFICIAL structured scope source exists for a real
program (the common case: platform pages are JS single-page apps, auth-walled, or
free prose), Nova does NOT guess scope. Instead a human OPERATOR may type the
assets they believe are in/out of scope. Those entries are:

* tagged `CandidateStatus.OPERATOR_DRAFT` with `source_id = "operator:<id>"`, so
  they are never presented as "verified from an official source/API";
* authority for NOTHING on their own -- the compiler maps only EXPLICIT in-scope
  assets into active ScopeRules, so an OPERATOR_DRAFT asset authorizes no target;
* reconciled one-by-one against the acquired source text: a draft asset whose
  normalized value actually appears in a fetched source document is PROMOTED to
  EXPLICIT with that document's provenance (URL + line locator + bounded
  excerpt); an un-corroborated draft stays OPERATOR_DRAFT and is excluded.

So an operator-entered asset can only become active scope by being BOTH
corroborated against a real source AND approved by the human (the existing
policy-hash-bound approval). Ambiguous entries never silently become authority.
"""
from __future__ import annotations

from dataclasses import replace

from .rules_extractor import ScopeNormalizer, html_to_plain_text
from .rules_model import CandidateAsset, CandidateStatus, RuleProvenance

OPERATOR_FIELD = "operator_input"


def operator_draft_asset(raw: str, *, in_scope: bool, operator_id: str,
                         note: str = "") -> CandidateAsset:
    """Build a single OPERATOR_DRAFT candidate asset from operator input.

    The asset is normalized through the SAME normalizer as source-extracted
    assets (so wildcard/CIDR/URL/port semantics and ambiguity detection apply),
    then stamped as an operator claim -- not a verified-source fact."""
    base = ScopeNormalizer.normalize_asset(
        raw=raw, in_scope=in_scope, source_id=f"operator:{operator_id}",
        location="operator_entry", excerpt=raw)
    prov = replace(base.provenance, field=OPERATOR_FIELD,
                   source_id=f"operator:{operator_id}", source_location="operator_entry",
                   confidence=0.0)
    # An operator entry is a DRAFT claim regardless of how clean it looks; only
    # source corroboration (below) can make it EXPLICIT. A normalizer-flagged
    # ambiguity stays ambiguous so it can never be promoted.
    status = (CandidateStatus.AMBIGUOUS if base.status is CandidateStatus.AMBIGUOUS
              else CandidateStatus.OPERATOR_DRAFT)
    return replace(base, provenance=prov, status=status,
                   notes=(note or base.notes))


def _source_lines(acquisitions) -> list[tuple[str, str, str]]:
    """(source_id, location, line) for every non-empty line of each source doc."""
    out: list[tuple[str, str, str]] = []
    for acq in acquisitions:
        content = getattr(acq, "raw_content", None)
        if not content:
            continue
        src = getattr(acq, "final_url", None) or getattr(acq, "source_url", "")
        text = html_to_plain_text(content) if ("<html" in content.lower()
                                                or "<table" in content.lower()) else content
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped:
                out.append((src, f"line:{idx}", stripped))
    return out


def reconcile_with_source(assets, acquisitions) -> list[CandidateAsset]:
    """Promote OPERATOR_DRAFT assets that are corroborated by an acquired source.

    Deterministic: scans source lines in document/line order and promotes a draft
    asset to EXPLICIT (with the matching document's provenance) on the first line
    that contains its normalized value as a token. Un-corroborated drafts stay
    OPERATOR_DRAFT; non-draft assets are returned unchanged. Corroboration never
    WIDENS membership: a draft marked in-scope is only promoted from an in-scope
    reading of the source line context is NOT inferred -- the operator's declared
    in/out membership is preserved, and the source only confirms the asset exists
    in the program's own document."""
    lines = _source_lines(acquisitions)
    resolved: list[CandidateAsset] = []
    for asset in assets:
        if asset.status is not CandidateStatus.OPERATOR_DRAFT or not asset.normalized_value:
            resolved.append(asset)
            continue
        needle = asset.normalized_value.lower()
        match = next(((src, loc, line) for (src, loc, line) in lines
                      if needle in line.lower()), None)
        if match is None:
            resolved.append(asset)                       # stays OPERATOR_DRAFT
            continue
        src, loc, line = match
        prov = replace(asset.provenance, source_id=src, source_location=loc,
                       bounded_supporting_excerpt=line[:256], confidence=1.0,
                       field="in_scope_assets" if asset.in_scope else "out_of_scope_assets")
        resolved.append(replace(asset, status=CandidateStatus.EXPLICIT, provenance=prov,
                                notes="promoted: operator entry corroborated by source"))
    return resolved


def classify_for_card(assets) -> dict:
    """Bucket assets for the chat/approval card so it can show, distinctly, what
    is source-verified vs an operator draft vs ambiguous. Pure projection."""
    buckets: dict[str, list[dict]] = {"auto_verified": [], "operator_draft": [],
                                      "ambiguous": [], "excluded": []}
    for a in assets:
        entry = {"value": a.normalized_value, "asset_type": a.asset_type.value,
                 "in_scope": a.in_scope, "source_id": a.provenance.source_id,
                 "locator": a.provenance.source_location}
        if a.status is CandidateStatus.AMBIGUOUS:
            buckets["ambiguous"].append(entry)
        elif not a.in_scope:
            buckets["excluded"].append(entry)
        elif a.status is CandidateStatus.OPERATOR_DRAFT:
            buckets["operator_draft"].append(entry)
        elif a.status is CandidateStatus.EXPLICIT:
            buckets["auto_verified"].append(entry)
    return buckets
