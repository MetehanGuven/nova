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

from .rules_extractor import ScopeNormalizer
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


def source_asset_index(source_assets) -> dict:
    """Index source-derived assets by normalized_value -> strongest reading.

    An out-of-scope / conflicted reading dominates an in-scope one (exclusions
    win); otherwise the first reading is kept. `source_assets` are assets the
    deterministic extractor ITSELF produced from official documents (honoring
    in/out-of-scope headings, tables and conflicts) -- the structured authority a
    plain substring match must never substitute for."""
    found: dict[str, CandidateAsset] = {}
    for sa in source_assets:
        if not sa.normalized_value:
            continue
        prev = found.get(sa.normalized_value)
        if prev is None or (prev.in_scope and not sa.in_scope):
            found[sa.normalized_value] = sa
    return found


def _source_assets(acquisitions) -> dict:
    """Re-parse acquired documents and index what the extractor derives."""
    from .rules_extractor import DeterministicRulesExtractor
    extractor = DeterministicRulesExtractor()
    collected: list[CandidateAsset] = []
    for acq in acquisitions:
        if not getattr(acq, "raw_content", None):
            continue
        try:
            candidate = extractor.extract(acq, program_name=getattr(acq, "final_url", "source"))
        except Exception:
            continue
        collected.extend(candidate.candidate_assets)
    return source_asset_index(collected)


def reconcile_against_index(assets, source_index: dict) -> list[CandidateAsset]:
    """Reconcile OPERATOR_DRAFT assets against a prebuilt source-asset index.

    See reconcile_with_source for the fail-closed promotion contract. This
    variant takes the source's already-parsed structured assets (e.g. a
    candidate policy's own source-derived candidate_assets), so no document is
    re-fetched."""
    resolved: list[CandidateAsset] = []
    for asset in assets:
        if asset.status is not CandidateStatus.OPERATOR_DRAFT or not asset.normalized_value:
            resolved.append(asset)
            continue
        match = source_index.get(asset.normalized_value)
        if match is None:
            resolved.append(asset)                       # unverified -> stays draft
            continue
        if match.status is CandidateStatus.EXPLICIT and not match.in_scope:
            resolved.append(replace(asset, in_scope=False, status=CandidateStatus.EXPLICIT,
                                    provenance=match.provenance,
                                    notes="operator in-scope claim rejected: source lists this out of scope"))
            continue
        if match.status is CandidateStatus.EXPLICIT and match.in_scope == asset.in_scope:
            resolved.append(replace(asset, status=CandidateStatus.EXPLICIT,
                                    provenance=match.provenance,
                                    notes="promoted: corroborated by the source's structured scope"))
            continue
        resolved.append(replace(asset, status=CandidateStatus.AMBIGUOUS,
                                notes="source mentions this but not as an unambiguous in/out-of-scope asset"))
    return resolved


def reconcile_with_source(assets, acquisitions) -> list[CandidateAsset]:
    """Reconcile OPERATOR_DRAFT assets against the source's STRUCTURED reading.

    A plain substring match is NOT corroboration: a domain merely appearing in a
    page is not proof it is in scope. An operator draft is promoted to EXPLICIT
    only when the deterministic extractor INDEPENDENTLY derives, from an official
    source document, an EXPLICIT asset with the SAME normalized value AND the SAME
    in/out membership -- i.e. it appeared under the source's own in/out-of-scope
    grammar (section, table or membership column), not just somewhere in the text.

    Fail-closed outcomes for a draft:
      * source says EXPLICIT, same membership   -> promote to EXPLICIT (source provenance);
      * source says EXPLICIT out-of-scope        -> the operator's in-scope claim is
        rejected; the asset becomes an EXPLICIT EXCLUSION (exclusions win);
      * source says AMBIGUOUS/CONFLICTED         -> stays AMBIGUOUS (never authority);
      * source does not list it under its scope grammar -> stays OPERATOR_DRAFT.
    Non-draft assets are returned unchanged."""
    return reconcile_against_index(assets, _source_assets(acquisitions))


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
