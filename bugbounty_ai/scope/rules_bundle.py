"""Bounded, same-origin program documents with an immutable content revision.

Links are untrusted discovery hints. They do not grant testing authority.
"""
from dataclasses import dataclass, replace
from html.parser import HTMLParser
import hashlib
import json
import re
from urllib.parse import urljoin, urlsplit, urldefrag

from .rules_acquisition import AcquisitionStatus
from .rules_extractor import ConflictAnalyzer, DeterministicRulesExtractor
from .rules_model import PolicyLifecycleState
from .rule_meaning import VERSION as MEANING_VERSION


class _RuleLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.href = None
        self.label = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.href = dict(attrs).get("href")
            self.label = []

    def handle_data(self, data):
        if self.href is not None:
            self.label.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.href is not None:
            if re.search(r"scope|rules|policy|testing|assets|targets|kapsam|kural|hedef", " ".join(self.label) + " " + self.href, re.I):
                self.links.append(self.href)
            self.href = None
            self.label = []


@dataclass(frozen=True)
class RuleBundle:
    candidate: object
    sources: tuple[dict, ...]
    revision: str


def _same_origin(a, b):
    left, right = urlsplit(a), urlsplit(b)
    return (left.scheme, left.hostname, left.port) == (right.scheme, right.hostname, right.port)


def acquire_bundle(client, program_url, *, max_documents=4, root_result=None):
    """Fetch the root and its directly linked rule pages; fail closed on any error."""
    pending = [program_url]
    seen = set()
    fetched = []
    while pending:
        url = pending.pop(0)
        if url in seen:
            continue
        if len(seen) >= max_documents:
            raise ValueError("Too many linked scope/rule documents; review them manually.")
        if not _same_origin(program_url, url):
            raise ValueError("Linked rule source has a different origin; verify its official relationship manually.")
        result = root_result if url == program_url and root_result is not None else client.fetch_rules(url)
        if result.status is not AcquisitionStatus.SUCCESS or not result.raw_content:
            raise ValueError("Program rule source is unavailable or unreadable; re-review required.")
        if not _same_origin(program_url, result.final_url):
            raise ValueError("A rule source redirects to another origin; re-review required.")
        seen.add(url)
        fetched.append(result)
        # Discovery is limited to links on the official root. Nested pages are
        # evidence, never a crawler instruction.
        if url == program_url and "<a" in result.raw_content.lower():
            parser = _RuleLinks()
            parser.feed(result.raw_content)
            for href in parser.links:
                link, _ = urldefrag(urljoin(result.final_url, href))
                if link not in seen and link not in pending:
                    pending.append(link)
    from .document_review import review_document
    records = tuple({"review": review_document(r),"url": r.source_url, "final_url": r.final_url,
                     "content_hash": r.content_hash, "fetched_at": r.fetched_at,
                     "redirect_history": list(r.redirect_history)} for r in fetched)
    acquired = {r["final_url"] for r in records} | {r["url"] for r in records}
    for record in records:
        for reference in record["review"]["references"]:
            reference["read"] = urldefrag(reference["url"])[0] in acquired
    revision = hashlib.sha256(json.dumps(
        [(r["url"], r["final_url"], r["content_hash"], r["redirect_history"]) for r in records],
        ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
    extractor = DeterministicRulesExtractor()
    parts = [extractor.extract(r, program_name=program_url) for r in fetched]
    candidate = replace(parts[0], source_content_hash=revision,
        parser_version=extractor.PARSER_VERSION + "+bundle1+" + MEANING_VERSION,
        candidate_assets=tuple(a for p in parts for a in p.candidate_assets),
        testing_rules=tuple(rule for p in parts for rule in p.testing_rules),
        source_documents=records)
    if any(r.document_metadata is not None for r in fetched):
        # Preserve exact source observations without converting platform
        # submission flags or unparsed prose to executable permissions.
        candidate = replace(candidate, candidate_assets=(), testing_rules=(),
            ambiguities=('Platform documents are observations; testing conditions are not compiled or authorized.',))
    analyzed = ConflictAnalyzer.analyze(candidate)
    conflicts = tuple(dict.fromkeys([*analyzed.conflicts, *(c for p in parts for c in p.conflicts)]))
    ambiguities = tuple(dict.fromkeys([*candidate.ambiguities, *analyzed.ambiguities, *(a for p in parts for a in p.ambiguities)]))
    candidate = replace(analyzed, conflicts=conflicts, ambiguities=ambiguities,
        lifecycle_state=PolicyLifecycleState.CONFLICTED if conflicts else analyzed.lifecycle_state)
    return RuleBundle(candidate, records, revision)


def check_bundle_revision(client, program_url, expected):
    try:
        return acquire_bundle(client, program_url).revision == expected
    except Exception:
        return False
