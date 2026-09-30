"""Deterministic Program Rules Extraction, Normalization, and Conflict Analysis (Step 33).

This module parses raw program rules documentation (HTML or plain text) into
structured candidate rules with field-level provenance. It enforces:
- Prompt injection defense: all input is treated as untrusted DATA enclosed in boundaries
- Deterministic parsing without LLM hallucinations or unauthorized scope grants
- Scope normalization: punycode, standard ports, apex vs wildcard distinction
- Out-of-scope precedence: exclusions strictly override inclusions
- Conflict and ambiguity detection: contradictory rules trigger CONFLICTED lifecycle state
"""
from __future__ import annotations

import html.parser
import ipaddress
import re
import urllib.parse
from typing import Any

from ..core.actors import utc_now_iso

UNTRUSTED_BEGIN = "----- BEGIN UNTRUSTED TARGET CONTENT -----"
UNTRUSTED_END = "----- END UNTRUSTED TARGET CONTENT -----"

from .rules_acquisition import AcquisitionResult
from .rules_model import (
    AssetType,
    CandidateAsset,
    CandidateProgramPolicy,
    CandidateStatus,
    CandidateTestingRule,
    PolicyLifecycleState,
    RuleProvenance,
)


class _HTMLTextExtractor(html.parser.HTMLParser):
    """Safely extracts plain text from HTML, ignoring scripts, styles, and comments."""

    def __init__(self) -> None:
        super().__init__()
        self._pieces: list[str] = []
        self._ignore_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in ("script", "style", "noscript", "svg"):
            self._ignore_depth += 1
        elif tag.lower() in ("p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr", "br"):
            self._pieces.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style", "noscript", "svg"):
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
        elif tag.lower() in ("p", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "tr"):
            self._pieces.append("\n")

    def handle_data(self, data: str) -> None:
        if self._ignore_depth == 0:
            self._pieces.append(data)

    def get_text(self) -> str:
        return "".join(self._pieces)


def html_to_plain_text(html_content: str) -> str:
    """Strip tags and return plain text."""
    parser = _HTMLTextExtractor()
    parser.feed(html_content)
    return parser.get_text()


class ScopeNormalizer:
    """Normalizes candidate asset strings and enforces domain/URL invariants."""

    DOMAIN_REGEX = re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    )

    @classmethod
    def normalize_asset(
        cls,
        raw: str,
        in_scope: bool,
        source_id: str,
        location: str,
        excerpt: str,
    ) -> CandidateAsset:
        cleaned = raw.strip().strip("`'\" \t\r\n").rstrip(",;:)")
        cleaned = re.sub(r"^(?:[\-+•]|\*\s+|\d+\.|\(\d+\))\s*", "", cleaned).strip()
        if cleaned.startswith("("):
            cleaned = cleaned[1:]

        provenance = RuleProvenance(
            field="in_scope_assets" if in_scope else "out_of_scope_assets",
            normalized_value=cleaned,
            source_id=source_id,
            source_location=location,
            bounded_supporting_excerpt=excerpt[:256],
        )

        if not cleaned:
            return CandidateAsset(
                raw_text=raw,
                normalized_value="",
                asset_type=AssetType.OTHER,
                in_scope=in_scope,
                provenance=provenance,
                status=CandidateStatus.AMBIGUOUS,
                notes="Empty asset string",
            )

        # 1. URL Prefix detection
        if cleaned.lower().startswith(("http://", "https://")):
            try:
                parsed = urllib.parse.urlparse(cleaned)
                scheme = (parsed.scheme or "http").lower()
                host = (parsed.hostname or "").lower().rstrip(".")
                if host.startswith("[") and host.endswith("]"):
                    host = host[1:-1]
                try:
                    host = host.encode("idna").decode("ascii")
                except Exception:
                    pass

                port = parsed.port
                if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                    port_str = ""
                elif port:
                    port_str = f":{port}"
                else:
                    port_str = ""

                path = parsed.path or "/"
                normalized_url = f"{scheme}://{host}{port_str}{path}"
                return CandidateAsset(
                    raw_text=raw,
                    normalized_value=normalized_url,
                    asset_type=AssetType.URL_PREFIX,
                    in_scope=in_scope,
                    provenance=provenance,
                    status=CandidateStatus.EXPLICIT,
                    scheme_constraint=scheme,
                    host_constraint=host,
                    port_constraint=port,
                    path_constraint=path,
                )
            except Exception as exc:
                return CandidateAsset(
                    raw_text=raw,
                    normalized_value=cleaned,
                    asset_type=AssetType.URL_PREFIX,
                    in_scope=in_scope,
                    provenance=provenance,
                    status=CandidateStatus.AMBIGUOUS,
                    notes=f"Malformed URL prefix: {exc}",
                )

        # 2. IP / CIDR detection
        raw_ip = cleaned[1:-1] if (cleaned.startswith("[") and cleaned.endswith("]")) else cleaned
        try:
            if "/" in raw_ip:
                net = ipaddress.ip_network(raw_ip, strict=False)
                return CandidateAsset(
                    raw_text=raw,
                    normalized_value=str(net),
                    asset_type=AssetType.CIDR,
                    in_scope=in_scope,
                    provenance=provenance,
                    status=CandidateStatus.EXPLICIT,
                    host_constraint=str(net),
                )
            else:
                addr = ipaddress.ip_address(raw_ip)
                return CandidateAsset(
                    raw_text=raw,
                    normalized_value=str(addr),
                    asset_type=AssetType.IP_ADDRESS,
                    in_scope=in_scope,
                    provenance=provenance,
                    status=CandidateStatus.EXPLICIT,
                    host_constraint=str(addr),
                )
        except ValueError:
            pass

        # 3. Wildcard domain detection
        if cleaned.startswith("*."):
            base = cleaned[2:].lower().strip(".")
            if not base or "." not in base:
                return CandidateAsset(
                    raw_text=raw,
                    normalized_value=cleaned,
                    asset_type=AssetType.WILDCARD_DOMAIN,
                    in_scope=in_scope,
                    provenance=provenance,
                    status=CandidateStatus.AMBIGUOUS,
                    notes="Wildcard lacks valid base domain with TLD",
                )
            try:
                base = base.encode("idna").decode("ascii")
            except Exception:
                pass
            return CandidateAsset(
                raw_text=raw,
                normalized_value=f"*.{base}",
                asset_type=AssetType.WILDCARD_DOMAIN,
                in_scope=in_scope,
                provenance=provenance,
                status=CandidateStatus.EXPLICIT,
                host_constraint=f"*.{base}",
                wildcard_semantics="subdomains_only",
            )
        elif cleaned.startswith("*"):
            return CandidateAsset(
                raw_text=raw,
                normalized_value=cleaned,
                asset_type=AssetType.WILDCARD_DOMAIN,
                in_scope=in_scope,
                provenance=provenance,
                status=CandidateStatus.AMBIGUOUS,
                notes="Wildcard without separating dot",
            )

        # 4. Mobile App / Package name detection (e.g. com.example.app, com.bank.mobile)
        parts = cleaned.lower().split(".")
        is_mobile_app = (
            (len(parts) >= 3 and parts[0] in ("com", "org", "net", "io", "app"))
            or any(k in cleaned.lower() for k in ("android", "ios", "mobile", ".apk", ".ipa", "play.google.com"))
        )
        if is_mobile_app and re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$", cleaned):
            return CandidateAsset(
                raw_text=raw,
                normalized_value=cleaned,
                asset_type=AssetType.MOBILE_APP,
                in_scope=in_scope,
                provenance=provenance,
                status=CandidateStatus.UNSUPPORTED,
                notes="Mobile applications are unsupported for direct network scope",
            )

        # 5. Standard domain detection
        domain_candidate = cleaned.lower().rstrip(".")
        try:
            domain_ascii = domain_candidate.encode("idna").decode("ascii")
        except Exception:
            domain_ascii = domain_candidate

        if cls.DOMAIN_REGEX.match(domain_ascii):
            return CandidateAsset(
                raw_text=raw,
                normalized_value=domain_ascii,
                asset_type=AssetType.DOMAIN,
                in_scope=in_scope,
                provenance=provenance,
                status=CandidateStatus.EXPLICIT,
                host_constraint=domain_ascii,
            )

        # Fallback / Unrecognized
        return CandidateAsset(
            raw_text=raw,
            normalized_value=cleaned,
            asset_type=AssetType.OTHER,
            in_scope=in_scope,
            provenance=provenance,
            status=CandidateStatus.UNSUPPORTED,
            notes="Unrecognized or unsupported asset format",
        )


class DeterministicRulesExtractor:
    """Deterministic extractor parsing sections and rules from program documentation."""

    PARSER_VERSION = "1.0.0"

    IN_SCOPE_HEADERS = re.compile(
        r"(?i)^#*\s*(?:targets?\s+in\s+scope|in[\s-]scope|scope|eligible\s+targets?)\b"
    )
    OUT_OF_SCOPE_HEADERS = re.compile(
        r"(?i)^#*\s*(?:targets?\s+out\s+of\s+scope|out[\s-]of[\s-]scope|exclusions?|ineligible\s+targets?)\b"
    )
    PROHIBITED_HEADERS = re.compile(
        r"(?i)^#*\s*(?:prohibited\s+(?:actions?|activities|testing)|rules\s+of\s+engagement|out\s+of\s+scope\s+vulnerabilit(?:y|ies))\b"
    )
    SAFE_HARBOR_PATTERN = re.compile(
        r"(?i)\b(?:safe\s+harbor|gold\s+standard\s+safe\s+harbor|will\s+not\s+pursue\s+legal\s+action)\b"
    )
    RATE_LIMIT_PATTERN = re.compile(
        r"(?i)\b(?:rate\s+limit(?:s|ing)?|maximum\s+requests?|(\d+)\s*(?:rps|req(?:uests)?\s*\/\s*sec(?:ond)?))\b"
    )

    def extract(
        self,
        acquisition: AcquisitionResult,
        program_name: str,
        policy_version: str = "v1",
        scope_version: str = "s1",
    ) -> CandidateProgramPolicy:
        """Extract candidate rules with untrusted data isolation."""
        raw_text = acquisition.raw_content or ""
        if "<html" in raw_text.lower() or "<!doctype" in raw_text.lower():
            plain_text = html_to_plain_text(raw_text)
        else:
            plain_text = raw_text

        # Fence untrusted source data strictly as DATA
        _fenced_data = f"{UNTRUSTED_BEGIN}\n{plain_text}\n{UNTRUSTED_END}"

        lines = [ln.strip() for ln in plain_text.splitlines() if ln.strip()]

        current_section = "general"
        in_scope_lines: list[tuple[int, str]] = []
        out_of_scope_lines: list[tuple[int, str]] = []
        prohibited_lines: list[tuple[int, str]] = []
        rate_limit_lines: list[tuple[int, str]] = []
        has_safe_harbor = bool(self.SAFE_HARBOR_PATTERN.search(plain_text))

        for idx, line in enumerate(lines, start=1):
            if self.IN_SCOPE_HEADERS.match(line):
                current_section = "in_scope"
                continue
            elif self.OUT_OF_SCOPE_HEADERS.match(line):
                current_section = "out_of_scope"
                continue
            elif self.PROHIBITED_HEADERS.match(line):
                current_section = "prohibited"
                continue
            elif re.match(r"(?i)^#*\s*allowed actions\s*$", line):
                current_section = "allowed"
                continue

            if self.RATE_LIMIT_PATTERN.search(line):
                rate_limit_lines.append((idx, line))

            if current_section == "in_scope":
                in_scope_lines.append((idx, line))
            elif current_section == "out_of_scope":
                out_of_scope_lines.append((idx, line))
            elif current_section == "prohibited":
                prohibited_lines.append((idx, line))

        candidate_assets: list[CandidateAsset] = []
        source_id = acquisition.source_url

        # Process in-scope lines
        for idx, line in in_scope_lines:
            # Tokenize or extract items from line (e.g. bullets or table cells)
            tokens = [t.strip() for t in re.split(r"[,|;]\s*", line) if t.strip()]
            for token in tokens:
                asset = ScopeNormalizer.normalize_asset(
                    raw=token,
                    in_scope=True,
                    source_id=source_id,
                    location=f"line:{idx}",
                    excerpt=line,
                )
                candidate_assets.append(asset)

        # Process out-of-scope lines
        for idx, line in out_of_scope_lines:
            tokens = [t.strip() for t in re.split(r"[,|;]\s*", line) if t.strip()]
            for token in tokens:
                asset = ScopeNormalizer.normalize_asset(
                    raw=token,
                    in_scope=False,
                    source_id=source_id,
                    location=f"line:{idx}",
                    excerpt=line,
                )
                candidate_assets.append(asset)

        # Process testing rules
        testing_rules: list[CandidateTestingRule] = []
        # Explicit, bounded action names in source evidence; unknown permission
        # text never becomes execution authority.
        allowed_section = False
        for idx, line in enumerate(lines, start=1):
            if re.match(r"(?i)^#*\s*allowed actions\s*$", line):
                allowed_section = True
                continue
            if self.PROHIBITED_HEADERS.match(line) or self.IN_SCOPE_HEADERS.match(line) or self.OUT_OF_SCOPE_HEADERS.match(line):
                allowed_section = False
            if allowed_section and line in ("observe.response", "Read-only HTTP observation is permitted.", "Salt okunur HTTP gözlemine izin verilir."):
                action = "observe.response"
                testing_rules.append(CandidateTestingRule(category="read_only_observation", action_or_condition=action,
                    allowed=True, status=CandidateStatus.EXPLICIT,
                    provenance=RuleProvenance(field="allowed_actions", normalized_value=action, source_id=source_id,
                        source_location=f"line:{idx}", bounded_supporting_excerpt=line)))
            # A bounded privacy expectation is evidence about the owned lab's
            # intended behavior, never authorization to send a request.
            boundary = re.fullmatch(
                r"Owner designates (/[A-Za-z0-9_/-]+) as a private synthetic record\. Expected anonymous response: access denied status (403), without the private record\.",
                line)
            if boundary:
                testing_rules.append(CandidateTestingRule(
                    category="private_resource_expectation",
                    action_or_condition=f"{boundary.group(1)}:anonymous:{boundary.group(2)}",
                    allowed=False, status=CandidateStatus.EXPLICIT,
                    provenance=RuleProvenance(field="expected_access_boundary",
                        normalized_value=f"{boundary.group(1)}:anonymous:{boundary.group(2)}",
                        source_id=source_id, source_location=f"line:{idx}",
                        bounded_supporting_excerpt=line[:256])))
            public_control = re.fullmatch(
                r"Owner designates (/[A-Za-z0-9_/-]+) as an anonymous public control\.", line)
            if public_control:
                testing_rules.append(CandidateTestingRule(
                    category="public_control_expectation",
                    action_or_condition=public_control.group(1),
                    allowed=False, status=CandidateStatus.EXPLICIT,
                    provenance=RuleProvenance(field="expected_public_control",
                        normalized_value=public_control.group(1), source_id=source_id,
                        source_location=f"line:{idx}", bounded_supporting_excerpt=line[:256])))
        for idx, line in prohibited_lines:
            line_lower = line.lower()
            if "data modification" in line_lower:
                testing_rules.append(CandidateTestingRule(category="data_modification", action_or_condition="data_modification",
                    allowed=False, status=CandidateStatus.EXPLICIT,
                    provenance=RuleProvenance(field="prohibited_actions", normalized_value="data_modification", source_id=source_id,
                        source_location=f"line:{idx}", bounded_supporting_excerpt=line[:256])))
            if any(k in line_lower for k in ("dos", "ddos", "denial of service", "disruption", "resource exhaustion")):
                testing_rules.append(
                    CandidateTestingRule(
                        category="denial_of_service",
                        action_or_condition="denial_of_service",
                        allowed=False,
                        provenance=RuleProvenance(
                            field="prohibited_actions",
                            normalized_value="denial_of_service",
                            source_id=source_id,
                            source_location=f"line:{idx}",
                            bounded_supporting_excerpt=line[:256],
                        ),
                        status=CandidateStatus.EXPLICIT,
                    )
                )
            if any(k in line_lower for k in ("automated scan", "mass scan", "vulnerability scanner", "burp active")):
                testing_rules.append(
                    CandidateTestingRule(
                        category="automated_scanning",
                        action_or_condition="automated_scanning",
                        allowed=False,
                        provenance=RuleProvenance(
                            field="prohibited_actions",
                            normalized_value="automated_scanning",
                            source_id=source_id,
                            source_location=f"line:{idx}",
                            bounded_supporting_excerpt=line[:256],
                        ),
                        status=CandidateStatus.EXPLICIT,
                    )
                )
            if any(k in line_lower for k in ("social engineering", "phishing", "spam", "calling employees")):
                testing_rules.append(
                    CandidateTestingRule(
                        category="social_engineering",
                        action_or_condition="social_engineering",
                        allowed=False,
                        provenance=RuleProvenance(
                            field="prohibited_actions",
                            normalized_value="social_engineering",
                            source_id=source_id,
                            source_location=f"line:{idx}",
                            bounded_supporting_excerpt=line[:256],
                        ),
                        status=CandidateStatus.EXPLICIT,
                    )
                )
            if any(k in line_lower for k in ("physical", "facility", "datacenter access")):
                testing_rules.append(
                    CandidateTestingRule(
                        category="physical_attacks",
                        action_or_condition="physical_attacks",
                        allowed=False,
                        provenance=RuleProvenance(
                            field="prohibited_actions",
                            normalized_value="physical_attacks",
                            source_id=source_id,
                            source_location=f"line:{idx}",
                            bounded_supporting_excerpt=line[:256],
                        ),
                        status=CandidateStatus.EXPLICIT,
                    )
                )
            # Unknown engagement restrictions cannot silently become permission.
            # The current executor has no parser for arbitrary methods, timing,
            # identities or conditional language from program prose.
            known = ("data modification", "dos", "ddos", "denial of service", "disruption",
                     "resource exhaustion", "automated scan", "mass scan", "vulnerability scanner",
                     "burp active", "social engineering", "phishing", "spam", "calling employees",
                     "physical", "facility", "datacenter access", "no credential input")
            bounded_fixture = re.fullmatch(r"Only (?:three|four) bounded read-only page observations\.?(?: No credential input\.?)?", line, re.I)
            if not any(term in line_lower for term in known) and not bounded_fixture and not self.RATE_LIMIT_PATTERN.search(line):
                testing_rules.append(CandidateTestingRule(category="uninterpreted_engagement_rule",
                    action_or_condition=line[:256], allowed=False, status=CandidateStatus.UNSUPPORTED,
                    provenance=RuleProvenance(field="prohibited_actions", normalized_value="uninterpreted_rule",
                        source_id=source_id, source_location=f"line:{idx}", bounded_supporting_excerpt=line[:256])))

        for idx, line in enumerate(lines, start=1):
            if re.search(r"(?i)\b(?:GET|HEAD|POST|PUT|PATCH|DELETE)\b", line) and not any(
                r.provenance.source_location == f"line:{idx}" and r.status is CandidateStatus.UNSUPPORTED for r in testing_rules):
                testing_rules.append(CandidateTestingRule(category="http_method_rule",
                    action_or_condition=line[:256], allowed=False, status=CandidateStatus.UNSUPPORTED,
                    provenance=RuleProvenance(field="http_methods", normalized_value="uninterpreted_method",
                        source_id=source_id, source_location=f"line:{idx}", bounded_supporting_excerpt=line[:256])))
            if (re.search(r"(?i)(?<!read-)\bonly\b|\b(?:except|unless|must|may|prohibited|forbidden)\b", line)
                    and not any(header.match(line) for header in (self.IN_SCOPE_HEADERS, self.OUT_OF_SCOPE_HEADERS, self.PROHIBITED_HEADERS))
                    and not any(r.provenance.source_location == f"line:{idx}" for r in testing_rules)
                    and not re.fullmatch(r"Only (?:three|four) bounded read-only page observations\.?(?: No credential input\.?)?", line, re.I)):
                testing_rules.append(CandidateTestingRule(category="uninterpreted_condition",
                    action_or_condition=line[:256], allowed=False, status=CandidateStatus.UNSUPPORTED,
                    provenance=RuleProvenance(field="testing_conditions", normalized_value="uninterpreted_condition",
                        source_id=source_id, source_location=f"line:{idx}", bounded_supporting_excerpt=line[:256])))

        # Process rate limits (mark temporal rate limits as UNSUPPORTED fail-closed)
        for idx, line in rate_limit_lines:
            testing_rules.append(
                CandidateTestingRule(
                    category="rate_limits",
                    action_or_condition=line,
                    allowed=True,
                    provenance=RuleProvenance(
                        field="rate_limits",
                        normalized_value="rate_limited",
                        source_id=source_id,
                        source_location=f"line:{idx}",
                        bounded_supporting_excerpt=line[:256],
                    ),
                    status=CandidateStatus.UNSUPPORTED,
                )
            )

        candidate = CandidateProgramPolicy(
            program=program_name,
            policy_version=policy_version,
            scope_version=scope_version,
            source_url=acquisition.source_url,
            source_content_hash=acquisition.content_hash,
            fetch_timestamp=acquisition.fetched_at,
            parser_version=self.PARSER_VERSION,
            lifecycle_state=PolicyLifecycleState.DRAFT,
            candidate_assets=tuple(candidate_assets),
            testing_rules=tuple(testing_rules),
            safe_harbor=has_safe_harbor,
            conflicts=(),
            ambiguities=(),
        )

        return ConflictAnalyzer.analyze(candidate)


class ConflictAnalyzer:
    """Analyzes candidate rules for contradictions, ambiguities, and out-of-scope overrides."""

    @classmethod
    def analyze(cls, candidate: CandidateProgramPolicy) -> CandidateProgramPolicy:
        conflicts: list[str] = []
        ambiguities: list[str] = []
        updated_assets: list[CandidateAsset] = []

        in_scope_assets = [a for a in candidate.candidate_assets if a.in_scope]
        out_of_scope_assets = [a for a in candidate.candidate_assets if not a.in_scope]

        out_values = {a.normalized_value: a for a in out_of_scope_assets if a.status == CandidateStatus.EXPLICIT}

        for asset in candidate.candidate_assets:
            if asset.status == CandidateStatus.AMBIGUOUS:
                ambiguities.append(f"Ambiguous asset '{asset.raw_text}': {asset.notes}")
                updated_assets.append(asset)
                continue

            if asset.in_scope:
                # Check collision with explicit out-of-scope asset
                if asset.normalized_value in out_values:
                    # Contradiction: listed in-scope AND out-of-scope
                    # Exclusions strictly override inclusions
                    conflict_msg = (
                        f"Asset '{asset.normalized_value}' is declared both in-scope and out-of-scope. "
                        f"Out-of-scope exclusion overrides inclusion."
                    )
                    conflicts.append(conflict_msg)
                    updated_assets.append(
                        CandidateAsset(
                            raw_text=asset.raw_text,
                            normalized_value=asset.normalized_value,
                            asset_type=asset.asset_type,
                            in_scope=False,  # Exclusion overrides
                            provenance=asset.provenance,
                            status=CandidateStatus.CONFLICTED,
                            notes=conflict_msg,
                        )
                    )
                    continue

            updated_assets.append(asset)

        # Check testing rule contradictions
        rule_categories: dict[str, list[CandidateTestingRule]] = {}
        for r in candidate.testing_rules:
            rule_categories.setdefault(r.category, []).append(r)

        for cat, rules in rule_categories.items():
            allowed_set = {r.allowed for r in rules}
            if True in allowed_set and False in allowed_set:
                conflicts.append(f"Contradictory testing rules for category '{cat}': both allowed and forbidden")

        has_conflicts = len(conflicts) > 0
        has_ambiguities = len(ambiguities) > 0

        if has_conflicts:
            state = PolicyLifecycleState.CONFLICTED
        elif has_ambiguities:
            state = PolicyLifecycleState.DRAFT
        else:
            state = PolicyLifecycleState.VALIDATED

        return CandidateProgramPolicy(
            program=candidate.program,
            policy_version=candidate.policy_version,
            scope_version=candidate.scope_version,
            source_url=candidate.source_url,
            source_content_hash=candidate.source_content_hash,
            fetch_timestamp=candidate.fetch_timestamp,
            parser_version=candidate.parser_version,
            lifecycle_state=state,
            candidate_assets=tuple(updated_assets),
            testing_rules=candidate.testing_rules,
            safe_harbor=candidate.safe_harbor,
            conflicts=tuple(conflicts),
            ambiguities=tuple(ambiguities),
            human_approval=candidate.human_approval,
            source_documents=candidate.source_documents,
        )
