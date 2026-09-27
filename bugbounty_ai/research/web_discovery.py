"""Deterministic web discovery (Step 11) -- FETCH is elsewhere; this is PARSE.

Given a source URL and an already-fetched, bounded HTML body, extract the
security-relevant references a researcher would want as attack surface:

    links, script srcs, form actions + inputs, images, stylesheets,
    iframes/objects/embeds -> normalized, http/https-only endpoint candidates,
    split into same-origin and cross-origin.

Pure and offline by construction:

* no network -- it never fetches anything, and importing it opens no socket;
* no JavaScript execution -- the HTML parser reads tags as data, nothing runs;
* deterministic -- the same (url, body) always yields the same result, with
  references de-duplicated and ordered by first appearance;
* bounded -- every collection is capped, so a hostile page cannot make discovery
  allocate without end;
* NOT a scope decision -- "this URL exists" is all a candidate means. Whether it
  may be fetched stays with the authorization/scope gates, upstream of any real
  request. Cross-origin references are recorded, never followed.

Only http:// and https:// survive normalization. javascript:, data:, file:,
blob:, mailto:, about: and malformed references are dropped.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

# Bounds. Generous for a real page, small enough that discovery cannot be turned
# into a memory-exhaustion vector by a hostile response.
MAX_PER_KIND = 500        # links / scripts / assets, per kind
MAX_FORMS = 100
MAX_INPUTS_PER_FORM = 100
MAX_ENDPOINT_CANDIDATES = 1000
MAX_URL_LEN = 2048

_ALLOWED_SCHEMES = ("http", "https")
# Reference-bearing attributes per tag we care about.
_ASSET_TAGS = {
    "img": "src", "link": "href", "iframe": "src",
    "object": "data", "embed": "src", "audio": "src",
    "video": "src", "source": "src",
}


@dataclass(frozen=True)
class FormField:
    """One form control. `name`/`type` are page-authored DATA, never executed."""
    tag: str                 # input | textarea | select | button
    name: str | None
    type: str | None


@dataclass(frozen=True)
class DiscoveredForm:
    action: str | None       # normalized http/https URL, or None (self-post)
    method: str              # GET / POST (upper); defaults to GET
    fields: tuple[FormField, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DiscoveryResult:
    """Everything parsed from one HTML artifact. All collections are bounded
    and de-duplicated; nothing here is a permission to act."""
    source_url: str
    links: tuple[str, ...] = field(default_factory=tuple)
    scripts: tuple[str, ...] = field(default_factory=tuple)
    stylesheets: tuple[str, ...] = field(default_factory=tuple)
    images: tuple[str, ...] = field(default_factory=tuple)
    frames: tuple[str, ...] = field(default_factory=tuple)   # iframe/object/embed
    forms: tuple[DiscoveredForm, ...] = field(default_factory=tuple)
    endpoint_candidates: tuple[str, ...] = field(default_factory=tuple)
    same_origin: tuple[str, ...] = field(default_factory=tuple)
    cross_origin: tuple[str, ...] = field(default_factory=tuple)

    def counts(self) -> dict[str, int]:
        return {
            "links": len(self.links), "scripts": len(self.scripts),
            "stylesheets": len(self.stylesheets), "images": len(self.images),
            "frames": len(self.frames), "forms": len(self.forms),
            "endpoint_candidates": len(self.endpoint_candidates),
            "same_origin": len(self.same_origin),
            "cross_origin": len(self.cross_origin),
        }


def normalize_url(base: str, ref: str | None) -> str | None:
    """Resolve `ref` against `base` and keep it only if it is a well-formed
    http/https URL. Returns None for every other scheme or a malformed ref.

    javascript:, data:, file:, blob:, mailto:, about:, tel: and fragments/empty
    refs are dropped -- they are not endpoints. A URL longer than MAX_URL_LEN is
    dropped rather than stored.
    """
    if ref is None:
        return None
    ref = ref.strip()
    if not ref or ref.startswith("#"):
        return None
    # Reject dangerous/irrelevant schemes BEFORE resolving, so a scheme on the
    # ref itself cannot slip through urljoin.
    lowered = ref.lower()
    for bad in ("javascript:", "data:", "file:", "blob:", "mailto:", "about:",
                "tel:", "vbscript:"):
        if lowered.startswith(bad):
            return None
    if any(ch < " " or ch == "\x7f" for ch in ref):     # control chars
        return None
    try:
        resolved = urljoin(base, ref)
        parts = urlsplit(resolved)
    except ValueError:
        return None
    if parts.scheme not in _ALLOWED_SCHEMES or not parts.hostname:
        return None
    # Drop the fragment; keep query (it can carry endpoint parameters).
    normalized = resolved.split("#", 1)[0]
    if not normalized or len(normalized) > MAX_URL_LEN:
        return None
    return normalized


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return (parts.scheme, (parts.hostname or "").lower(), parts.port)


class _RefCollector(HTMLParser):
    """Collects raw references from tags. Reads only attributes -- no script is
    ever executed, and text content is ignored."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []
        self.images: list[str] = []
        self.frames: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): v for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and a.get("href"):
            # A stylesheet if rel says so; otherwise a generic asset link.
            rel = (a.get("rel") or "").lower()
            (self.stylesheets if "stylesheet" in rel else self.images).append(a["href"])
        elif tag == "img" and a.get("src"):
            self.images.append(a["src"])
        elif tag in ("iframe", "object", "embed", "source", "audio", "video"):
            ref = a.get(_ASSET_TAGS.get(tag, "src"))
            if ref:
                self.frames.append(ref)
        elif tag == "form":
            self._form = {"action": a.get("action"),
                          "method": (a.get("method") or "GET").upper(),
                          "fields": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button"):
            if self._form is not None and len(self._form["fields"]) < MAX_INPUTS_PER_FORM:
                self._form["fields"].append(
                    (tag, a.get("name"), a.get("type")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def _dedupe(values: list[str], base: str, cap: int) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        url = normalize_url(base, raw)
        if url is None or url in seen:
            continue
        seen.add(url)
        out.append(url)
        if len(out) >= cap:
            break
    return tuple(out)


def discover(source_url: str, body: str) -> DiscoveryResult:
    """Parse an HTML body into a bounded, deterministic DiscoveryResult.

    `body` must already be bounded text (the transport enforces the size cap and
    only decodes text content). This function never fetches, never follows a
    reference, and never runs script.
    """
    parser = _RefCollector()
    try:
        parser.feed(body or "")
        parser.close()
    except Exception:  # noqa: BLE001 - a malformed page yields what parsed so far
        pass

    links = _dedupe(parser.links, source_url, MAX_PER_KIND)
    scripts = _dedupe(parser.scripts, source_url, MAX_PER_KIND)
    stylesheets = _dedupe(parser.stylesheets, source_url, MAX_PER_KIND)
    images = _dedupe(parser.images, source_url, MAX_PER_KIND)
    frames = _dedupe(parser.frames, source_url, MAX_PER_KIND)

    forms: list[DiscoveredForm] = []
    for raw in parser.forms[:MAX_FORMS]:
        action = normalize_url(source_url, raw["action"]) if raw["action"] else None
        fields = tuple(FormField(tag=t, name=n, type=ty) for (t, n, ty) in raw["fields"])
        forms.append(DiscoveredForm(action=action, method=raw["method"], fields=fields))

    # Endpoint candidates: links + script srcs + form actions, de-duplicated in
    # first-appearance order. Assets (images/styles/frames) are recorded but are
    # not treated as endpoints to test.
    candidates: list[str] = []
    seen: set[str] = set()
    for url in (*links, *scripts, *(f.action for f in forms if f.action)):
        if url not in seen:
            seen.add(url)
            candidates.append(url)
        if len(candidates) >= MAX_ENDPOINT_CANDIDATES:
            break

    base_origin = _origin(source_url)
    same = tuple(u for u in candidates if _origin(u) == base_origin)
    cross = tuple(u for u in candidates if _origin(u) != base_origin)

    return DiscoveryResult(
        source_url=source_url, links=links, scripts=scripts,
        stylesheets=stylesheets, images=images, frames=frames, forms=tuple(forms),
        endpoint_candidates=tuple(candidates), same_origin=same, cross_origin=cross)
