"""Small, source-backed read-only Browser plan for an owned loopback campaign."""

from ..scope.guard import ScopeGuard, ScopeVerdict, Target
from ..scope.rules_model import AssetType, CandidateStatus
from .commands import parse_target


def source_observation_urls(candidate, policy, target_url: str, *, limit: int = 3) -> tuple[str, ...]:
    """Select explicit same-origin URLs; the policy still gates every send.

    A prefix is observed at its literal URL only. It never expands into a scan.
    Exclusions win, and operator drafts cannot supply a request target.
    """
    base = parse_target(target_url)
    if base.scheme != "http" or base.host != "127.0.0.1" or base.port is None:
        return (target_url,)
    urls = [base.url]
    guard = ScopeGuard()
    for asset in candidate.candidate_assets:
        if asset.asset_type is not AssetType.URL_PREFIX or not asset.in_scope or asset.status is not CandidateStatus.EXPLICIT:
            continue
        try:
            parsed = parse_target(asset.normalized_value)
        except (TypeError, ValueError):
            continue
        if (parsed.scheme, parsed.host, parsed.port) != (base.scheme, base.host, base.port):
            continue
        if parsed.url in urls:
            continue
        if guard.check(Target.from_url(parsed.url), policy).verdict is not ScopeVerdict.ALLOWED:
            continue
        urls.append(parsed.url)
        if len(urls) == limit:
            break
    return tuple(urls)
