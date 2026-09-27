"""Outbound read-only DTOs for the desktop UI (MVP step 1).

Every DTO is a frozen dataclass of JSON-safe primitives (str / int / bool /
None) and tuples of other DTOs. No engine domain object, enum, store, database
connection or callable crosses this boundary, so the UI can never reach
ResearchLoop, ExperimentRunner, ToolAdapter, an executor, the Keychain or vmrun
through a returned value.

Field names mirror the REAL domain models. Where a requested UI field does not
exist in the domain, it is either omitted or derived explicitly rather than
invented:

* `Observation` has no `status` column, so ObservationDTO carries the real
  `outcome` plus `semantics`, the Phase 6.19A classification
  (OBSERVATION_AVAILABLE / EXECUTION_SUCCESS_NO_OBSERVATION / EXECUTION_FAILURE).
* `GraphNode` has no `status` and no parent column -- parenthood lives in the
  edge table -- so AttackSurfaceItemDTO has no status, and `parent_id` is filled
  by the service from edges (None until then).
* `Hypothesis.model_confidence` is deliberately NOT exposed: it is never
  evidence and must not reach a UI that could present it as confidence.

Nothing here carries a secret: there is no credential, password, token, argv,
command, executable or filesystem-path field anywhere in this module.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ResearchSummaryDTO:
    """UI-facing summary of one research session.

    `session_state` / `research_substate` / `stop_reason` / `backend` are the
    string VALUES of the engine enums (SessionState, ResearchSubstate, LoopStop,
    ExecutionBackend), never the enum objects themselves.

    Note: the engine has no COMPLETED SessionState -- completion is a loop
    outcome. The UI therefore reads `session_state` together with
    `stop_reason`, which is None while a run is still in progress.
    """
    session_id: str
    session_state: str
    research_substate: str
    backend: str
    target_summary: str
    objective_summary: str
    created_at: str
    updated_at: str
    stop_reason: str | None = None


@dataclass(frozen=True)
class AttackSurfaceItemDTO:
    """One node of the attack-surface graph (GraphNode).

    `kind` is the NodeKind value; `name` is the node's natural_key. There is no
    status field in the domain, so none is reported. `parent_id` is derived by
    the service from graph edges. `origin` ("same"/"cross") and `discovered` are
    read from the node's attrs for Step 11+ discovered endpoints; they are
    metadata about WHERE a URL was seen, never a claim that it is reachable or
    vulnerable.
    """
    id: str
    kind: str
    name: str
    reference: str | None = None
    scope_ref: str | None = None
    parent_id: str | None = None
    origin: str | None = None
    discovered: bool = False


@dataclass(frozen=True)
class HypothesisDTO:
    """A competing explanation. model_confidence is intentionally absent."""
    id: str
    statement: str
    vuln_class: str
    status: str
    priority: int
    target_ref: str | None = None


@dataclass(frozen=True)
class ExperimentDTO:
    """A planned/gated experiment. `tool_id` comes from the tool binding table
    and is None when the experiment was never bound."""
    id: str
    action_type: str
    status: str
    hypothesis_id: str | None = None
    target_ref: str | None = None
    tool_id: str | None = None
    requires_approval: bool = False


@dataclass(frozen=True)
class ObservationDTO:
    """What an executed experiment observed.

    `outcome` is the engine's real outcome token; `semantics` is the Phase
    6.19A classification, so the UI can show "executed, no security signal"
    without treating a successful process exit as a security result.
    """
    id: str
    experiment_id: str
    action_type: str
    outcome: str
    semantics: str
    created_at: str
    hypothesis_id: str | None = None


@dataclass(frozen=True)
class FindingDTO:
    """A synthesised finding. Evidence is summarised as a count, never inlined."""
    id: str
    title: str
    vuln_class: str
    status: str
    evidence_count: int = 0
    fingerprint: str | None = None
    target_ref: str | None = None


@dataclass(frozen=True)
class DiscoveryFormFieldDTO:
    """One form control discovered on a page. Page-authored DATA, never a value:
    the input NAME/TYPE are structure, and no submitted value is ever stored."""
    tag: str
    name: str | None = None
    type: str | None = None


@dataclass(frozen=True)
class DiscoveryFormDTO:
    action: str | None
    method: str
    fields: tuple[DiscoveryFormFieldDTO, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DiscoverySummaryDTO:
    """Bounded, typed projection of a discovery artifact's summary. Counts plus
    a capped list of endpoint-candidate URLs and the forms found. Nothing here
    is a finding: a discovered URL only means it appeared on the page."""
    links: int = 0
    scripts: int = 0
    stylesheets: int = 0
    images: int = 0
    frames: int = 0
    forms: int = 0
    endpoint_candidates: int = 0
    same_origin: int = 0
    cross_origin: int = 0
    endpoints: tuple[str, ...] = field(default_factory=tuple)
    forms_detail: tuple[DiscoveryFormDTO, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ArtifactDTO:
    """A web artifact for the UI (WebArtifact). Bounded metadata only.

    The response body is NEVER exposed -- there is no body field here. No header
    value, cookie, credential or token crosses this boundary; a discovery
    artifact carries the typed `discovery` summary instead of any raw content.
    """
    artifact_id: str
    kind: str                        # "http_response" | "discovery"
    source_url: str
    final_url: str | None = None
    content_type: str | None = None
    status: int | None = None
    size: int = 0
    truncated: bool = False
    created_at: str = ""
    discovery: DiscoverySummaryDTO | None = None


@dataclass(frozen=True)
class DiscoveryQueueStatsDTO:
    """Deterministic counts of the controlled discovery queue (Step 15). Real
    progress for the UI -- discovered/queued/fetched/skipped -- never fabricated.
    `cross_origin` is the count discovered but NOT fetched."""
    discovered: int = 0
    queued: int = 0
    fetched: int = 0
    skipped: int = 0
    cross_origin: int = 0


@dataclass(frozen=True)
class NextActionDTO:
    """The deterministic research-prioritization decision (Step 16): which open
    candidate is next, and the STRUCTURED reasons why.

    This is a SCHEDULING order, never a security verdict: there is no severity,
    no CVSS and no confidence field here, and `priority` answers "why look here
    before there", not "how dangerous". `reasons` are typed reason codes, not
    model-generated prose. A high priority is not authorization -- the candidate
    still faces every gate before anything runs."""
    hypothesis_id: str
    kind: str                        # "discovery" | "hypothesis"
    vuln_class: str
    status: str
    priority: int
    depth: int
    action_type: str | None = None
    target_ref: str | None = None
    canonical_url: str | None = None
    reasons: tuple[str, ...] = field(default_factory=tuple)
    candidate_count: int = 0


@dataclass(frozen=True)
class AIBrainStatusDTO:
    """Read-only status of the local AI reasoning advisor (Step 17).

    Local-only: `provider` is always a local runtime (e.g. "ollama") and no cloud
    provider, token counter, cost or usage crosses this boundary. `status` is the
    brain's typed health, never a security state -- the deterministic core stays
    safe whatever the AI status is. There is deliberately no confidence or score
    field: an AI's self-belief must never be shown as a security signal."""
    provider: str
    model: str
    status: str                      # AVAILABLE | DISABLED | UNAVAILABLE | ...
    enabled: bool = False
    detail: str = ""


@dataclass(frozen=True)
class ResearchSnapshotDTO:
    """Everything the UI needs for one render pass, in one immutable object."""
    research: ResearchSummaryDTO
    attack_surface: tuple[AttackSurfaceItemDTO, ...] = field(default_factory=tuple)
    hypotheses: tuple[HypothesisDTO, ...] = field(default_factory=tuple)
    experiments: tuple[ExperimentDTO, ...] = field(default_factory=tuple)
    observations: tuple[ObservationDTO, ...] = field(default_factory=tuple)
    findings: tuple[FindingDTO, ...] = field(default_factory=tuple)
    artifacts: tuple[ArtifactDTO, ...] = field(default_factory=tuple)
    crawl: DiscoveryQueueStatsDTO = field(default_factory=DiscoveryQueueStatsDTO)
    next_action: NextActionDTO | None = None
    ai_brain: AIBrainStatusDTO | None = None
