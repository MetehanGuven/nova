"""ModelRouter (spec sections 18, 66, 70; requirements 2b/1-13).

Deterministic provider selection. No LLM is ever consulted to choose a provider
(requirement 12). The Research Engine calls the router with a TaskType, a
DataClassification, and a payload -- never a provider name (requirement 5).

Selection pipeline (order matters):
  1. capability candidates      (registry: reasoning tier, generation/embedding)
  2. policy gate                (egress: systemic NEVER_EGRESS, then provider)  <-- BEFORE selection
  3. exclude_providers          (independence bookkeeping / caller-supplied)
  4. health                     (drop unavailable providers)
  5. independence               (validator != hypothesis producer)
  6. deterministic tie-break    (cost, then locality preference, then id)

If nothing survives, the router returns an explicit, auditable
NO_ELIGIBLE_PROVIDER decision -- it NEVER silently downgrades security or falls
back to a weaker/looser provider (requirements 8, 9). Every rejection is
recorded with a machine-readable reason so the decision is fully explainable.

This router decides DATA egress + capability fit only. It does NOT decide scope
or authorization (which target / which action) -- that is a separate layer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .capabilities import Locality
from .messages import ModelRequest
from .policy_gate import GateReason, evaluate
from .provider import ModelProvider
from .registry import ProviderRegistry
from .tasks import requirements_for


class RoutingOutcome(str, Enum):
    SELECTED = "SELECTED"
    NO_ELIGIBLE_PROVIDER = "NO_ELIGIBLE_PROVIDER"


class RejectReason(str, Enum):
    TIER_TOO_LOW = "TIER_TOO_LOW"
    MISSING_GENERATION = "MISSING_GENERATION"
    MISSING_EMBEDDING = "MISSING_EMBEDDING"
    GATE_SYSTEMIC_NEVER_EGRESS = "GATE_SYSTEMIC_NEVER_EGRESS"
    GATE_PROVIDER_NOT_PERMITTED = "GATE_PROVIDER_NOT_PERMITTED"
    EXCLUDED = "EXCLUDED"
    UNHEALTHY = "UNHEALTHY"
    INDEPENDENCE_CONFLICT = "INDEPENDENCE_CONFLICT"


@dataclass(frozen=True)
class Rejection:
    provider_id: str
    reason: RejectReason


@dataclass(frozen=True)
class RoutingDecision:
    outcome: RoutingOutcome
    task_type: str
    classification: str
    provider_id: str | None = None
    # True when the chosen provider is remote and the caller must run the
    # EgressTransformer before sending the payload (wired in 2e).
    egress_required: bool = False
    rejections: tuple[Rejection, ...] = field(default_factory=tuple)

    @property
    def selected(self) -> bool:
        return self.outcome is RoutingOutcome.SELECTED


class ModelRouter:
    def __init__(self, registry: ProviderRegistry) -> None:
        self._registry = registry

    def route(self, request: ModelRequest) -> RoutingDecision:
        spec = requirements_for(request.task_type)
        rejections: list[Rejection] = []

        # (1) capability candidates. Iterate ALL providers (not registry order-
        # dependent) so ineligible ones can be recorded with a precise reason.
        survivors: list[ModelProvider] = []
        for provider in self._registry.all():
            caps = provider.capabilities()
            pid = caps.provider_id

            if caps.reasoning_tier < spec.min_tier:
                rejections.append(Rejection(pid, RejectReason.TIER_TOO_LOW))
                continue
            if spec.needs_generation and not caps.supports_generation:
                rejections.append(Rejection(pid, RejectReason.MISSING_GENERATION))
                continue
            if spec.needs_embedding and not caps.supports_embedding:
                rejections.append(Rejection(pid, RejectReason.MISSING_EMBEDDING))
                continue

            # (2) POLICY GATE -- before any selection (requirement 4).
            gate = evaluate(caps, request.classification)
            if not gate.allowed:
                if gate.reason is GateReason.SYSTEMIC_NEVER_EGRESS:
                    rejections.append(Rejection(pid, RejectReason.GATE_SYSTEMIC_NEVER_EGRESS))
                else:
                    rejections.append(Rejection(pid, RejectReason.GATE_PROVIDER_NOT_PERMITTED))
                continue

            # (3) explicit exclusions (independence bookkeeping / caller).
            if pid in request.exclude_providers:
                rejections.append(Rejection(pid, RejectReason.EXCLUDED))
                continue

            # (5) independence: for tasks that demand a distinct reasoning path,
            # a provider named in exclude_providers is already gone above; this
            # guards the case where independence is required but no distinct
            # provider remains (handled after the loop).
            survivors.append(provider)

            # (4) health -- probe only survivors to avoid needless I/O.
        healthy: list[ModelProvider] = []
        for provider in survivors:
            if provider.health().available:
                healthy.append(provider)
            else:
                rejections.append(
                    Rejection(provider.capabilities().provider_id, RejectReason.UNHEALTHY)
                )

        # (5b) independence enforcement: if required and nothing distinct is left.
        require_independence = spec.independence_required or request.independence_required
        if require_independence and not healthy:
            # Record an independence conflict only if the sole reason we have no
            # provider is the exclusion (i.e. something was excluded).
            if any(r.reason is RejectReason.EXCLUDED for r in rejections):
                rejections.append(
                    Rejection("<independence>", RejectReason.INDEPENDENCE_CONFLICT)
                )

        if not healthy:
            return RoutingDecision(
                outcome=RoutingOutcome.NO_ELIGIBLE_PROVIDER,
                task_type=request.task_type.value,
                classification=request.classification.value,
                rejections=tuple(rejections),
            )

        # (6) deterministic tie-break. For cost-sensitive tasks prefer cheaper;
        # otherwise prefer stronger reasoning. Locality preference: for cost-
        # sensitive tasks prefer LOCAL (no tokens, no egress). Final tie-break on
        # provider_id keeps the result independent of registry insertion order.
        def sort_key(p: ModelProvider):
            c = p.capabilities()
            local_first = 0 if c.locality is Locality.LOCAL else 1
            if spec.cost_sensitive:
                return (c.cost_per_1k_tokens, local_first, -int(c.reasoning_tier), c.provider_id)
            # Heavy tasks: strongest tier first, then cheaper, then id.
            return (-int(c.reasoning_tier), c.cost_per_1k_tokens, local_first, c.provider_id)

        chosen = sorted(healthy, key=sort_key)[0]
        caps = chosen.capabilities()
        return RoutingDecision(
            outcome=RoutingOutcome.SELECTED,
            task_type=request.task_type.value,
            classification=request.classification.value,
            provider_id=caps.provider_id,
            egress_required=(caps.locality is Locality.API),
            rejections=tuple(rejections),
        )
