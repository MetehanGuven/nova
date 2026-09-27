"""Capability descriptors (spec sections 66, 67, 68).

A provider advertises what it can do via ProviderCapabilities. The router reads
these -- never the provider's identity -- to make deterministic choices. Keeping
RAM footprint, cost, and allowed data classifications here (not in router code)
means a new model is a new descriptor, not a code change (requirement 11).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum

from .classification import DataClassification


class Locality(str, Enum):
    LOCAL = "LOCAL"   # runs on the host; consumes unified memory; no egress
    API = "API"       # runs remotely; consumes network + tokens; egress-gated


class ReasoningTier(IntEnum):
    """Ordered so the router can require `provider.tier >= task.min_tier`."""
    TRIVIAL = 0   # embeddings, mechanical transforms
    LIGHT = 1     # classify, summarize, simple reasoning
    MEDIUM = 2    # endpoint analysis
    STRONG = 3    # security reasoning, business logic, critical validation


@dataclass(frozen=True)
class ProviderCapabilities:
    provider_id: str
    model_id: str
    family: str
    locality: Locality
    reasoning_tier: ReasoningTier
    context_window: int
    max_output_tokens: int
    supports_generation: bool = True
    supports_embedding: bool = False
    # Which classifications this provider is permitted to receive. For LOCAL
    # providers this is typically every class (data never leaves the host). For
    # API providers it is a restricted set, and the router additionally enforces
    # NEVER_EGRESS regardless of what is declared here.
    allowed_classifications: frozenset[DataClassification] = field(
        default_factory=lambda: frozenset({DataClassification.PUBLIC})
    )
    # Approximate resident RAM in GB (LOCAL only). None for API providers.
    approx_ram_gb: float | None = None
    # Cost per 1k tokens in the provider's currency (0.0 for LOCAL).
    cost_per_1k_tokens: float = 0.0
