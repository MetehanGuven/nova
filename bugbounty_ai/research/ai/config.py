"""Local AI Brain configuration (Step 17).

Local-first AND local-only by default. The runtime never depends on a paid cloud
LLM: the only wired provider is a LOCAL Ollama endpoint, and the endpoint must be
loopback unless a remote address is EXPLICITLY permitted. Nothing here is a
secret: a provider name, a loopback URL, a model name and integer budgets.

The model name is deliberately NOT hard-coded. The user pulls whatever local
model their hardware supports and names it via NOVA_OLLAMA_MODEL; with no model
configured the brain is simply disabled and the deterministic core runs alone.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from ...models.capabilities import ReasoningTier

PROVIDER_OLLAMA = "ollama"
PROVIDER_NONE = "none"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", ""})

ENV_PROVIDER = "NOVA_LOCAL_AI_PROVIDER"
ENV_BASE_URL = "NOVA_OLLAMA_BASE_URL"
ENV_MODEL = "NOVA_OLLAMA_MODEL"
ENV_TIMEOUT = "NOVA_AI_TIMEOUT"
ENV_MAX_OUTPUT = "NOVA_AI_MAX_OUTPUT_TOKENS"
ENV_CONTEXT_MAX_CHARS = "NOVA_AI_CONTEXT_MAX_CHARS"
ENV_ALLOW_REMOTE = "NOVA_AI_ALLOW_REMOTE"
ENV_MAX_CONSULTATIONS = "NOVA_AI_MAX_CONSULTATIONS"
ENV_MAX_PROPOSALS = "NOVA_AI_MAX_PROPOSALS_PER_CONSULTATION"
ENV_MAX_GRAPH_NODES = "NOVA_AI_MAX_GRAPH_NODES"
ENV_MAX_GRAPH_EDGES = "NOVA_AI_MAX_GRAPH_EDGES"
ENV_MAX_FINDINGS = "NOVA_AI_MAX_FINDINGS"

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


class AIBrainConfigError(RuntimeError):
    """The AI brain could not be configured safely. Carries no secret."""


@dataclass(frozen=True)
class AIBrainConfig:
    """Everything the AI brain needs, resolved once and frozen."""
    provider: str = PROVIDER_OLLAMA
    base_url: str = DEFAULT_BASE_URL
    model: str = ""                       # empty => brain disabled (user picks)
    timeout_s: float = 60.0
    health_timeout_s: float = 3.0
    max_output_tokens: int = 768
    reasoning_tier: ReasoningTier = ReasoningTier.STRONG
    allow_remote: bool = False
    max_consultations: int = 3            # Step 18: bounded adaptive consultations budget
    max_proposals_per_consultation: int = 3  # Step 20: bounded multi-action proposals per consultation
    # Step 21: bounded graph and findings context budgets
    max_graph_nodes: int = 40
    max_graph_edges: int = 40
    max_findings: int = 20
    # Step 19: typed allowlist of permitted actions for AI proposals
    allowed_action_types: frozenset[str] = frozenset({
        "observe.response",
        "compare.resource_access",
        "probe.parameter",
        "compare.role_access",
    })
    # Deterministic context budgets. Bounded so a huge session never blows the
    # prompt; the most relevant items are chosen by a stable ordering, never
    # random truncation.
    context_max_chars: int = 12000
    max_endpoints: int = 40
    max_hypotheses: int = 40
    max_observations: int = 25
    max_artifacts: int = 25
    max_candidates: int = 25

    def __post_init__(self) -> None:
        if self.provider not in (PROVIDER_OLLAMA, PROVIDER_NONE):
            raise AIBrainConfigError(
                f"unsupported local AI provider {self.provider!r}; only "
                f"{PROVIDER_OLLAMA!r} is wired (local-only)")
        host = (urlsplit(self.base_url).hostname or "").lower()
        if host not in _LOOPBACK_HOSTS and not self.allow_remote:
            # Default is loopback-only. A remote Ollama needs an explicit opt-in
            # so target/research data never leaves the host by accident.
            raise AIBrainConfigError(
                "AI endpoint is not loopback; set NOVA_AI_ALLOW_REMOTE=1 to "
                "explicitly permit a remote local-model host")
        if self.timeout_s <= 0 or self.health_timeout_s <= 0:
            raise AIBrainConfigError("timeouts must be positive")
        if self.max_output_tokens <= 0 or self.context_max_chars <= 0:
            raise AIBrainConfigError("output/context budgets must be positive")
        if self.max_consultations <= 0:
            raise AIBrainConfigError("max_consultations must be positive")
        if self.max_proposals_per_consultation <= 0:
            raise AIBrainConfigError("max_proposals_per_consultation must be positive")
        if self.max_graph_nodes <= 0 or self.max_graph_edges <= 0 or self.max_findings <= 0:
            raise AIBrainConfigError("graph and findings budgets must be positive")
        if not self.allowed_action_types:
            raise AIBrainConfigError("allowed_action_types cannot be empty")

    @property
    def enabled(self) -> bool:
        """The brain runs only when a local provider AND a model are configured.
        With no model the deterministic core simply runs alone."""
        return self.provider == PROVIDER_OLLAMA and bool(self.model.strip())

    @classmethod
    def from_environment(cls) -> "AIBrainConfig":
        def _int(name: str, default: int) -> int:
            raw = os.environ.get(name)
            if raw is None or raw.strip() == "":
                return default
            try:
                return int(raw)
            except ValueError:
                raise AIBrainConfigError(f"{name} must be an integer") from None

        def _float(name: str, default: float) -> float:
            raw = os.environ.get(name)
            if raw is None or raw.strip() == "":
                return default
            try:
                return float(raw)
            except ValueError:
                raise AIBrainConfigError(f"{name} must be a number") from None

        allow_remote = (os.environ.get(ENV_ALLOW_REMOTE, "0").strip().lower()
                        in ("1", "true", "yes", "on"))
        return cls(
            provider=(os.environ.get(ENV_PROVIDER) or PROVIDER_OLLAMA).strip().lower(),
            base_url=os.environ.get(ENV_BASE_URL) or DEFAULT_BASE_URL,
            model=(os.environ.get(ENV_MODEL) or "").strip(),
            timeout_s=_float(ENV_TIMEOUT, 60.0),
            max_output_tokens=_int(ENV_MAX_OUTPUT, 768),
            context_max_chars=_int(ENV_CONTEXT_MAX_CHARS, 12000),
            allow_remote=allow_remote,
            max_consultations=_int(ENV_MAX_CONSULTATIONS, 3),
            max_proposals_per_consultation=_int(ENV_MAX_PROPOSALS, 3),
            max_graph_nodes=_int(ENV_MAX_GRAPH_NODES, 40),
            max_graph_edges=_int(ENV_MAX_GRAPH_EDGES, 40),
            max_findings=_int(ENV_MAX_FINDINGS, 20),
        )
