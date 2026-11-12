"""Research advisor configuration (Step 17).

Local-first and local-only by default. OpenAI Responses is an explicitly
opt-in, controlled-LAB provider; production and non-LAB sessions cannot select
it. Nothing here is a secret: a provider name, model name and integer budgets.

Ollama remains user-selected through NOVA_OLLAMA_MODEL. The opt-in OpenAI LAB
provider is fixed to gpt-6.1-sol and has strict call/output ceilings; with no
provider configured the deterministic core runs alone.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from ...models.capabilities import ReasoningTier

PROVIDER_OLLAMA = "ollama"
PROVIDER_NONE = "none"
PROVIDER_OPENAI_LAB = "openai_lab"
OPENAI_LAB_MODEL = "gpt-6.1-sol"
OPENAI_LAB_INPUT_TOKEN_CAP = 12_000
# GPT-6.1 Sol's reasoning budget is included in max_output_tokens. OpenAI's
# reasoning guidance recommends reserving at least 25k tokens while evaluating.
OPENAI_LAB_OUTPUT_TOKEN_CAP = 25_000
OPENAI_LAB_CALL_CAP = 2
OPENAI_LAB_TIMEOUT_S = 120.0
OPENAI_LAB_GUIDED_PROFILE = "model_guided_choice"
OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP = 8_000
OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP = 4_096  # Includes reasoning tokens.
OPENAI_LAB_GUIDED_CALL_CAP = 2
OPENAI_LAB_GUIDED_TIMEOUT_S = 120.0
OPENAI_LAB_GUIDED_ITERATION_CAP = 3
OPENAI_LAB_GUIDED_HTTP_CAP = 2
# The owned fixed/vulnerable auth-boundary CLI task needs one source-linked
# landing observation plus its private and public controls. The separate
# independent private recheck is executed after ResearchLoop by the existing
# validator and does not consume a loop iteration.
OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP = 3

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
ENV_OPENAI_LAB_ENABLED = "NOVA_OPENAI_LAB_ENABLED"
ENV_OPENAI_LAB_PROFILE = "NOVA_OPENAI_LAB_PROFILE"

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


class AIBrainConfigError(RuntimeError):
    """The AI brain could not be configured safely. Carries no secret."""


@dataclass(frozen=True)
class AIBrainConfig:
    """Everything the AI brain needs, resolved once and frozen."""
    provider: str = PROVIDER_OLLAMA
    base_url: str = DEFAULT_BASE_URL
    model: str = ""                       # empty => brain disabled (user picks)
    openai_lab_enabled: bool = False       # explicit opt-in; no API by default
    openai_lab_profile: str = "standard"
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
        if self.provider not in (PROVIDER_OLLAMA, PROVIDER_NONE, PROVIDER_OPENAI_LAB):
            raise AIBrainConfigError(f"unsupported AI provider {self.provider!r}")
        if self.provider == PROVIDER_OPENAI_LAB and self.model not in ("", OPENAI_LAB_MODEL):
            raise AIBrainConfigError("the LAB OpenAI provider is fixed to gpt-6.1-sol")
        if self.provider == PROVIDER_OPENAI_LAB:
            if self.openai_lab_profile == "standard":
                if self.max_output_tokens != OPENAI_LAB_OUTPUT_TOKEN_CAP:
                    raise AIBrainConfigError("the standard LAB OpenAI output cap is fixed at 25000 tokens, including reasoning")
                call_cap, timeout_cap = OPENAI_LAB_CALL_CAP, OPENAI_LAB_TIMEOUT_S
            elif self.openai_lab_profile == OPENAI_LAB_GUIDED_PROFILE:
                if self.max_output_tokens != OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP:
                    raise AIBrainConfigError("the model-guided local lab output cap is fixed at 4096 tokens, including reasoning")
                call_cap, timeout_cap = OPENAI_LAB_GUIDED_CALL_CAP, OPENAI_LAB_GUIDED_TIMEOUT_S
            else:
                raise AIBrainConfigError("unsupported OpenAI LAB profile")
            if self.max_consultations > call_cap:
                raise AIBrainConfigError("OpenAI LAB consultation cap exceeded for profile")
            if self.timeout_s > timeout_cap:
                raise AIBrainConfigError("the LAB OpenAI per-request timeout may not exceed 120 seconds")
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
        """Provider opt-in is explicit; otherwise the deterministic core runs alone."""
        if self.provider == PROVIDER_OLLAMA:
            return bool(self.model.strip())
        if self.provider == PROVIDER_OPENAI_LAB:
            return self.openai_lab_enabled
        return False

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
        provider = (os.environ.get(ENV_PROVIDER) or PROVIDER_OLLAMA).strip().lower()
        model = (OPENAI_LAB_MODEL if provider == PROVIDER_OPENAI_LAB
                 else (os.environ.get(ENV_MODEL) or "").strip())
        openai_lab_enabled = (os.environ.get(ENV_OPENAI_LAB_ENABLED, "0").strip().lower()
                              in ("1", "true", "yes", "on"))
        openai_lab = provider == PROVIDER_OPENAI_LAB
        openai_lab_profile = (os.environ.get(ENV_OPENAI_LAB_PROFILE) or "standard").strip()
        guided_profile = openai_lab_profile == OPENAI_LAB_GUIDED_PROFILE
        output_default = (OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP if guided_profile
                          else OPENAI_LAB_OUTPUT_TOKEN_CAP if openai_lab else 768)
        calls_default = (OPENAI_LAB_GUIDED_CALL_CAP if guided_profile
                         else OPENAI_LAB_CALL_CAP if openai_lab else 3)
        return cls(
            provider=provider,
            base_url=os.environ.get(ENV_BASE_URL) or DEFAULT_BASE_URL,
            model=model,
            openai_lab_enabled=openai_lab_enabled,
            openai_lab_profile=openai_lab_profile,
            timeout_s=_float(ENV_TIMEOUT, OPENAI_LAB_TIMEOUT_S if openai_lab else 60.0),
            max_output_tokens=_int(ENV_MAX_OUTPUT, output_default),
            context_max_chars=_int(ENV_CONTEXT_MAX_CHARS, 12000),
            allow_remote=allow_remote,
            max_consultations=_int(ENV_MAX_CONSULTATIONS, calls_default),
            max_proposals_per_consultation=_int(ENV_MAX_PROPOSALS, 3),
            max_graph_nodes=_int(ENV_MAX_GRAPH_NODES, 40),
            max_graph_edges=_int(ENV_MAX_GRAPH_EDGES, 40),
            max_findings=_int(ENV_MAX_FINDINGS, 20),
        )
