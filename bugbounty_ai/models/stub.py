"""DeterministicStubProvider (spec section 95: stubs must be labelled as stubs).

A fully deterministic, offline provider used to test the router, governor,
persistence, and (later) the Research Engine WITHOUT spending tokens or loading
a real model. Same request in => byte-identical response out. It fabricates no
security findings and claims no real capability: its model_id starts with
"stub-" and family is "stub" so nothing can mistake it for a real model.
"""
from __future__ import annotations

import hashlib
import json

from .capabilities import Locality, ProviderCapabilities, ReasoningTier
from .classification import DataClassification
from .messages import ModelRequest, ModelResponse, TokenUsage
from .provider import ModelProvider, ProviderHealth


def _stable_text(request: ModelRequest) -> str:
    basis = {
        "task": request.task_type.value,
        "messages": [(m.role, m.content) for m in request.messages],
        "inputs": list(request.inputs),
    }
    digest = hashlib.sha256(
        json.dumps(basis, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return f"[stub:{request.task_type.value}] deterministic-output {digest[:16]}"


def _stable_embedding(text: str, dims: int = 8) -> tuple[float, ...]:
    h = hashlib.sha256(text.encode("utf-8")).digest()
    # Map bytes to stable floats in [0, 1); purely deterministic, not semantic.
    return tuple(h[i] / 255.0 for i in range(dims))


class DeterministicStubProvider(ModelProvider):
    def __init__(
        self,
        provider_id: str,
        reasoning_tier: ReasoningTier = ReasoningTier.STRONG,
        locality: Locality = Locality.LOCAL,
        allowed_classifications: frozenset[DataClassification] | None = None,
        supports_embedding: bool = True,
        approx_ram_gb: float | None = 0.0,
        cost_per_1k_tokens: float = 0.0,
        available: bool = True,
    ) -> None:
        self._caps = ProviderCapabilities(
            provider_id=provider_id,
            model_id=f"stub-{provider_id}",
            family="stub",
            locality=locality,
            reasoning_tier=reasoning_tier,
            context_window=8192,
            max_output_tokens=1024,
            supports_generation=True,
            supports_embedding=supports_embedding,
            allowed_classifications=(
                allowed_classifications
                if allowed_classifications is not None
                else frozenset(DataClassification)  # local stub: accepts all
            ),
            approx_ram_gb=approx_ram_gb,
            cost_per_1k_tokens=cost_per_1k_tokens,
        )
        self._available = available

    def capabilities(self) -> ProviderCapabilities:
        return self._caps

    def health(self) -> ProviderHealth:
        return ProviderHealth(available=self._available, detail="stub")

    def estimate_cost(self, request: ModelRequest) -> float:
        prompt_tokens = sum(len(m.content.split()) for m in request.messages)
        return round((prompt_tokens / 1000.0) * self._caps.cost_per_1k_tokens, 6)

    def generate(self, request: ModelRequest) -> ModelResponse:
        prompt_tokens = sum(len(m.content.split()) for m in request.messages) + sum(
            len(t.split()) for t in request.inputs
        )
        if request.inputs:  # embedding path
            embeddings = tuple(_stable_embedding(t) for t in request.inputs)
            usage = TokenUsage(prompt_tokens=prompt_tokens, completion_tokens=0)
            return ModelResponse(
                request_id=request.request_id,
                provider_id=self._caps.provider_id,
                model_id=self._caps.model_id,
                task_type=request.task_type,
                token_usage=usage,
                latency_ms=0.0,
                cost_estimate=self.estimate_cost(request),
                finish_reason="stop",
                embeddings=embeddings,
                model_confidence=None,  # a stub has no real confidence
            )
        text = _stable_text(request)
        usage = TokenUsage(prompt_tokens=prompt_tokens, completion_tokens=len(text.split()))
        return ModelResponse(
            request_id=request.request_id,
            provider_id=self._caps.provider_id,
            model_id=self._caps.model_id,
            task_type=request.task_type,
            token_usage=usage,
            latency_ms=0.0,
            cost_estimate=self.estimate_cost(request),
            finish_reason="stop",
            output_text=text,
            model_confidence=None,
        )
