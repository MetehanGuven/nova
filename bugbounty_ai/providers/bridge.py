"""Bridge: ModelProvider -> recorder provider_invoke (spec 2e/6,11,12).

The 2d CallRecorder expects a `provider_invoke(request, provider_id) -> (Usage,
latency_ms)`. This adapts any ModelProvider to that signature WITHOUT changing
the recorder, keeping the recorder provider-agnostic. Usage is derived from the
provider's ModelResponse, preserving the known/unknown distinction (2d/9).

model_confidence is intentionally ignored here: it is never treated as evidence
(spec section 19; 2e/12).
"""
from __future__ import annotations

from ..budget.usage import Usage
from ..models.call_recorder import ProviderInvoke
from ..models.messages import ModelResponse
from ..models.provider import ModelProvider


def usage_from_response(resp: ModelResponse) -> Usage:
    if not resp.usage_known:
        return Usage.unknown()
    return Usage.of(
        resp.token_usage.prompt_tokens,
        resp.token_usage.completion_tokens,
        resp.cost_estimate,
    )


def provider_invoke_from(provider: ModelProvider) -> ProviderInvoke:
    def invoke(request, provider_id):  # provider_id already resolved by router
        resp = provider.generate(request)
        return usage_from_response(resp), resp.latency_ms
    return invoke
