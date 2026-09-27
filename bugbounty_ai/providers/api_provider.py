"""HTTP API provider (spec 2e/3,4,5,7,10,11).

A real remote ModelProvider. Security properties:
  * The API key is read only from the environment at call time, never stored,
    never logged, never returned. If absent, health() is unavailable and the
    Router drops the provider -- no test needs a real key (2e/3,4).
  * Defense-in-depth egress: generate() refuses outright if the request carries a
    NEVER_EGRESS class (CREDENTIAL/SECRET), even though the systemic gate already
    blocks that upstream (2e/10). Then it runs the EgressTransformer so obvious
    secrets in a permitted payload are redacted before transmission (2e/5).
  * Transport is injectable so tests use a FakeTransport; no real network is a
    mandatory part of any test (2e/9).
"""
from __future__ import annotations

import time

from ..core.redaction import redact
from ..models.capabilities import Locality, ProviderCapabilities, ReasoningTier
from ..models.classification import NEVER_EGRESS, DataClassification
from ..models.egress import EgressTransformer, IdentityEgressTransformer
from ..models.messages import ModelRequest, ModelResponse, TokenUsage
from ..models.provider import ModelProvider, ProviderHealth
from .credentials import env_api_key
from .errors import EgressRefused, MalformedResponse, ProviderUnavailable
from .transport import HttpTransport


class HttpAPIProvider(ModelProvider):
    def __init__(
        self,
        provider_id: str,
        model_id: str,
        transport: HttpTransport,
        *,
        base_url: str,
        api_key_env: str,
        allowed_classifications: frozenset[DataClassification],
        reasoning_tier: ReasoningTier = ReasoningTier.STRONG,
        cost_per_1k_tokens: float = 1.0,
        context_window: int = 200_000,
        family: str = "http-api",
        egress: EgressTransformer | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        self._transport = transport
        self._base = base_url.rstrip("/")
        self._api_key_env = api_key_env
        self._timeout = timeout_s
        self._egress = egress or IdentityEgressTransformer()
        # Enforce that a provider can never *declare* permission for never-egress
        # classes; strip them defensively even if a caller passes them in.
        safe_allowed = frozenset(allowed_classifications) - NEVER_EGRESS
        self._caps = ProviderCapabilities(
            provider_id=provider_id,
            model_id=model_id,
            family=family,
            locality=Locality.API,
            reasoning_tier=reasoning_tier,
            context_window=context_window,
            max_output_tokens=4096,
            supports_generation=True,
            supports_embedding=False,
            allowed_classifications=safe_allowed,
            approx_ram_gb=None,
            cost_per_1k_tokens=cost_per_1k_tokens,
        )

    def capabilities(self) -> ProviderCapabilities:
        return self._caps

    def estimate_cost(self, request: ModelRequest) -> float:
        prompt_tokens = sum(len(m.content.split()) for m in request.messages)
        return round((prompt_tokens / 1000.0) * self._caps.cost_per_1k_tokens, 6)

    def health(self) -> ProviderHealth:
        # Unavailable (and thus skipped by the router) when no key is configured.
        if env_api_key(self._api_key_env) is None:
            return ProviderHealth(available=False, detail="no api key in env")
        return ProviderHealth(available=True, detail="api key present")

    def generate(self, request: ModelRequest) -> ModelResponse:
        # (1) Defense-in-depth: never transmit a never-egress class.
        if request.classification in NEVER_EGRESS:
            raise EgressRefused("refusing to transmit never-egress classification")

        # (2) Resolve credential from env only; never stored/logged.
        key = env_api_key(self._api_key_env)
        if key is None:
            raise ProviderUnavailable("no api key configured")

        # (3) Redact payload before it leaves the host.
        safe_request = self._egress.apply(request)
        payload = {
            "model": self._caps.model_id,
            "messages": [{"role": m.role, "content": m.content} for m in safe_request.messages],
            "max_tokens": safe_request.max_tokens,
        }
        headers = {"Authorization": f"Bearer {key}"}

        started = time.monotonic()
        resp = self._transport.post_json(f"{self._base}/v1/messages", payload, headers, self._timeout)
        latency_ms = (time.monotonic() - started) * 1000.0

        body = resp.body
        try:
            text = _extract_text(body)
        except (KeyError, TypeError, IndexError) as exc:
            raise MalformedResponse("unexpected API response shape") from exc

        usage_block = body.get("usage") if isinstance(body, dict) else None
        if isinstance(usage_block, dict) and "input_tokens" in usage_block and "output_tokens" in usage_block:
            pt = int(usage_block["input_tokens"])
            ct = int(usage_block["output_tokens"])
            usage = TokenUsage(prompt_tokens=pt, completion_tokens=ct)
            cost = round(((pt + ct) / 1000.0) * self._caps.cost_per_1k_tokens, 6)
            usage_known = True
        else:
            usage = TokenUsage(0, 0)
            cost = 0.0
            usage_known = False

        return ModelResponse(
            request_id=request.request_id,
            provider_id=self._caps.provider_id,
            model_id=self._caps.model_id,
            task_type=request.task_type,
            token_usage=usage,
            latency_ms=latency_ms,
            cost_estimate=cost,
            finish_reason=str(body.get("stop_reason", "stop")) if isinstance(body, dict) else "stop",
            output_text=text,
            model_confidence=None,   # never evidence (2e/12)
            usage_known=usage_known,
        )


def _extract_text(body: dict) -> str:
    """Extract assistant text from an Anthropic-style response body.

    Kept small and defensive; any shape mismatch raises and is turned into
    MalformedResponse by the caller.
    """
    content = body["content"]
    parts = [blk.get("text", "") for blk in content if isinstance(blk, dict)]
    return "".join(parts)
