"""Ollama local provider (spec 2e/7,8; 2c load-lock integration).

A real LOCAL ModelProvider talking to an Ollama HTTP endpoint through an
injectable transport. If Ollama is not running, health() reports unavailable and
the Router simply drops this provider -- so a missing Ollama never fails tests
(2e/8). The load lifecycle hooks into the phase-2c LocalModelLoadLock so at most
one big local model is resident.
"""
from __future__ import annotations

import time

from ..models.capabilities import Locality, ProviderCapabilities, ReasoningTier
from ..models.classification import DataClassification
from ..models.messages import ModelRequest, ModelResponse, TokenUsage
from ..models.provider import ModelProvider, ProviderHealth
from ..resource.load_lock import LoadDecision, LocalModelLoadLock
from .errors import ModelNotFound, ProviderError, ProviderUnavailable
from .transport import HttpTransport


class OllamaLocalProvider(ModelProvider):
    def __init__(
        self,
        provider_id: str,
        model_name: str,
        transport: HttpTransport,
        *,
        base_url: str = "http://127.0.0.1:11434",
        reasoning_tier: ReasoningTier = ReasoningTier.MEDIUM,
        approx_ram_gb: float = 4.5,
        context_window: int = 8192,
        load_lock: LocalModelLoadLock | None = None,
        timeout_s: float = 120.0,
    ) -> None:
        self._transport = transport
        self._base = base_url.rstrip("/")
        self._model_name = model_name
        self._timeout = timeout_s
        self._lock = load_lock
        self._caps = ProviderCapabilities(
            provider_id=provider_id,
            model_id=model_name,
            family="ollama",
            locality=Locality.LOCAL,
            reasoning_tier=reasoning_tier,
            context_window=context_window,
            max_output_tokens=2048,
            supports_generation=True,
            supports_embedding=False,
            # LOCAL: data never leaves the host, so all classes are acceptable.
            allowed_classifications=frozenset(DataClassification),
            approx_ram_gb=approx_ram_gb,
            cost_per_1k_tokens=0.0,
        )

    def capabilities(self) -> ProviderCapabilities:
        return self._caps

    def estimate_cost(self, request: ModelRequest) -> float:
        return 0.0  # local

    # --- load lifecycle (2c) ------------------------------------------------

    def load(self, allow_load: bool) -> LoadDecision:
        if self._lock is None:
            return LoadDecision(True, self._caps.provider_id, "NO_LOCK")
        return self._lock.acquire(self._caps.provider_id, self._caps.approx_ram_gb or 0.0, allow_load)

    def unload(self) -> bool:
        if self._lock is None:
            return True
        return self._lock.release(self._caps.provider_id)

    def is_loaded(self) -> bool:
        return bool(self._lock and self._lock.current_owner == self._caps.provider_id)

    # --- health -------------------------------------------------------------

    def health(self) -> ProviderHealth:
        try:
            resp = self._transport.get_json(f"{self._base}/api/tags", timeout_s=3.0)
            if resp.status != 200 or not isinstance(resp.body, dict) or not isinstance(resp.body.get("models"), list):
                return ProviderHealth(available=False, detail="invalid model inventory")
            names = {m.get("name") or m.get("model") for m in resp.body["models"] if isinstance(m, dict)}
            expected = self._model_name if ":" in self._model_name else self._model_name + ":latest"
            present = self._model_name in names or expected in names
            return ProviderHealth(available=present, detail="ollama" if present else "MODEL_NOT_FOUND")
        except ProviderUnavailable:
            return ProviderHealth(available=False, detail="ollama unavailable")
        except ProviderError:
            return ProviderHealth(available=False, detail="ollama error")

    # --- generate -----------------------------------------------------------

    def generate(self, request: ModelRequest) -> ModelResponse:
        # /generate has a separate system field. Never demote instructions into
        # the user prompt or silently flatten assistant/conversation roles.
        systems, users = [], []
        for message in request.messages:
            if message.role == "system" and not users:
                systems.append(message.content)
            elif message.role == "user":
                users.append(message.content)
            else:
                raise ProviderError("Unsupported message ordering for Ollama generate")
        prompt = "\n".join(users)
        payload = {"model": self._model_name, "prompt": prompt, "stream": False,
                   "options": {"num_predict": request.max_tokens, "temperature": request.temperature}}
        if systems:
            payload["system"] = "\n".join(systems)
        if request.metadata.get("response_format") == "json":
            payload["format"] = request.metadata.get("response_schema") or "json"
        started = time.monotonic()
        resp = self._transport.post_json(f"{self._base}/api/generate", payload, timeout_s=self._timeout)
        latency_ms = (time.monotonic() - started) * 1000.0
        body = resp.body
        # Ollama reports a missing model with an `error` field (no `response`).
        # Surface it as a typed, secret-free error rather than an empty answer.
        if body.get("error") and "response" not in body:
            raise ModelNotFound("requested model is not available")
        text = body.get("response", "")
        p = body.get("prompt_eval_count")
        c = body.get("eval_count")
        usage_known = isinstance(p, int) and isinstance(c, int)
        usage = TokenUsage(prompt_tokens=p or 0, completion_tokens=c or 0)
        return ModelResponse(
            request_id=request.request_id,
            provider_id=self._caps.provider_id,
            model_id=self._caps.model_id,
            task_type=request.task_type,
            token_usage=usage,
            latency_ms=latency_ms,
            cost_estimate=0.0,
            finish_reason=(body.get("done_reason") if body.get("done") is True
                           and body.get("done_reason") in ("stop", "length") else "unknown"),
            output_text=text,
            model_confidence=None,   # never evidence (2e/12)
            usage_known=usage_known,
        )
