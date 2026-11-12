"""Provider-agnostic request/response types (spec sections 19, 66).

ModelRequest deliberately has NO provider field: the Research Engine never names
a provider (requirement 1). The router picks one. `exclude_providers` lets the
router honour independence for CRITICAL_VALIDATION by excluding whoever produced
the original hypothesis -- the caller passes back the opaque provider_id it
previously received, never a hard-coded name (requirement 4).

ModelResponse.model_confidence is explicitly a model's self-report and is NEVER
to be treated as evidence or truth (spec section 19). Evidence confidence is a
separate concept owned by the (future) Evidence Engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from .classification import DataClassification
from .tasks import TaskType


@dataclass(frozen=True)
class Message:
    role: str          # "system" | "user" | "assistant"
    content: str


@dataclass(frozen=True)
class TokenUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass(frozen=True)
class ModelRequest:
    request_id: str
    task_type: TaskType
    classification: DataClassification
    session_id: str | None = None
    messages: tuple[Message, ...] = ()
    inputs: tuple[str, ...] = ()          # texts to embed (EMBED tasks)
    max_tokens: int = 512
    temperature: float = 0.2
    context_budget_hint: int | None = None
    independence_required: bool = False
    # Provider ids to exclude from selection (opaque to the Research Engine).
    exclude_providers: frozenset[str] = frozenset()
    timeout_s: float = 60.0
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ModelResponse:
    request_id: str
    provider_id: str
    model_id: str
    task_type: TaskType
    token_usage: TokenUsage
    latency_ms: float
    cost_estimate: float
    finish_reason: str = "stop"
    output_text: str = ""
    embeddings: tuple[tuple[float, ...], ...] = ()
    degraded: bool = False
    # A model's self-reported confidence. NOT evidence. May be None.
    model_confidence: float | None = None
    # False when the provider did not report token usage, so downstream can
    # record it as unknown instead of fabricating zero (spec 2d/9, 2e). Default
    # True keeps every existing construction (which sets real counts) unchanged.
    usage_known: bool = True
    # Bounded provider-side measurements/reservations for auditing. Must contain
    # no prompt, response text, credentials, or raw provider errors.
    provider_metadata: Mapping[str, Any] = field(default_factory=dict)
