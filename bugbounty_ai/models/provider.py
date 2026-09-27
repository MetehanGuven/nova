"""The ModelProvider interface (spec sections 1, 66).

Every reasoning backend -- local or API, today's or tomorrow's -- implements
this. A provider is a *capability*, like a tool: it executes an already
authorized request and reports what it can do. It makes NO policy, scope, or
routing decision; those belong to deterministic layers above it. This is what
lets a model be swapped without touching the Research Engine (requirement 11).
"""
from __future__ import annotations

import abc
from dataclasses import dataclass

from .capabilities import ProviderCapabilities
from .messages import ModelRequest, ModelResponse


@dataclass(frozen=True)
class ProviderHealth:
    available: bool
    detail: str = ""


class ModelProvider(abc.ABC):
    @abc.abstractmethod
    def capabilities(self) -> ProviderCapabilities:
        """Static description used by the router. Must not perform I/O."""

    @abc.abstractmethod
    def generate(self, request: ModelRequest) -> ModelResponse:
        """Run the request. Providers assume it is already authorized/routed."""

    @abc.abstractmethod
    def health(self) -> ProviderHealth:
        """Cheap readiness probe (e.g. is the local model loaded / API reachable)."""

    @abc.abstractmethod
    def estimate_cost(self, request: ModelRequest) -> float:
        """Best-effort cost estimate before running (0.0 for local)."""

    # Convenience proxy so callers can read the id without a capabilities() call.
    @property
    def provider_id(self) -> str:
        return self.capabilities().provider_id
