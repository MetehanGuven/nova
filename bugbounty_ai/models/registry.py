"""ProviderRegistry (spec sections 41, 66).

Holds registered providers keyed by provider_id and answers *capability* queries
only. It does NOT choose a provider, gate classifications, or check resources --
those are the router's (2b) and governor's (2c) deterministic jobs. Keeping
selection out of the registry keeps each concern in exactly one testable place.
"""
from __future__ import annotations

from .provider import ModelProvider
from .tasks import TaskType, requirements_for


class DuplicateProviderError(ValueError):
    pass


class UnknownProviderError(KeyError):
    pass


class ProviderRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, ModelProvider] = {}

    def register(self, provider: ModelProvider) -> None:
        pid = provider.capabilities().provider_id
        if pid in self._providers:
            raise DuplicateProviderError(f"provider_id already registered: {pid!r}")
        self._providers[pid] = provider

    def get(self, provider_id: str) -> ModelProvider:
        try:
            return self._providers[provider_id]
        except KeyError as exc:
            raise UnknownProviderError(provider_id) from exc

    def all(self) -> list[ModelProvider]:
        return list(self._providers.values())

    def candidates(self, task_type: TaskType) -> list[ModelProvider]:
        """Providers whose *capabilities* satisfy the task requirements.

        Filters on reasoning tier and generation/embedding support only. The
        router narrows further using classification policy, health, resource
        state, and independence.
        """
        spec = requirements_for(task_type)
        out: list[ModelProvider] = []
        for provider in self._providers.values():
            caps = provider.capabilities()
            if caps.reasoning_tier < spec.min_tier:
                continue
            if spec.needs_generation and not caps.supports_generation:
                continue
            if spec.needs_embedding and not caps.supports_embedding:
                continue
            out.append(provider)
        # Stable order: by provider_id, so candidate lists are deterministic.
        return sorted(out, key=lambda p: p.capabilities().provider_id)
