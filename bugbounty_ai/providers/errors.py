"""Provider adapter error taxonomy (spec 2e/11).

These map cleanly onto the recorder's coarse ErrorCategory. They never carry a
provider's raw error body or a secret -- only a short, safe message.
"""
from __future__ import annotations


class ProviderError(RuntimeError):
    """Base class for adapter failures. Message must stay secret-free."""


class ProviderUnavailable(ProviderError):
    """Provider is not reachable / not installed (e.g. Ollama not running)."""


class ModelNotFound(ProviderError):
    """The provider is reachable but the requested model is not installed
    (e.g. Ollama has no such model pulled). Carries no raw error body."""


class ProviderTimeout(TimeoutError, ProviderError):
    """The provider did not respond within the request timeout."""


class MalformedResponse(ProviderError):
    """The provider returned something we could not parse into a ModelResponse."""


class EgressRefused(ProviderError):
    """Defense-in-depth: an API adapter refused to send a never-egress class."""


class ProviderBudgetBlocked(ProviderError):
    """A provider call was refused by a fixed pre-send budget/token boundary."""

    def __init__(self, code: str, details: dict | None = None) -> None:
        self.code = code
        self.details = dict(details or {})
        super().__init__(code)
