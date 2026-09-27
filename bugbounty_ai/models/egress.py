"""Egress transform hook (spec section 59; requirement 2b/10).

Architectural placement for the redaction/egress control that will run on any
payload bound for an API provider. It is defined now so the seam is explicit and
the router can mark where it must be applied -- but it is NOT a stub pretending
to redact. The default implementation is the *identity* transform and it says so
loudly via `guarantees_redaction = False`, so no caller can mistake it for real
protection. The real transformer is installed in phase 2e.
"""
from __future__ import annotations

import abc

from .messages import ModelRequest


class EgressTransformer(abc.ABC):
    #: Whether this transformer actually removes/masks sensitive material.
    guarantees_redaction: bool = False

    @abc.abstractmethod
    def apply(self, request: ModelRequest) -> ModelRequest:
        """Return the request as it should leave the host for an API provider."""


class IdentityEgressTransformer(EgressTransformer):
    """Passes the request through unchanged. Explicitly NOT redaction.

    Safe to use with LOCAL providers (data never leaves the host). For API
    providers it must be replaced by a real transformer in 2e before any
    non-PUBLIC class is permitted to egress.
    """

    guarantees_redaction = False

    def apply(self, request: ModelRequest) -> ModelRequest:
        return request
