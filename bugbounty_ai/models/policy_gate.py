"""Deterministic egress policy gate (spec section 65; requirements 2b/1-4,10).

This is the security boundary for DATA (not scope/authorization -- that is a
separate future layer). It answers exactly one question, deterministically and
without any LLM: "may this classification be sent to this provider?"

Ordering is deliberate and non-negotiable:

  1. SYSTEMIC rule first: CREDENTIAL and SECRET may never reach any API
     (Locality.API) provider. This ignores whatever the provider declares in
     allowed_classifications -- a provider cannot opt in to receiving secrets
     (requirement 3). LOCAL providers keep data on the host, so they pass this
     rule for every class.
  2. PROVIDER policy second: for the remaining classes, the provider must have
     declared the class in allowed_classifications.

The gate never mutates a payload and never sends anything. It is a pure
predicate so it can be unit-tested exhaustively and reused by the router before
any selection happens (requirement 4).
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .capabilities import Locality, ProviderCapabilities
from .classification import NEVER_EGRESS, DataClassification


class GateReason(str, Enum):
    ALLOWED = "ALLOWED"
    # Refused by the systemic rule: secret-class data to a remote provider.
    SYSTEMIC_NEVER_EGRESS = "SYSTEMIC_NEVER_EGRESS"
    # Refused because the provider did not declare permission for the class.
    PROVIDER_NOT_PERMITTED = "PROVIDER_NOT_PERMITTED"


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    reason: GateReason


def evaluate(
    caps: ProviderCapabilities, classification: DataClassification
) -> GateResult:
    # (1) Systemic rule -- checked FIRST and independent of provider declaration.
    if classification in NEVER_EGRESS and caps.locality is Locality.API:
        return GateResult(False, GateReason.SYSTEMIC_NEVER_EGRESS)
    # (2) Provider policy for everything else.
    if classification in caps.allowed_classifications:
        return GateResult(True, GateReason.ALLOWED)
    # LOCAL providers that accept all classes will have passed above; anything
    # not explicitly permitted is refused.
    return GateResult(False, GateReason.PROVIDER_NOT_PERMITTED)
