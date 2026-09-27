"""Model-call usage (spec 2d/9).

Usage is either KNOWN (real numbers a provider reported) or UNKNOWN (the provider
did not report usage). UNKNOWN is a first-class state: we never substitute zero
or an estimate for missing token/cost data. When usage is unknown, budget
accounting still records that a call happened (call-count and an unknown-usage
counter) so the governor can be conservative without inventing numbers.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Usage:
    known: bool
    tokens: int | None = None       # prompt+completion, only when known
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    cost: float | None = None       # only when known

    @classmethod
    def unknown(cls) -> "Usage":
        return cls(known=False)

    @classmethod
    def of(
        cls,
        prompt_tokens: int,
        completion_tokens: int,
        cost: float | None,
    ) -> "Usage":
        total = prompt_tokens + completion_tokens
        return cls(
            known=True,
            tokens=total,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost=cost,
        )
