"""Pure budget evaluation (spec section 47; 2d/6,8).

Deterministic, side-effect-free functions the store calls inside its atomic
reservation transaction. Separating the decision logic from the storage lets us
unit-test every threshold exhaustively.

Behaviour per axis, given a limit L and current usage U for a call that would be
the (calls_used+1)-th:
  * call_limit:  EXHAUSTED if calls_used + 1 > L
  * token_limit: EXHAUSTED if tokens_used >= L        (already at/over cap)
  * cost_limit:  EXHAUSTED if cost_used   >= L
  * NEARLY_EXHAUSTED if any defined axis is at/above NEAR_FRACTION of its limit
    (call-count uses calls_used+1; token/cost use current usage).

Token/cost are enforced as "stop starting new calls once at/over the cap",
because real usage is only known AFTER the provider responds (2d/9). This is
deterministic and conservative rather than pretending to pre-reserve unknown
tokens.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .limits import BudgetScope, LimitSet

NEAR_FRACTION = 0.9


class BudgetOutcome(str, Enum):
    AVAILABLE = "AVAILABLE"
    NEARLY_EXHAUSTED = "NEARLY_EXHAUSTED"
    EXHAUSTED = "EXHAUSTED"


@dataclass(frozen=True)
class UsageCounters:
    tokens_used: int = 0
    cost_used: float = 0.0
    calls_used: int = 0


@dataclass(frozen=True)
class ScopeState:
    scope: str
    scope_key: str
    outcome: BudgetOutcome
    reasons: tuple[str, ...] = field(default_factory=tuple)


def _worst(a: BudgetOutcome, b: BudgetOutcome) -> BudgetOutcome:
    order = {
        BudgetOutcome.AVAILABLE: 0,
        BudgetOutcome.NEARLY_EXHAUSTED: 1,
        BudgetOutcome.EXHAUSTED: 2,
    }
    return a if order[a] >= order[b] else b


def evaluate_scope(limits: LimitSet, usage: UsageCounters, prospective_calls: int = 1) -> tuple[BudgetOutcome, tuple[str, ...]]:
    """Evaluate a single scope for admitting prospective_calls more call(s). Pure."""
    if limits.is_unlimited():
        return BudgetOutcome.AVAILABLE, ()
    outcome = BudgetOutcome.AVAILABLE
    reasons: list[str] = []

    # call_limit
    if limits.call_limit is not None:
        prospective = usage.calls_used + prospective_calls
        if prospective > limits.call_limit:
            outcome = _worst(outcome, BudgetOutcome.EXHAUSTED)
            reasons.append(f"calls {usage.calls_used}+{prospective_calls}>{limits.call_limit}")
        elif prospective >= max(1, int(limits.call_limit * NEAR_FRACTION)):
            outcome = _worst(outcome, BudgetOutcome.NEARLY_EXHAUSTED)
            reasons.append(f"calls near {prospective}/{limits.call_limit}")

    # token_limit (post-hoc metric; block new calls once at/over cap)
    if limits.token_limit is not None:
        if usage.tokens_used >= limits.token_limit:
            outcome = _worst(outcome, BudgetOutcome.EXHAUSTED)
            reasons.append(f"tokens {usage.tokens_used}>={limits.token_limit}")
        elif usage.tokens_used >= limits.token_limit * NEAR_FRACTION:
            outcome = _worst(outcome, BudgetOutcome.NEARLY_EXHAUSTED)
            reasons.append(f"tokens near {usage.tokens_used}/{limits.token_limit}")

    # cost_limit
    if limits.cost_limit is not None:
        if usage.cost_used >= limits.cost_limit:
            outcome = _worst(outcome, BudgetOutcome.EXHAUSTED)
            reasons.append(f"cost {usage.cost_used}>={limits.cost_limit}")
        elif usage.cost_used >= limits.cost_limit * NEAR_FRACTION:
            outcome = _worst(outcome, BudgetOutcome.NEARLY_EXHAUSTED)
            reasons.append(f"cost near {usage.cost_used}/{limits.cost_limit}")

    return outcome, tuple(reasons)


@dataclass(frozen=True)
class BudgetDecision:
    outcome: BudgetOutcome
    scopes: tuple[ScopeState, ...] = field(default_factory=tuple)

    @property
    def granted(self) -> bool:
        # NEARLY_EXHAUSTED still grants (with a warning); EXHAUSTED refuses.
        return self.outcome is not BudgetOutcome.EXHAUSTED
