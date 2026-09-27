"""Budget scopes and limit sets (spec section 47; 2d/5).

A LimitSet caps three independent axes: total tokens, total cost, and call
count. Any axis left as None means "no limit on that axis" -- so a session might
cap calls but not cost, for instance. Limits are data, not code, so new budgets
are configuration rather than logic changes.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class BudgetScope(str, Enum):
    PROGRAM = "PROGRAM"
    SESSION = "SESSION"
    TASK = "TASK"
    CALL = "CALL"


# Order from broadest to narrowest; the governor checks all applicable scopes.
SCOPE_ORDER = (
    BudgetScope.PROGRAM,
    BudgetScope.SESSION,
    BudgetScope.TASK,
    BudgetScope.CALL,
)


@dataclass(frozen=True)
class LimitSet:
    token_limit: int | None = None
    cost_limit: float | None = None
    call_limit: int | None = None

    def is_unlimited(self) -> bool:
        return (
            self.token_limit is None
            and self.cost_limit is None
            and self.call_limit is None
        )
