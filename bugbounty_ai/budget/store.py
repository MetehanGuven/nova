"""Durable, concurrency-safe budget store (spec section 47; 2d/5-7,13).

Budget state lives in SQLite so it survives process restart/recovery (2d/7).
Reservation is atomic across threads AND processes: each reservation runs inside
a `BEGIN IMMEDIATE` transaction, which takes SQLite's write lock, so concurrent
callers are serialized and cannot race past a limit (2d/13). A busy timeout makes
contending writers wait rather than fail.

The store enforces the hierarchy by charging every applicable scope in ONE
transaction: if any scope is EXHAUSTED, nothing is incremented (all-or-nothing).
"""
from __future__ import annotations

import sqlite3

from ..core.actors import utc_now_iso
from . import governor as gov
from .governor import BudgetDecision, BudgetOutcome, ScopeState, UsageCounters
from .limits import BudgetScope, LimitSet
from .usage import Usage

_BUSY_TIMEOUT_MS = 5000


class BudgetStore:
    """Operates on a database FILE path so multiple connections/processes share
    state. (An in-memory DB cannot be shared across connections, so concurrency
    and restart tests use a file path.)"""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=_BUSY_TIMEOUT_MS / 1000)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS};")
        return conn

    # --- configuration ------------------------------------------------------

    def set_limit(self, scope: BudgetScope, scope_key: str, limits: LimitSet) -> None:
        conn = self._connect()
        try:
            now = utc_now_iso()
            conn.execute(
                """INSERT INTO budgets (scope, scope_key, token_limit, cost_limit, call_limit, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(scope, scope_key) DO UPDATE SET
                       token_limit=excluded.token_limit,
                       cost_limit=excluded.cost_limit,
                       call_limit=excluded.call_limit""",
                (scope.value, scope_key, limits.token_limit, limits.cost_limit,
                 limits.call_limit, now),
            )
            conn.execute(
                """INSERT OR IGNORE INTO budget_usage (scope, scope_key, updated_at)
                   VALUES (?, ?, ?)""",
                (scope.value, scope_key, now),
            )
            conn.commit()
        finally:
            conn.close()

    def _get_limits(self, conn: sqlite3.Connection, scope: BudgetScope, key: str) -> LimitSet:
        row = conn.execute(
            "SELECT token_limit, cost_limit, call_limit FROM budgets WHERE scope=? AND scope_key=?",
            (scope.value, key),
        ).fetchone()
        if row is None:
            return LimitSet()  # unlimited
        return LimitSet(row["token_limit"], row["cost_limit"], row["call_limit"])

    def _get_counters(self, conn: sqlite3.Connection, scope: BudgetScope, key: str) -> UsageCounters:
        row = conn.execute(
            "SELECT tokens_used, cost_used, calls_used FROM budget_usage WHERE scope=? AND scope_key=?",
            (scope.value, key),
        ).fetchone()
        if row is None:
            return UsageCounters()
        return UsageCounters(row["tokens_used"], row["cost_used"], row["calls_used"])

    def get_usage(self, scope: BudgetScope, scope_key: str) -> UsageCounters:
        conn = self._connect()
        try:
            return self._get_counters(conn, scope, scope_key)
        finally:
            conn.close()

    # --- atomic reservation -------------------------------------------------

    def reserve(self, scopes: list[tuple[BudgetScope, str]], count: int = 1) -> BudgetDecision:
        """Atomically evaluate all scopes and, if none is EXHAUSTED, increment
        each scope's call counter by count (default 1). All-or-nothing.
        """
        conn = self._connect()
        try:
            conn.isolation_level = None  # manual transaction control
            conn.execute("BEGIN IMMEDIATE")
            decision = self.reserve_in_transaction(conn, scopes, count)
            conn.execute("COMMIT")
            return decision
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def reserve_in_transaction(self, conn, scopes, count=1):
        """Caller owns BEGIN/COMMIT/ROLLBACK; reservation and permit can commit together."""
        states: list[ScopeState] = []
        overall = BudgetOutcome.AVAILABLE
        for scope, key in scopes:
            limits = self._get_limits(conn, scope, key)
            counters = self._get_counters(conn, scope, key)
            outcome, reasons = gov.evaluate_scope(limits, counters, prospective_calls=count)
            states.append(ScopeState(scope.value, key, outcome, reasons))
            overall = gov._worst(overall, outcome)

        decision = BudgetDecision(outcome=overall, scopes=tuple(states))
        if not decision.granted:
            return decision

        # Grant: increment call counter atomically for every scope.
        now = utc_now_iso()
        for scope, key in scopes:
            conn.execute(
                """INSERT INTO budget_usage (scope, scope_key, calls_used, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(scope, scope_key) DO UPDATE SET
                       calls_used = calls_used + ?,
                       updated_at = excluded.updated_at""",
                (scope.value, key, count, now, count),
            )
        return decision

    def release(self, scopes: list[tuple[BudgetScope, str]], count: int = 1) -> None:
        """Atomically decrement calls_used by count (bounded at 0) for each scope."""
        conn = self._connect()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            now = utc_now_iso()
            for scope, key in scopes:
                conn.execute(
                    """UPDATE budget_usage
                       SET calls_used = MAX(0, calls_used - ?),
                           updated_at = ?
                       WHERE scope=? AND scope_key=?""",
                    (count, now, scope.value, key),
                )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    # --- commit actual usage ------------------------------------------------

    def commit(self, scopes: list[tuple[BudgetScope, str]], usage: Usage) -> None:
        """Fold a completed call's actual usage into every scope. Known usage
        adds tokens/cost; unknown usage bumps the unknown counters instead of
        fabricating numbers (2d/9). Call count was already charged at reserve().
        """
        conn = self._connect()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            now = utc_now_iso()
            for scope, key in scopes:
                if usage.known:
                    conn.execute(
                        """UPDATE budget_usage
                           SET tokens_used = tokens_used + ?,
                               cost_used = cost_used + ?,
                               updated_at = ?
                           WHERE scope=? AND scope_key=?""",
                        (usage.tokens or 0, usage.cost or 0.0, now, scope.value, key),
                    )
                else:
                    conn.execute(
                        """UPDATE budget_usage
                           SET tokens_unknown_calls = tokens_unknown_calls + 1,
                               cost_unknown_calls = cost_unknown_calls + 1,
                               updated_at = ?
                           WHERE scope=? AND scope_key=?""",
                        (now, scope.value, key),
                    )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
