"""Hierarchical, durable, concurrency-safe budgets (spec section 47; 2d/5-8,13).

Scopes nest: PROGRAM -> SESSION -> TASK -> CALL. A model call is admitted only
if every applicable scope permits it (the most restrictive wins). Reservation is
atomic (SQLite BEGIN IMMEDIATE) so concurrent calls cannot race past a limit.
Unknown provider usage is represented explicitly and never fabricated.
"""
