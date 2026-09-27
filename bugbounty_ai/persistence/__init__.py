"""Persistence: SQLite-backed source of truth (sessions, checkpoints, audit).

Stdlib only (sqlite3). No external dependencies for the durable core, so the
foundation survives model/provider churn and is trivial to verify on any
platform including Apple Silicon.
"""
