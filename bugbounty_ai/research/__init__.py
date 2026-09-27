"""Research Engine (Phase 3+).

Phase 3b scope: the ResearchSession and its research substate machine, wrapping
the Phase-1 SessionMachine WITHOUT bypassing it. Operational state (RUNNING /
PAUSED / ...) remains owned solely by Phase 1; the research substate is a
separate, additive concept. No LLM, no network, no executor here yet.
"""
