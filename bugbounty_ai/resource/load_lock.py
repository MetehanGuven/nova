"""Local-model load lock (spec sections 48, 68; 2c/9,10,11).

A real ownership mechanism, not a bare boolean. At most ONE big local model may
be resident at a time (2c/9). The lock is guarded by a threading.Lock so that
concurrent acquire attempts cannot race into a double-load (2c/11): exactly one
wins, the rest get an explicit rejection.

This lock is what a LocalModelProvider.load()/unload() lifecycle (phase 2e) will
hook into. API providers never touch it -- they consume no host RAM (2c/17).
"""
from __future__ import annotations

import threading
from dataclasses import dataclass


@dataclass(frozen=True)
class LoadDecision:
    granted: bool
    owner_id: str | None
    reason: str


class LocalModelLoadLock:
    def __init__(self) -> None:
        self._mutex = threading.Lock()
        self._owner: str | None = None
        self._ram_gb: float | None = None

    def acquire(self, owner_id: str, approx_ram_gb: float, allow_load: bool) -> LoadDecision:
        """Attempt to become the single resident local model.

        allow_load comes from the governor verdict; a False value (e.g. CRITICAL)
        refuses the load outright. Re-acquiring by the current owner is
        idempotent. A different owner while one is resident is refused.
        """
        with self._mutex:
            if not allow_load:
                return LoadDecision(False, self._owner, "REFUSED_RESOURCE_VERDICT")
            if self._owner is not None:
                if self._owner == owner_id:
                    return LoadDecision(True, owner_id, "ALREADY_OWNED_BY_CALLER")
                return LoadDecision(False, self._owner, "ANOTHER_MODEL_RESIDENT")
            self._owner = owner_id
            self._ram_gb = float(approx_ram_gb)
            return LoadDecision(True, owner_id, "GRANTED")

    def release(self, owner_id: str) -> bool:
        """Release residency. Only the current owner may release."""
        with self._mutex:
            if self._owner is None:
                return False
            if self._owner != owner_id:
                raise PermissionError(
                    f"release by non-owner {owner_id!r}; owner is {self._owner!r}"
                )
            self._owner = None
            self._ram_gb = None
            return True

    @property
    def current_owner(self) -> str | None:
        with self._mutex:
            return self._owner

    @property
    def is_loaded(self) -> bool:
        with self._mutex:
            return self._owner is not None
