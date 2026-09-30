"""Process-local visibility lease for Kali work started from the desktop Viewer.

The browser first reports an actually painted frame, then sends authenticated
visible-page heartbeats while that frame remains on screen. A stale or closed
lease stops the next action; it cannot undo
an action already sent. API-only jobs without a registered Viewer retain their
existing explicit execution contract.
"""
from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_leases: dict[tuple[str, str], float | None] = {}
_MAX_FRAME_AGE = 5.0


def register(db_path: str, session_id: str) -> None:
    with _lock:
        _leases[(db_path, session_id)] = None


def painted(db_path: str, session_id: str) -> None:
    with _lock:
        if (db_path, session_id) in _leases:
            _leases[(db_path, session_id)] = time.monotonic()


def heartbeat(db_path: str, session_id: str) -> None:
    with _lock:
        key = (db_path, session_id)
        if key in _leases and _leases[key] is not None:
            _leases[key] = time.monotonic()


def close(db_path: str, session_id: str) -> None:
    with _lock:
        if (db_path, session_id) in _leases:
            _leases[(db_path, session_id)] = None


def active(db_path: str, session_id: str) -> bool:
    with _lock:
        last = _leases.get((db_path, session_id))
        return last is not None and time.monotonic() - last <= _MAX_FRAME_AGE


def required_and_inactive(db_path: str, session_id: str) -> bool:
    with _lock:
        if (db_path, session_id) not in _leases:
            return False
        last = _leases[(db_path, session_id)]
        return last is None or time.monotonic() - last > _MAX_FRAME_AGE
