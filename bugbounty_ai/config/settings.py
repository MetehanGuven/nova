"""Operating mode (spec sections 87, 89, 90).

LAB is the default and the only mode that is safe to enter implicitly.
AUTHORIZED_BUG_BOUNTY must be requested explicitly *and* carry an acknowledged
authorization token; otherwise construction fails. This layer does not itself
perform network actions, but it records the mode into every session and
checkpoint so that later phases can refuse live actions unless the persisted
mode says so.
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, replace
from enum import Enum


class Mode(str, Enum):
    LAB = "LAB"
    AUTHORIZED_BUG_BOUNTY = "AUTHORIZED_BUG_BOUNTY"


class UnsafeModeError(RuntimeError):
    """Raised when live mode is requested without explicit acknowledgement."""


@dataclass(frozen=True)
class Settings:
    mode: Mode = Mode.LAB
    # Human-supplied acknowledgement string required to leave LAB mode.
    authorization_ack: str | None = None
    db_path: str = "bugbounty_ai.db"
    # Directory holding out-of-band control flags (e.g. emergency kill switch).
    control_dir: str = ".control"

    def __post_init__(self) -> None:
        if self.mode is Mode.AUTHORIZED_BUG_BOUNTY and not self.authorization_ack:
            raise UnsafeModeError(
                "AUTHORIZED_BUG_BOUNTY requires an explicit authorization_ack. "
                "Refusing to leave LAB mode implicitly."
            )

    @classmethod
    def lab(cls, db_path: str = "bugbounty_ai.db") -> "Settings":
        return cls(mode=Mode.LAB, db_path=db_path)

    def for_session(self, session_id: str, base_dir: str | None = None) -> "Settings":
        """Return a copy whose control_dir is unique to this session.

        The default control_dir (".control") is shared mutable state: two
        sessions sharing it can leak each other's emergency kill-switch flags
        (observed as a test cross-contamination in Phase 1). Production code
        should derive a per-session control dir via this helper so control state
        is never accidentally shared (2d/14).
        """
        root = base_dir if base_dir is not None else tempfile.gettempdir()
        safe = "".join(c for c in session_id if c.isalnum() or c in "-_") or "session"
        return replace(self, control_dir=f"{root}/bbai_control/{safe}")
