"""Controlled Lifecycle Policy for Burp Suite (Step 35A-R).

Enforces:
- MANUAL_ONLY: Default and only active mode in Step 35A-R. Nova does NOT start, stop, or kill Burp Suite.
- Operator launches Burp Suite manually inside the Kali Linux guest GUI (DISPLAY=:0).
- NOVA_MANAGED: Modeled for future steps, but strictly disabled and NOT verified in Step 35A-R.
- Strict fail-closed error reporting on unauthorized lifecycle mutations.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class BurpLifecycleMode(str, Enum):
    """Lifecycle control modes for Burp Suite."""
    MANUAL_ONLY = "MANUAL_ONLY"
    NOVA_MANAGED = "NOVA_MANAGED"


class BurpLifecycleError(RuntimeError):
    """Raised when an unauthorized lifecycle mutation or unverified mode is invoked."""


@dataclass(frozen=True)
class BurpLifecyclePolicy:
    """Immutable lifecycle policy settings."""
    mode: BurpLifecycleMode = BurpLifecycleMode.MANUAL_ONLY
    allow_auto_start: bool = False
    allow_auto_stop: bool = False
    require_in_guest: bool = True

    def __post_init__(self) -> None:
        if self.mode == BurpLifecycleMode.MANUAL_ONLY:
            if self.allow_auto_start or self.allow_auto_stop:
                raise BurpLifecycleError(
                    "MANUAL_ONLY mode prohibits allow_auto_start and allow_auto_stop"
                )


class BurpLifecycleManager:
    """Enforces Burp Suite lifecycle boundaries."""

    def __init__(self, policy: BurpLifecyclePolicy | None = None) -> None:
        self.policy = policy or BurpLifecyclePolicy()

    @property
    def is_manual_only(self) -> bool:
        return self.policy.mode == BurpLifecycleMode.MANUAL_ONLY

    @property
    def is_nova_managed_enabled(self) -> bool:
        # Strictly disabled and unverified in Step 35A-R
        return False

    def request_start(self, session_id: str) -> None:
        """Attempt to start Burp Suite.

        Fails closed in MANUAL_ONLY or when NOVA_MANAGED is disabled.
        """
        if self.policy.mode == BurpLifecycleMode.MANUAL_ONLY:
            raise BurpLifecycleError(
                "Automatic Burp startup is forbidden in MANUAL_ONLY mode. "
                "The operator must launch Burp Suite inside the Kali GUI."
            )
        # NOVA_MANAGED is disabled in Step 35A-R
        raise BurpLifecycleError(
            "NOVA_MANAGED lifecycle mode is disabled and NOT verified in Step 35A-R."
        )

    def request_stop(self, session_id: str) -> None:
        """Attempt to stop Burp Suite.

        Fails closed in MANUAL_ONLY or when NOVA_MANAGED is disabled.
        """
        if self.policy.mode == BurpLifecycleMode.MANUAL_ONLY:
            raise BurpLifecycleError(
                "Stopping Burp is forbidden in MANUAL_ONLY mode. "
                "The operator manages the Burp process lifecycle."
            )
        raise BurpLifecycleError(
            "NOVA_MANAGED lifecycle mode is disabled and NOT verified in Step 35A-R."
        )

    def get_lifecycle_status(self) -> dict[str, Any]:
        """Return typed status of lifecycle policy."""
        return {
            "mode": self.policy.mode.value,
            "allow_auto_start": self.policy.allow_auto_start,
            "allow_auto_stop": self.policy.allow_auto_stop,
            "require_in_guest": self.policy.require_in_guest,
            "nova_managed_verified": False,
            "status_description": (
                "MANUAL_ONLY: Burp must be launched manually by operator in Kali Linux GUI."
                if self.is_manual_only
                else "NOVA_MANAGED: Disabled."
            ),
        }
