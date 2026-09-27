"""Credential resolution (spec 2e/3,4,10).

API keys are read ONLY from the process environment, never hard-coded and never
stored in the repo, database, audit log, or model_calls. The key value is never
returned to callers except as an opaque bearer header the transport sends; it is
never logged. If the env var is absent, the provider treats itself as
unavailable so the Router simply drops it -- tests never need a real key.
"""
from __future__ import annotations

import os


def env_api_key(env_var: str) -> str | None:
    """Return the API key from the environment, or None if unset/empty."""
    value = os.environ.get(env_var)
    return value if value else None
