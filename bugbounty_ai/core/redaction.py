"""Secret redaction (spec section 59).

Applied to any free-form detail dict BEFORE it is written to the audit log or a
checkpoint. This is deliberately conservative: it redacts values under
well-known sensitive keys and a few obvious inline token shapes. It is NOT a
guarantee that all secrets are caught -- it is a last line of defence. Callers
should still avoid putting raw credentials into detail payloads.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "***REDACTED***"

# Keys whose values are always redacted, matched case-insensitively.
_SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_token", "refresh_token", "authorization", "auth", "cookie",
    "session", "session_id", "private_key", "credential", "credentials",
}

# Inline patterns applied to string values (e.g. a header dumped into a message).
_INLINE_PATTERNS = [
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)\b(?:api[_-]?key|token|secret)\s*[=:]\s*[^\s,;]+"),
]


def _redact_string(value: str) -> str:
    out = value
    for pat in _INLINE_PATTERNS:
        out = pat.sub(REDACTED, out)
    return out


def redact(obj: Any) -> Any:
    """Return a redacted deep copy of obj (dict / list / scalar)."""
    if isinstance(obj, dict):
        result = {}
        for key, val in obj.items():
            if isinstance(key, str) and key.lower() in _SENSITIVE_KEYS:
                result[key] = REDACTED
            else:
                result[key] = redact(val)
        return result
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return _redact_string(obj)
    return obj
