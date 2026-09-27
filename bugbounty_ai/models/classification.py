"""Data classification (spec section 65).

Every ModelRequest carries a classification. The ModelRouter (phase 2b) uses it
as a HARD gate: classifications that must never leave the host are refused for
any API provider, no matter how convenient. This module only defines the
taxonomy and a default sensitivity marker; enforcement lives in the router so it
is deterministic and testable in one place.
"""
from __future__ import annotations

from enum import Enum


class DataClassification(str, Enum):
    PUBLIC = "PUBLIC"
    PROGRAM_CONFIDENTIAL = "PROGRAM_CONFIDENTIAL"
    TARGET_CONFIDENTIAL = "TARGET_CONFIDENTIAL"
    SECRET = "SECRET"
    CREDENTIAL = "CREDENTIAL"
    PERSONAL_DATA = "PERSONAL_DATA"


# Classifications that, by default, must never egress to a non-local provider.
# The router treats these as local-only unless a provider explicitly (and
# exceptionally) declares permission -- and CREDENTIAL/SECRET never get that.
DEFAULT_LOCAL_ONLY: frozenset[DataClassification] = frozenset(
    {
        DataClassification.SECRET,
        DataClassification.CREDENTIAL,
        DataClassification.PERSONAL_DATA,
    }
)

# The two that are non-negotiable: no provider policy may ever permit egress.
NEVER_EGRESS: frozenset[DataClassification] = frozenset(
    {DataClassification.CREDENTIAL, DataClassification.SECRET}
)


def is_egress_sensitive(classification: DataClassification) -> bool:
    return classification in DEFAULT_LOCAL_ONLY
