"""Controlled multi-page discovery queue (Step 15).

NOT a crawler. A typed, bounded, deterministic queue of discovered URLs that the
research loop may fetch -- but only ever through the existing seven gates. A URL
in this queue is a CANDIDATE, never an authorization: same-origin membership and
queue membership grant nothing; scope/policy and the gates remain the authority.

Deterministic by construction:
* canonical URLs (fragment dropped, default port normalised) so the same
  resource is one row no matter how it was written or from how many pages;
* origin compared by (scheme, host, EFFECTIVE port), so :8000 and :8001 differ;
* a fixed status vocabulary (queued / fetched / skipped) with a skip reason,
  so counts are reproducible and the UI can show real progress.

No network here, and no execution: this module opens no socket, spawns nothing,
and makes no scope decision. It records candidates and their state; the loop
decides what to seed and the gates decide what actually runs.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..core.actors import utc_now_iso

_DEFAULT_PORTS = {"http": 80, "https": 443}

STATUS_QUEUED = "queued"
STATUS_FETCHED = "fetched"
STATUS_SKIPPED = "skipped"

ORIGIN_SAME = "same"
ORIGIN_CROSS = "cross"


def _effective_origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port if parts.port is not None else _DEFAULT_PORTS.get(scheme)
    return (scheme, (parts.hostname or "").lower(), port)


def same_origin(a: str, b: str) -> bool:
    """Same scheme, host and EFFECTIVE port. http://h and http://h:80 match;
    http://h:8000 and http://h:8001 do not."""
    return _effective_origin(a) == _effective_origin(b)


def canonical_url(url: str) -> str:
    """A stable key for one resource: lower-cased scheme/host, default port
    dropped, fragment removed, query preserved. So `/login#x`, `/login` and
    `HTTP://Host/login` collapse to one candidate."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    netloc = host
    if parts.port is not None and parts.port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{parts.port}"
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{path}{query}"


@dataclass(frozen=True)
class DiscoveryCandidate:
    url: str
    origin: str                  # ORIGIN_SAME | ORIGIN_CROSS
    depth: int
    source_artifact_id: str | None
    status: str
    reason: str | None = None


class DiscoveryQueue:
    """Session-scoped, durable queue of discovery candidates."""

    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id

    def enqueue(self, url: str, *, origin: str, depth: int,
                source_artifact_id: str | None, status: str,
                reason: str | None = None) -> bool:
        """Insert a candidate, deduplicated by canonical URL. Returns True only
        when a NEW row was created (a repeat is an idempotent no-op)."""
        canon = canonical_url(url)
        cur = self._conn.execute(
            """INSERT OR IGNORE INTO discovery_queue
               (session_id, url, origin, depth, source_artifact_id, status, reason,
                created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (self._sid, canon, origin, int(depth), source_artifact_id, status,
             reason, utc_now_iso()))
        self._conn.commit()
        return cur.rowcount == 1

    def has(self, url: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM discovery_queue WHERE session_id=? AND url=?",
            (self._sid, canonical_url(url))).fetchone()
        return row is not None

    def depth_of(self, url: str) -> int | None:
        row = self._conn.execute(
            "SELECT depth FROM discovery_queue WHERE session_id=? AND url=?",
            (self._sid, canonical_url(url))).fetchone()
        return int(row["depth"]) if row is not None else None

    def mark(self, url: str, status: str, reason: str | None = None) -> None:
        self._conn.execute(
            "UPDATE discovery_queue SET status=?, reason=? WHERE session_id=? AND url=?",
            (status, reason, self._sid, canonical_url(url)))
        self._conn.commit()

    def _count(self, where: str = "", params: tuple = ()) -> int:
        row = self._conn.execute(
            f"SELECT COUNT(*) AS n FROM discovery_queue WHERE session_id=?{where}",
            (self._sid, *params)).fetchone()
        return int(row["n"])

    def total_count(self) -> int:
        return self._count()

    def fetched_count(self) -> int:
        return self._count(" AND status=?", (STATUS_FETCHED,))

    def committed_count(self) -> int:
        """Fetched plus still-queued: the pages that will ever be fetched. Used
        to cap total pages BEFORE seeding more work."""
        return self._count(" AND status IN (?, ?)", (STATUS_FETCHED, STATUS_QUEUED))

    def counts(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT status, COUNT(*) AS n FROM discovery_queue WHERE session_id=? "
            "GROUP BY status", (self._sid,)).fetchall()
        by_status = {r["status"]: int(r["n"]) for r in rows}
        cross = self._count(" AND origin=?", (ORIGIN_CROSS,))
        return {
            "discovered": self.total_count(),
            "queued": by_status.get(STATUS_QUEUED, 0),
            "fetched": by_status.get(STATUS_FETCHED, 0),
            "skipped": by_status.get(STATUS_SKIPPED, 0),
            "cross_origin": cross,
        }

    def all(self) -> list[DiscoveryCandidate]:
        rows = self._conn.execute(
            "SELECT * FROM discovery_queue WHERE session_id=? "
            "ORDER BY depth ASC, created_at ASC, url ASC", (self._sid,)).fetchall()
        return [DiscoveryCandidate(
            url=r["url"], origin=r["origin"], depth=int(r["depth"]),
            source_artifact_id=r["source_artifact_id"], status=r["status"],
            reason=r["reason"]) for r in rows]
