"""Web artifact store (Step 11) -- durable, bounded, deterministic.

Two artifact kinds, both derived from ONE already-gated, already-executed
experiment:

* http_response -- the fetched response: bounded text body (None for binary),
  plus status / content type / size / truncated / final url;
* discovery     -- a bounded JSON summary of the references parsed from an HTML
  response (counts + a capped endpoint-candidate list). No body.

Discovered endpoint candidates are written into the EXISTING research graph as
ENDPOINT nodes (DERIVED_FROM the artifact), so they join the attack surface
without a parallel model. Everything is deterministic (uuid5), so re-discovering
the same page produces the same rows and the same nodes -- never duplicates.

Nothing here fetches, follows a reference, or decides scope. It stores what was
already observed and what the pure parser already extracted. No credential,
cookie, auth header or token is ever written (the observer sends none and keeps
no header values); the audit event carries only ids and counts, never a body.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass

from ..core.actors import Actor, utc_now_iso
from ..core.redaction import redact
from ..persistence.audit import AuditLog
from .experiment import Experiment
from .graph import EdgeKind, NodeKind, ResearchGraph
from .web_discovery import DiscoveryResult

_NS = uuid.UUID("7f3a2b1c-9d8e-4a6f-b5c4-0e1d2c3b4a59")

KIND_RESPONSE = "http_response"
KIND_DISCOVERY = "discovery"

# Bounds on what a single discovery summary may store (defence in depth on top
# of the parser's own caps).
_MAX_SUMMARY_ENDPOINTS = 200
_MAX_BODY_CHARS = 512 * 1024      # hard cap independent of the transport's cap


def artifact_id_for(session_id: str, experiment_id: str, kind: str, source_url: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{experiment_id}|{kind}|{source_url}"))


@dataclass(frozen=True)
class WebArtifact:
    artifact_id: str
    session_id: str
    experiment_id: str
    kind: str
    source_url: str
    final_url: str | None
    content_type: str | None
    status: int | None
    size: int
    truncated: bool
    body: str | None
    summary: dict
    created_at: str


class WebArtifactStore:
    def __init__(self, conn: sqlite3.Connection, session_id: str,
                 audit: AuditLog | None = None) -> None:
        self._conn = conn
        self._sid = session_id
        self._audit = audit if audit is not None else AuditLog(conn)

    # --- response artifact --------------------------------------------------

    def record_response(self, experiment: Experiment, *, source_url: str,
                        final_url: str | None, content_type: str | None,
                        status: int | None, size: int, truncated: bool,
                        body: str | None) -> WebArtifact:
        """Store the fetched response and link an ARTIFACT node to the
        experiment. `body` is bounded text (None for binary); it is capped again
        here so a mis-sized caller cannot store an unbounded blob."""
        if experiment.session_id != self._sid:
            raise ValueError("experiment does not belong to this session")
        safe_body = body[:_MAX_BODY_CHARS] if isinstance(body, str) else None
        aid = artifact_id_for(self._sid, experiment.experiment_id, KIND_RESPONSE, source_url)
        artifact = self._insert(
            aid, experiment.experiment_id, KIND_RESPONSE, source_url, final_url,
            content_type, status, size, bool(truncated), safe_body, {})
        # Graph: ARTIFACT -DERIVED_FROM-> EXPERIMENT (idempotent).
        graph = ResearchGraph(self._conn, self._sid)
        art_node = graph.add_node(NodeKind.ARTIFACT, aid,
                                  scope_ref=experiment.scope_ref,
                                  attrs={"kind": KIND_RESPONSE, "status": status})
        exp_node = graph.add_node(NodeKind.EXPERIMENT, experiment.experiment_id,
                                  scope_ref=experiment.scope_ref)
        graph.add_edge(art_node, EdgeKind.DERIVED_FROM, exp_node)
        return artifact

    # --- discovery artifact + endpoint candidates ---------------------------

    def record_discovery(self, experiment: Experiment,
                        discovery: DiscoveryResult) -> WebArtifact:
        """Store a bounded discovery summary and add discovered endpoint
        candidates to the graph as ENDPOINT nodes derived from the artifact.

        Deterministic and idempotent: the same page yields the same artifact id
        and the same endpoint node ids, so re-discovery adds nothing new.
        """
        if experiment.session_id != self._sid:
            raise ValueError("experiment does not belong to this session")
        summary = {
            "counts": discovery.counts(),
            "endpoint_candidates": list(discovery.endpoint_candidates[:_MAX_SUMMARY_ENDPOINTS]),
            "same_origin": len(discovery.same_origin),
            "cross_origin": len(discovery.cross_origin),
            "forms": [{"action": f.action, "method": f.method,
                       "fields": [{"tag": x.tag, "name": x.name, "type": x.type}
                                  for x in f.fields]}
                      for f in discovery.forms[:_MAX_SUMMARY_ENDPOINTS]],
        }
        aid = artifact_id_for(self._sid, experiment.experiment_id, KIND_DISCOVERY,
                              discovery.source_url)
        artifact = self._insert(
            aid, experiment.experiment_id, KIND_DISCOVERY, discovery.source_url,
            None, None, None, 0, False, None, summary)

        graph = ResearchGraph(self._conn, self._sid)
        art_node = graph.add_node(NodeKind.ARTIFACT, aid,
                                  scope_ref=experiment.scope_ref,
                                  attrs={"kind": KIND_DISCOVERY})
        exp_node = graph.add_node(NodeKind.EXPERIMENT, experiment.experiment_id,
                                  scope_ref=experiment.scope_ref)
        graph.add_edge(art_node, EdgeKind.DERIVED_FROM, exp_node)

        # Each endpoint candidate becomes an ENDPOINT node DERIVED_FROM the
        # artifact. natural_key is the normalized URL, so the same URL is one
        # node no matter how many pages reference it. This records that the URL
        # exists; it is NOT permission to fetch or test it.
        for url in discovery.endpoint_candidates:
            same = url in discovery.same_origin
            ep_node = graph.add_node(
                NodeKind.ENDPOINT, f"discovered:{url}", reference=url, scope_ref=url,
                attrs={"discovered": True, "url": url,
                       "origin": "same" if same else "cross"})
            graph.add_edge(ep_node, EdgeKind.DERIVED_FROM, art_node)

        self._audit.record(
            Actor.SYSTEM, "artifact.discovered", self._sid,
            {"artifact_id": aid, "experiment_id": experiment.experiment_id,
             "counts": discovery.counts()})
        return artifact

    # --- persistence primitive ---------------------------------------------

    def _insert(self, aid, experiment_id, kind, source_url, final_url, content_type,
                status, size, truncated, body, summary) -> WebArtifact:
        now = utc_now_iso()
        # summary is a bounded, JSON-safe dict; redact it defensively (it holds
        # only urls/counts/field names, never a secret) before storing.
        safe_summary = redact(summary or {})
        self._conn.execute(
            """INSERT OR IGNORE INTO web_artifacts
               (artifact_id, session_id, experiment_id, kind, source_url, final_url,
                content_type, status, size, truncated, body, summary, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (aid, self._sid, experiment_id, kind, source_url, final_url, content_type,
             status, int(size), int(bool(truncated)), body, json.dumps(safe_summary), now),
        )
        self._conn.commit()
        stored = self.get(aid)
        if stored is None:                       # unreachable in practice
            raise RuntimeError("web artifact could not be stored")
        return stored

    # --- reads --------------------------------------------------------------

    def get(self, artifact_id: str) -> WebArtifact | None:
        row = self._conn.execute(
            "SELECT * FROM web_artifacts WHERE artifact_id=? AND session_id=?",
            (artifact_id, self._sid),
        ).fetchone()
        return self._from_row(row)

    def by_experiment(self, experiment_id: str) -> list[WebArtifact]:
        rows = self._conn.execute(
            "SELECT * FROM web_artifacts WHERE session_id=? AND experiment_id=? "
            "ORDER BY created_at ASC, kind ASC",
            (self._sid, experiment_id),
        ).fetchall()
        return [self._from_row(r) for r in rows]  # type: ignore[misc]

    def all(self) -> list[WebArtifact]:
        rows = self._conn.execute(
            "SELECT * FROM web_artifacts WHERE session_id=? ORDER BY created_at ASC, kind ASC",
            (self._sid,),
        ).fetchall()
        return [self._from_row(r) for r in rows]  # type: ignore[misc]

    @staticmethod
    def _from_row(row: sqlite3.Row | None) -> WebArtifact | None:
        if row is None:
            return None
        return WebArtifact(
            artifact_id=row["artifact_id"], session_id=row["session_id"],
            experiment_id=row["experiment_id"], kind=row["kind"],
            source_url=row["source_url"], final_url=row["final_url"],
            content_type=row["content_type"], status=row["status"],
            size=row["size"], truncated=bool(row["truncated"]), body=row["body"],
            summary=json.loads(row["summary"] or "{}"), created_at=row["created_at"])
