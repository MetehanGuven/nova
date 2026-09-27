"""Research graph (spec sections 11, 34; Phase 3c).

Durable source of truth in SQLite; a runtime adjacency view is built with stdlib
only (no NetworkX). Node and edge ids are deterministic (uuid5) so re-adding the
same node/edge is idempotent. Relationships are typed and a fixed allow-list of
(src_kind, edge_kind, dst_kind) is enforced -- invalid relationships are refused
deterministically. Everything is scoped by session_id (session isolation).

reference/attrs are treated as DATA (redacted, never instructions); a node's
scope_ref is a hook the ScopeGuard can resolve later. No network, no executor.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from enum import Enum

from ..core.actors import utc_now_iso
from ..core.redaction import redact

_NS = uuid.UUID("2b6a7c9e-3d41-4f88-9a1b-7c3e5d0a1f22")


class NodeKind(str, Enum):
    PROGRAM = "PROGRAM"
    ASSET = "ASSET"
    APPLICATION = "APPLICATION"
    ENDPOINT = "ENDPOINT"
    PARAMETER = "PARAMETER"
    BEHAVIOR = "BEHAVIOR"
    HYPOTHESIS = "HYPOTHESIS"
    EXPERIMENT = "EXPERIMENT"
    OBSERVATION = "OBSERVATION"
    EVIDENCE = "EVIDENCE"
    FINDING = "FINDING"
    ARTIFACT = "ARTIFACT"          # Step 11: a fetched/parsed web artifact


class EdgeKind(str, Enum):
    CONTAINS = "CONTAINS"
    DERIVED_FROM = "DERIVED_FROM"
    TESTED_BY = "TESTED_BY"
    SUPPORTS = "SUPPORTS"
    CONTRADICTS = "CONTRADICTS"
    DISPROVES = "DISPROVES"
    COMPETES_WITH = "COMPETES_WITH"
    DUPLICATE_OF = "DUPLICATE_OF"
    SUPERSEDES = "SUPERSEDES"
    DEPENDS_ON = "DEPENDS_ON"
    SIMILAR_TO = "SIMILAR_TO"
    BLOCKED_BY = "BLOCKED_BY"


# Allowed (src_kind, edge_kind, dst_kind) triples. Anything else is rejected.
_K = NodeKind
_E = EdgeKind
ALLOWED_EDGES: frozenset[tuple[NodeKind, EdgeKind, NodeKind]] = frozenset({
    # Structural containment chain.
    (_K.PROGRAM, _E.CONTAINS, _K.ASSET),
    (_K.ASSET, _E.CONTAINS, _K.APPLICATION),
    (_K.APPLICATION, _E.CONTAINS, _K.ENDPOINT),
    (_K.ENDPOINT, _E.CONTAINS, _K.PARAMETER),
    (_K.PARAMETER, _E.CONTAINS, _K.BEHAVIOR),
    # Additive (Phase 3f/F4): a behaviour can belong to the endpoint itself
    # (e.g. "authorization"), not only to one of its parameters. This widens
    # the allow-list by one structural containment; it removes no check.
    (_K.ENDPOINT, _E.CONTAINS, _K.BEHAVIOR),
    # Analytical chain.
    (_K.HYPOTHESIS, _E.DERIVED_FROM, _K.BEHAVIOR),
    (_K.HYPOTHESIS, _E.DERIVED_FROM, _K.PARAMETER),
    (_K.HYPOTHESIS, _E.TESTED_BY, _K.EXPERIMENT),
    (_K.OBSERVATION, _E.DERIVED_FROM, _K.EXPERIMENT),
    # Step 11 web discovery: an artifact is produced by an experiment, and an
    # endpoint CANDIDATE is discovered from parsing an artifact. Discovery is
    # not a scope decision -- an endpoint node only records that a URL exists.
    (_K.ARTIFACT, _E.DERIVED_FROM, _K.EXPERIMENT),
    (_K.ENDPOINT, _E.DERIVED_FROM, _K.ARTIFACT),
    (_K.EVIDENCE, _E.DERIVED_FROM, _K.OBSERVATION),
    (_K.EVIDENCE, _E.SUPPORTS, _K.HYPOTHESIS),
    (_K.EVIDENCE, _E.CONTRADICTS, _K.HYPOTHESIS),
    (_K.EVIDENCE, _E.DISPROVES, _K.HYPOTHESIS),
    (_K.EVIDENCE, _E.SUPPORTS, _K.FINDING),
    (_K.FINDING, _E.DERIVED_FROM, _K.HYPOTHESIS),
    # Relationship edges.
    (_K.HYPOTHESIS, _E.COMPETES_WITH, _K.HYPOTHESIS),
    (_K.HYPOTHESIS, _E.DEPENDS_ON, _K.HYPOTHESIS),
    (_K.FINDING, _E.DUPLICATE_OF, _K.FINDING),
    (_K.FINDING, _E.SUPERSEDES, _K.FINDING),
    (_K.FINDING, _E.SIMILAR_TO, _K.FINDING),
})


class InvalidEdge(ValueError):
    pass


class UnknownNode(KeyError):
    pass


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    session_id: str
    kind: NodeKind
    natural_key: str
    reference: str | None
    scope_ref: str | None
    attrs: dict


def node_id_for(session_id: str, kind: NodeKind, natural_key: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{kind.value}|{natural_key}"))


def edge_id_for(session_id: str, src_id: str, edge_kind: EdgeKind, dst_id: str) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{src_id}|{edge_kind.value}|{dst_id}"))


class ResearchGraph:
    def __init__(self, conn: sqlite3.Connection, session_id: str) -> None:
        self._conn = conn
        self._sid = session_id

    # --- nodes --------------------------------------------------------------

    def add_node(
        self,
        kind: NodeKind,
        natural_key: str,
        *,
        reference: str | None = None,
        scope_ref: str | None = None,
        attrs: dict | None = None,
    ) -> str:
        """Idempotent: same (session, kind, natural_key) => same node_id."""
        nid = node_id_for(self._sid, kind, natural_key)
        safe_ref = redact({"r": reference})["r"] if reference is not None else None
        safe_attrs = json.dumps(redact(attrs or {}))
        self._conn.execute(
            """INSERT OR IGNORE INTO graph_nodes
               (node_id, session_id, kind, natural_key, reference, scope_ref, attrs, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (nid, self._sid, kind.value, natural_key, safe_ref, scope_ref, safe_attrs, utc_now_iso()),
        )
        self._conn.commit()
        return nid

    def get_node(self, node_id: str) -> GraphNode | None:
        row = self._conn.execute(
            "SELECT * FROM graph_nodes WHERE node_id=? AND session_id=?",
            (node_id, self._sid),
        ).fetchone()
        if row is None:
            return None
        return GraphNode(
            node_id=row["node_id"], session_id=row["session_id"],
            kind=NodeKind(row["kind"]), natural_key=row["natural_key"],
            reference=row["reference"], scope_ref=row["scope_ref"],
            attrs=json.loads(row["attrs"] or "{}"),
        )

    def nodes(self, kind: NodeKind | None = None) -> list[GraphNode]:
        if kind is None:
            rows = self._conn.execute(
                "SELECT * FROM graph_nodes WHERE session_id=? ORDER BY created_at ASC",
                (self._sid,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM graph_nodes WHERE session_id=? AND kind=? ORDER BY created_at ASC",
                (self._sid, kind.value),
            ).fetchall()
        return [self.get_node(r["node_id"]) for r in rows]  # type: ignore[misc]

    # --- edges --------------------------------------------------------------

    def add_edge(self, src_id: str, edge_kind: EdgeKind, dst_id: str) -> str:
        src = self.get_node(src_id)
        dst = self.get_node(dst_id)
        if src is None or dst is None:
            raise UnknownNode("edge endpoints must be nodes in this session")
        if (src.kind, edge_kind, dst.kind) not in ALLOWED_EDGES:
            raise InvalidEdge(
                f"{src.kind.value} -{edge_kind.value}-> {dst.kind.value} not allowed"
            )
        eid = edge_id_for(self._sid, src_id, edge_kind, dst_id)
        self._conn.execute(
            """INSERT OR IGNORE INTO graph_edges
               (edge_id, session_id, src_id, edge_kind, dst_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (eid, self._sid, src_id, edge_kind.value, dst_id, utc_now_iso()),
        )
        self._conn.commit()
        return eid

    def neighbors(
        self, node_id: str, edge_kind: EdgeKind | None = None, direction: str = "out"
    ) -> list[str]:
        if direction == "out":
            q = "SELECT dst_id AS n FROM graph_edges WHERE session_id=? AND src_id=?"
            params: list = [self._sid, node_id]
        else:
            q = "SELECT src_id AS n FROM graph_edges WHERE session_id=? AND dst_id=?"
            params = [self._sid, node_id]
        if edge_kind is not None:
            q += " AND edge_kind=?"
            params.append(edge_kind.value)
        return [r["n"] for r in self._conn.execute(q, params).fetchall()]

    def build_runtime(self) -> dict[str, list[tuple[str, str]]]:
        """In-memory adjacency: node_id -> [(edge_kind, dst_id), ...]. stdlib only."""
        adj: dict[str, list[tuple[str, str]]] = {}
        for r in self._conn.execute(
            "SELECT src_id, edge_kind, dst_id FROM graph_edges WHERE session_id=?",
            (self._sid,),
        ).fetchall():
            adj.setdefault(r["src_id"], []).append((r["edge_kind"], r["dst_id"]))
        return adj

    def traverse(self, start_id: str, edge_kind: EdgeKind | None = None) -> list[str]:
        """BFS over outgoing edges (optionally filtered by kind). Deterministic
        order by insertion."""
        adj = self.build_runtime()
        seen: list[str] = []
        queue = [start_id]
        visited = set()
        while queue:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            seen.append(cur)
            for ek, dst in adj.get(cur, []):
                if edge_kind is None or ek == edge_kind.value:
                    queue.append(dst)
        return seen
