"""SQLite schema and connection management.

The database is the authoritative durable store (spec section 7). WAL mode is
enabled for crash resilience; foreign keys are enforced. All timestamps are
ISO-8601 UTC strings so ordering is lexicographic and unambiguous.
"""
from __future__ import annotations

import sqlite3
import threading
import os
import tempfile
from pathlib import Path

SCHEMA_VERSION = 17
_MIGRATION_LOCK = threading.RLock()

_CHAT_SCHEMA = """
CREATE TABLE IF NOT EXISTS chat_projects (
    project_id TEXT PRIMARY KEY, name TEXT NOT NULL,
    program TEXT, policy_version TEXT
);
CREATE TABLE IF NOT EXISTS chat_conversations (
    conversation_id TEXT PRIMARY KEY,
    project_id TEXT REFERENCES chat_projects(project_id),
    title TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_messages (
    conversation_id TEXT NOT NULL REFERENCES chat_conversations(conversation_id),
    message_id TEXT NOT NULL, position INTEGER NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('operator','nova','system')),
    text TEXT NOT NULL, timestamp TEXT NOT NULL,
    proposal_json TEXT, error TEXT,
    PRIMARY KEY(conversation_id, message_id)
);
CREATE TABLE IF NOT EXISTS chat_tasks (
    task_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    session_id TEXT REFERENCES sessions(session_id),
    capability TEXT NOT NULL, status TEXT NOT NULL, result_json TEXT NOT NULL,
    FOREIGN KEY(conversation_id, message_id) REFERENCES chat_messages(conversation_id, message_id)
);
CREATE TABLE IF NOT EXISTS chat_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id     TEXT PRIMARY KEY,
    mode           TEXT NOT NULL,
    state          TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    program        TEXT,
    policy_version TEXT
);

-- Full-fidelity state snapshots. checksum guards integrity; seq gives a total
-- order per session so recovery can find the latest valid one.
CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL,
    seq           INTEGER NOT NULL,
    created_at    TEXT NOT NULL,
    reason        TEXT NOT NULL,
    payload       TEXT NOT NULL,
    checksum      TEXT NOT NULL,
    UNIQUE (session_id, seq),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

-- Append-only, hash-chained audit trail (spec section 73).
CREATE TABLE IF NOT EXISTS audit_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    created_at TEXT NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    details    TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);

-- Idempotency ledger: prevents duplicate execution after crash/recovery
-- (spec section 9). An operation is recorded once; replays are no-ops.
CREATE TABLE IF NOT EXISTS operations (
    op_key     TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    result     TEXT
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_session_seq
    ON checkpoints (session_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_session
    ON audit_events (session_id, seq);

-- Model-call lifecycle (phase 2d). Opaque provider/model ids only; no raw
-- prompts/responses, no secrets. token/cost columns are NULLABLE precisely so
-- that "unknown usage" is representable without fabrication (2d/9).
CREATE TABLE IF NOT EXISTS model_calls (
    call_id        TEXT PRIMARY KEY,
    session_id     TEXT,
    task_id        TEXT,
    program        TEXT,
    task_type      TEXT NOT NULL,
    classification TEXT NOT NULL,
    provider_id    TEXT,             -- opaque; may be NULL if routing found none
    model_id       TEXT,             -- opaque
    routing_outcome TEXT NOT NULL,
    budget_decision TEXT NOT NULL,
    status         TEXT NOT NULL,    -- RESERVED|STARTED|COMPLETED|FAILED
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    latency_ms     REAL,             -- NULL if unknown
    prompt_tokens  INTEGER,          -- NULL if unknown (never fabricated)
    completion_tokens INTEGER,       -- NULL if unknown
    cost_estimate  REAL,             -- NULL if unknown
    usage_known    INTEGER NOT NULL, -- 1 if usage numbers are real, else 0
    error_category TEXT              -- coarse category only; never a secret/trace
);

-- Durable hierarchical budgets (phase 2d). One row per (scope, scope_key).
-- Limits are NULLABLE: NULL means "no limit on that axis".
CREATE TABLE IF NOT EXISTS budgets (
    scope        TEXT NOT NULL,      -- PROGRAM|SESSION|TASK|CALL
    scope_key    TEXT NOT NULL,      -- program name / session_id / task_id / call_id
    token_limit  INTEGER,
    cost_limit   REAL,
    call_limit   INTEGER,
    created_at   TEXT NOT NULL,
    PRIMARY KEY (scope, scope_key)
);

-- Durable consumption counters, updated atomically with reservations.
-- tokens_unknown_calls / cost_unknown_calls count calls whose usage was not
-- reported, so the governor can stay conservative without inventing numbers.
CREATE TABLE IF NOT EXISTS budget_usage (
    scope        TEXT NOT NULL,
    scope_key    TEXT NOT NULL,
    tokens_used  INTEGER NOT NULL DEFAULT 0,
    cost_used    REAL NOT NULL DEFAULT 0,
    calls_used   INTEGER NOT NULL DEFAULT 0,
    tokens_unknown_calls INTEGER NOT NULL DEFAULT 0,
    cost_unknown_calls   INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (scope, scope_key)
);

CREATE INDEX IF NOT EXISTS idx_model_calls_session
    ON model_calls (session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_model_calls_task
    ON model_calls (task_id, created_at);

-- Phase 3a: program policies (structured input only; no HTML scraping) and the
-- scope rules derived from them. Both are versioned so old research keeps its
-- meaning (spec sections 37,38,72). No secrets are stored here.
CREATE TABLE IF NOT EXISTS program_policies (
    program           TEXT NOT NULL,
    policy_version    TEXT NOT NULL,
    scope_version     TEXT NOT NULL,
    authorization_source TEXT NOT NULL,
    platform          TEXT,
    safe_harbor       INTEGER NOT NULL DEFAULT 0,
    allowed_actions   TEXT NOT NULL,   -- JSON array of typed action names
    forbidden_actions TEXT NOT NULL,   -- JSON array
    raw_policy        TEXT NOT NULL,   -- redacted structured JSON, for provenance
    created_at        TEXT NOT NULL,
    PRIMARY KEY (program, policy_version)
);

CREATE TABLE IF NOT EXISTS scope_rules (
    rule_id        TEXT PRIMARY KEY,
    program        TEXT NOT NULL,
    scope_version  TEXT NOT NULL,
    kind           TEXT NOT NULL,   -- DOMAIN|IP|CIDR|URL_PREFIX|PORT|PROTOCOL
    value          TEXT NOT NULL,
    in_scope       INTEGER NOT NULL, -- 1 in-scope, 0 out-of-scope (exclusions)
    created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scope_rules_program
    ON scope_rules (program, scope_version);

-- Phase 3b: live research substate, separate from Phase-1 operational state.
-- working_refs holds only opaque ids/versions (redacted); never raw payloads.
CREATE TABLE IF NOT EXISTS research_sessions (
    session_id           TEXT PRIMARY KEY,   -- same id as the Phase-1 session
    substate             TEXT NOT NULL,
    return_substate      TEXT,               -- where to resume after a special state
    objective            TEXT,
    target               TEXT,   -- Step 13: the user's research target (URL/host)
    program              TEXT,
    scope_version        TEXT,
    policy_version       TEXT,
    authorization_source TEXT,
    active_strategy_ref  TEXT,
    memory_version       TEXT,
    strategy_version     TEXT,
    next_action          TEXT,
    working_refs         TEXT,               -- JSON: open/pending ids, validation, budget ref
    stale                INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

-- Phase 3c: research graph (durable source of truth). Runtime graph is built
-- from these tables with stdlib only (no NetworkX). Node/edge ids are
-- deterministic (uuid5) so re-adding is idempotent. reference/attrs are redacted.
CREATE TABLE IF NOT EXISTS graph_nodes (
    node_id     TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    kind        TEXT NOT NULL,
    natural_key TEXT NOT NULL,
    reference   TEXT,                -- redacted DATA (e.g. URL); never an instruction
    scope_ref   TEXT,                -- reference the ScopeGuard can later resolve
    attrs       TEXT,                -- redacted JSON
    created_at  TEXT NOT NULL,
    UNIQUE (session_id, kind, natural_key)
);

CREATE TABLE IF NOT EXISTS graph_edges (
    edge_id    TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    src_id     TEXT NOT NULL,
    edge_kind  TEXT NOT NULL,
    dst_id     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (session_id, src_id, edge_kind, dst_id)
);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_session ON graph_nodes (session_id, kind);
CREATE INDEX IF NOT EXISTS idx_graph_edges_session ON graph_edges (session_id, src_id);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id           TEXT PRIMARY KEY,
    session_id              TEXT NOT NULL,
    target_ref              TEXT,
    vuln_class              TEXT NOT NULL,
    statement               TEXT NOT NULL,
    reason                  TEXT,
    expected_behavior       TEXT,
    unexpected_behavior     TEXT,
    supporting_refs         TEXT,   -- JSON list of evidence/observation node ids
    competing_refs          TEXT,   -- JSON list of hypothesis ids
    alternative_explanations TEXT,  -- JSON list
    status                  TEXT NOT NULL,
    priority                INTEGER NOT NULL DEFAULT 0,
    risk                    TEXT,
    model_confidence        REAL,   -- NULLABLE; NEVER evidence/truth
    parent_ref              TEXT,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hypotheses_session ON hypotheses (session_id);

CREATE TABLE IF NOT EXISTS findings (
    finding_id     TEXT PRIMARY KEY,
    session_id     TEXT NOT NULL,
    title          TEXT NOT NULL,
    vuln_class     TEXT NOT NULL,
    target_ref     TEXT,
    hypothesis_ref TEXT,
    status         TEXT NOT NULL,
    evidence_refs  TEXT,            -- JSON list of validated evidence ids (spec 3c/15)
    fingerprint    TEXT,            -- infra only; novelty engine deferred (3c/16)
    gate           TEXT,            -- JSON quality-gate flags
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_session ON findings (session_id);

-- Phase 3d: experiments (planned units) and approvals. No raw secrets; only
-- opaque refs and typed action names. idempotency_key prevents duplicate runs.
CREATE TABLE IF NOT EXISTS experiments (
    experiment_id        TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL,
    hypothesis_id        TEXT,
    target_ref           TEXT,
    action_type          TEXT NOT NULL,   -- typed/allowlisted, never a raw command
    parameters_ref       TEXT,            -- redacted JSON
    planned_by           TEXT,
    scope_ref            TEXT,
    authorization_source TEXT,
    scope_version        TEXT,
    policy_version       TEXT,
    requires_approval    INTEGER NOT NULL DEFAULT 0,
    approval_ref         TEXT,
    budget_ref           TEXT,
    resource_decision    TEXT,
    idempotency_key      TEXT NOT NULL,
    status               TEXT NOT NULL,
    result_ref           TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_experiments_session ON experiments (session_id);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id   TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    status        TEXT NOT NULL,   -- PENDING | GRANTED | DENIED
    reason        TEXT,
    actor         TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approvals_experiment ON approvals (session_id, experiment_id);

-- Phase 3e: observations. Deterministic record of what an already-gated,
-- already-executed experiment produced. Never created from model opinion and
-- never created when a security gate failed (the runner only calls the store
-- after the executor itself returns). idempotency_key mirrors the source
-- experiment's key so re-processing the same experiment cannot duplicate rows.
CREATE TABLE IF NOT EXISTS observations (
    observation_id  TEXT PRIMARY KEY,
    session_id      TEXT NOT NULL,
    experiment_id   TEXT NOT NULL,
    hypothesis_id   TEXT,
    target_ref      TEXT,
    action_type     TEXT NOT NULL,
    outcome         TEXT NOT NULL,
    detail          TEXT NOT NULL,   -- redacted, short, non-sensitive
    result_ref      TEXT NOT NULL,   -- executor's observation_key
    idempotency_key TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_observations_session ON observations (session_id, experiment_id);

-- Phase 3e: evidence. Deterministic record derived from an already-persisted
-- Observation. integrity_hash covers every other column via canonical JSON +
-- SHA-256; a mismatch on verification (research/evidence.py:verify_integrity)
-- means the row was tampered with and must be treated as INVALID regardless
-- of the stored quality value. Never contains model_confidence -- quality is
-- computed purely from Observation structure.
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id      TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL,
    experiment_id    TEXT NOT NULL,
    observation_id   TEXT NOT NULL,
    evidence_type    TEXT NOT NULL,
    quality          TEXT NOT NULL,   -- INVALID|LOW|MEDIUM|HIGH
    quality_reasons  TEXT NOT NULL,   -- JSON list of deterministic reason codes
    reproducibility  TEXT NOT NULL,   -- redacted JSON metadata
    integrity_hash   TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_evidence_session ON evidence (session_id, observation_id);

-- Phase 3e (J-deep): durable proof that a specific experiment cleared the FULL
-- gate pipeline. ALLOWED_X only constrains the SHAPE of a state change, so
-- GATE_CHECKING -> EXECUTING was reachable by hand for an experiment the gates
-- had rejected. Entering EXECUTING now additionally requires an unconsumed
-- clearance bound to (session_id, experiment_id, idempotency_key), which the
-- runner writes only after every gate passed. consumed_at makes it single-use,
-- so an old clearance cannot be replayed for a later execution attempt.
CREATE TABLE IF NOT EXISTS gate_clearances (
    clearance_id    TEXT PRIMARY KEY,
    session_id      TEXT NOT NULL,
    experiment_id   TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    granted_at      TEXT NOT NULL,
    consumed_at     TEXT,
    UNIQUE (session_id, experiment_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_gate_clearances_session
    ON gate_clearances (session_id, experiment_id);

-- Phase 3f (F5): deduplication is a durable invariant, not just an
-- application-level check. SQLite treats NULLs as distinct, so findings
-- created before/without a fingerprint are unaffected. Scoped by session_id:
-- the same fingerprint in two sessions stays two independent findings.
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_fingerprint
    ON findings (session_id, fingerprint);

-- Phase 4.2: which registered tool an experiment was bound to. A separate
-- table (not a column) because the existing migration pattern is additive DDL
-- and cannot ALTER an existing table -- and because tool binding is
-- control-plane provenance, not part of the experiment's own lifecycle. One
-- binding per experiment; the tool_id is registry metadata, never authority.
CREATE TABLE IF NOT EXISTS experiment_tool_bindings (
    session_id    TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    tool_id       TEXT NOT NULL,
    tool_name     TEXT NOT NULL,
    action_type   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (session_id, experiment_id)
);

-- Step 11: bounded, deterministic web-discovery artifacts. A response artifact
-- carries the fetched (bounded, text-only) body; a discovery artifact carries a
-- bounded JSON summary of the parsed references. No credential, cookie or auth
-- header is ever stored here (the observer sends none and captures no header
-- values). artifact_id is deterministic (uuid5), so re-discovery is idempotent.
CREATE TABLE IF NOT EXISTS web_artifacts (
    artifact_id   TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    kind          TEXT NOT NULL,          -- 'http_response' | 'discovery'
    source_url    TEXT NOT NULL,
    final_url     TEXT,
    content_type  TEXT,
    status        INTEGER,
    size          INTEGER NOT NULL DEFAULT 0,
    truncated     INTEGER NOT NULL DEFAULT 0,
    body          TEXT,                   -- bounded text; NULL for binary/none
    summary       TEXT,                   -- bounded JSON (discovery counts/refs)
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_artifacts_session
    ON web_artifacts (session_id, experiment_id);

-- Step 15: controlled multi-page discovery queue. A candidate is a URL found on
-- a fetched page; it is NOT an authorization. Deduplicated by canonical URL;
-- origin/depth/status make the crawl bounded, deterministic and resumable.
CREATE TABLE IF NOT EXISTS discovery_queue (
    session_id        TEXT NOT NULL,
    url               TEXT NOT NULL,          -- canonical URL (fragment dropped)
    origin            TEXT NOT NULL,          -- 'same' | 'cross'
    depth             INTEGER NOT NULL,
    source_artifact_id TEXT,
    status            TEXT NOT NULL,          -- 'queued' | 'fetched' | 'skipped'
    reason            TEXT,                   -- skip reason, when skipped
    created_at        TEXT NOT NULL,
    PRIMARY KEY (session_id, url)
);
CREATE INDEX IF NOT EXISTS idx_discovery_queue_status
    ON discovery_queue (session_id, status);

-- Step 34B: in-guest supervised execution jobs. Tracks remote process lifecycle,
-- process group isolation, start times for PID reuse protection, and kernel boot IDs.
CREATE TABLE IF NOT EXISTS remote_execution_jobs (
    job_id              TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL,
    experiment_id       TEXT NOT NULL,
    tool_id             TEXT NOT NULL,
    guest_identity      TEXT NOT NULL,
    guest_boot_id       TEXT,
    pid                 INTEGER,
    process_group_id    INTEGER,
    process_start_time  INTEGER,
    command_contract_id TEXT NOT NULL,
    policy_hash         TEXT NOT NULL,
    state               TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    completed_at        TEXT,
    cancel_reason       TEXT,
    version             INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_remote_jobs_session
    ON remote_execution_jobs (session_id);
CREATE INDEX IF NOT EXISTS idx_remote_jobs_experiment
    ON remote_execution_jobs (experiment_id);
"""


_SEND_SCHEMA = """
CREATE TABLE IF NOT EXISTS network_authority_epochs (session_id TEXT PRIMARY KEY, host_epoch TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS network_send_permits (
 request_id TEXT PRIMARY KEY, job_id TEXT NOT NULL,
 session_id TEXT NOT NULL, experiment_id TEXT NOT NULL,
 action_group_id TEXT NOT NULL, leg_number INTEGER NOT NULL,
 contract_hash TEXT NOT NULL, host_epoch TEXT NOT NULL,
 state TEXT NOT NULL, nonce TEXT, consumed_at TEXT, result_state TEXT,
 UNIQUE(experiment_id, action_group_id, leg_number)
);
"""

def _backup_before_v17(conn, db_path, stored):
    if stored is None or stored >= 17 or str(db_path) == ":memory:":
        return
    destination = Path(str(db_path) + ".pre-v17.bak")
    if destination.exists():
        return
    fd, temporary = tempfile.mkstemp(prefix=destination.name, suffix=".tmp", dir=destination.parent)
    os.close(fd)
    backup = sqlite3.connect(temporary)
    try:
        conn.backup(backup)
        backup.close()
        try:
            os.link(temporary, destination)
        except FileExistsError:
            pass
    finally:
        backup.close()
        Path(temporary).unlink(missing_ok=True)


class SchemaVersionError(RuntimeError):
    """Raised when the database was written by a NEWER schema than this code
    understands. Opening it anyway would silently downgrade the recorded
    version and risk misreading tables this code does not know about."""


def _stored_schema_version(conn: sqlite3.Connection) -> int | None:
    """Read the recorded schema version, or None for a fresh/unstamped DB."""
    table = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_meta'"
    ).fetchone()
    if table is None:
        return None
    row = conn.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'"
    ).fetchone()
    if row is None:
        return None
    try:
        return int(row["value"])
    except (TypeError, ValueError):
        return None


def connect(db_path: str) -> sqlite3.Connection:
    with _MIGRATION_LOCK:
        return _connect(db_path)


def _connect(db_path: str) -> sqlite3.Connection:
    """Open (creating if needed) the database with safe pragmas and schema."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    # WAL improves durability/concurrency; harmless (ignored) for :memory:.
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = FULL;")
    # Concurrent writers (e.g. a background research loop and a foreground stop
    # request) must WAIT for a lock, not fail immediately with "database is
    # locked". Without this, real concurrent work races to a spurious error.
    conn.execute("PRAGMA busy_timeout = 5000;")

    # Fail closed on downgrade, BEFORE any DDL runs: older code must never
    # touch (or re-stamp) a database written by a newer schema.
    stored = _stored_schema_version(conn)
    if stored is not None and stored > SCHEMA_VERSION:
        conn.close()
        raise SchemaVersionError(
            f"database schema version {stored} is newer than this code's "
            f"SCHEMA_VERSION {SCHEMA_VERSION}; refusing to open"
        )

    # A rollback copy is created once, using SQLite's backup API (including
    # committed WAL contents), BEFORE the additive v16 migration touches data.
    if stored is not None and stored < 16 and db_path != ":memory:":
        backup_path = Path(str(db_path) + ".pre-v16.bak")
        if not backup_path.exists():
            fd, temporary = tempfile.mkstemp(prefix=backup_path.name + ".", suffix=".tmp", dir=backup_path.parent)
            os.close(fd)  # mkstemp creates the file with 0600 permissions.
            backup = sqlite3.connect(temporary)
            try:
                conn.backup(backup)
                backup.close()
                try:
                    os.link(temporary, backup_path)  # publish atomically, never overwrite
                except FileExistsError:
                    pass
            finally:
                backup.close()
                Path(temporary).unlink(missing_ok=True)
    _backup_before_v17(conn, db_path, stored)
    try:
        conn.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA + _CHAT_SCHEMA + _SEND_SCHEMA)
        _ensure_table_columns(conn)
        conn.execute(
            """INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
            (str(SCHEMA_VERSION),),
        )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    return conn


def _ensure_table_columns(conn: sqlite3.Connection) -> None:
    """Ensure backward-compatible column presence on existing tables that
    predated column additions (e.g. research_sessions.target from Step 13)."""
    table_info = conn.execute("PRAGMA table_info(research_sessions)").fetchall()
    col_names = {row["name"] if isinstance(row, sqlite3.Row) else row[1] for row in table_info}
    if col_names and "target" not in col_names:
        conn.execute("ALTER TABLE research_sessions ADD COLUMN target TEXT;")


def migrate_schema_v14_to_v15(conn: sqlite3.Connection) -> None:
    """Migrate an existing schema v14 database to v15 by adding remote_execution_jobs."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS remote_execution_jobs (
            job_id              TEXT PRIMARY KEY,
            session_id          TEXT NOT NULL,
            experiment_id       TEXT NOT NULL,
            tool_id             TEXT NOT NULL,
            guest_identity      TEXT NOT NULL,
            guest_boot_id       TEXT,
            pid                 INTEGER,
            process_group_id    INTEGER,
            process_start_time  INTEGER,
            command_contract_id TEXT NOT NULL,
            policy_hash         TEXT NOT NULL,
            state               TEXT NOT NULL,
            created_at          TEXT NOT NULL,
            updated_at          TEXT NOT NULL,
            completed_at        TEXT,
            cancel_reason       TEXT,
            version             INTEGER NOT NULL DEFAULT 1
        );
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_remote_jobs_session ON remote_execution_jobs (session_id);"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_remote_jobs_experiment ON remote_execution_jobs (experiment_id);"
    )
    conn.execute(
        """INSERT INTO schema_meta(key, value) VALUES ('schema_version', '15')
           ON CONFLICT(key) DO UPDATE SET value=excluded.value"""
    )
    conn.commit()
