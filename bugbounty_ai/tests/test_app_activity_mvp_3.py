"""Desktop MVP step 3 -- session-scoped activity tail over the audit log.

Test data is written with the REAL AuditLog writer (never hand-rolled INSERTs),
so the reader is exercised against production audit behaviour including its
redaction and hash chain.
"""
import ast
import dataclasses
import json
import pathlib
import sqlite3

import pytest

from bugbounty_ai.app.activity import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    ActivityEventDTO,
    ActivityQueryError,
    NovaActivityReader,
)
from bugbounty_ai.app.commands import CommandValidationError
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.core.redaction import REDACTED
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog

_ROOT = pathlib.Path(__file__).resolve().parent.parent
A, B = "s-aaaa1111", "s-bbbb2222"


@pytest.fixture()
def env(tmp_path):
    conn = db.connect(str(tmp_path / "bb.db"))
    yield conn, AuditLog(conn), NovaActivityReader(conn)
    conn.close()


def _emit(audit, session_id, action, **details):
    return audit.record(Actor.SYSTEM, action, session_id, details or None)


# ===================== basic cursor behaviour ===============================

def test_empty_audit_returns_empty_tuple(env):
    conn, audit, reader = env
    out = reader.read_after(A, 0)
    assert out == () and isinstance(out, tuple)


def test_reads_first_page_in_seq_order(env):
    conn, audit, reader = env
    for i in range(3):
        _emit(audit, A, "research.advance", reason=f"step{i}")
    events = reader.read_after(A, 0)
    assert len(events) == 3
    assert [e.seq for e in events] == sorted(e.seq for e in events)
    assert all(isinstance(e, ActivityEventDTO) for e in events)


def test_after_seq_is_exclusive(env):
    conn, audit, reader = env
    written = [_emit(audit, A, "research.advance", reason=str(i)) for i in range(4)]
    seqs = [w.seq for w in written]
    out = reader.read_after(A, seqs[1])              # after the 2nd event
    assert [e.seq for e in out] == seqs[2:]
    assert seqs[1] not in [e.seq for e in out]


def test_second_poll_with_last_seq_returns_only_new_events(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create")
    first = reader.read_after(A, 0)
    cursor = first[-1].seq
    assert reader.read_after(A, cursor) == ()        # nothing new yet
    fresh = _emit(audit, A, "experiment.gate", gate="scope", result="BLOCKED")
    second = reader.read_after(A, cursor)
    assert [e.seq for e in second] == [fresh.seq]


def test_repeated_polling_is_idempotent(env):
    conn, audit, reader = env
    _emit(audit, A, "research.advance")
    _emit(audit, A, "research.advance")
    first = reader.read_after(A, 0)
    assert reader.read_after(A, 0) == first == reader.read_after(A, 0)


def test_ordering_is_by_seq_not_timestamp(env):
    conn, audit, reader = env
    written = [_emit(audit, A, "research.advance", reason=str(i)) for i in range(5)]
    events = reader.read_after(A, 0)
    assert [e.seq for e in events] == [w.seq for w in written]   # append order
    # events written in the same clock tick still come back in seq order
    assert len({e.created_at for e in events}) <= len(events)


def test_far_future_cursor_returns_empty(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create")
    assert reader.read_after(A, 999999) == ()


# ===================== limits ===============================================

def test_limit_is_respected(env):
    conn, audit, reader = env
    for i in range(10):
        _emit(audit, A, "research.advance", reason=str(i))
    page = reader.read_after(A, 0, limit=4)
    assert len(page) == 4
    nxt = reader.read_after(A, page[-1].seq, limit=4)
    assert len(nxt) == 4 and nxt[0].seq > page[-1].seq


def test_default_and_max_limit(env):
    conn, audit, reader = env
    assert DEFAULT_LIMIT == 100 and MAX_LIMIT == 1000
    _emit(audit, A, "research.create")
    assert reader.read_after(A, 0, limit=MAX_LIMIT)          # accepted


@pytest.mark.parametrize("bad", [0, -1, MAX_LIMIT + 1, 1.5, "10", None, True, False])
def test_invalid_limit_rejected(env, bad):
    conn, audit, reader = env
    with pytest.raises(ActivityQueryError):
        reader.read_after(A, 0, limit=bad)


@pytest.mark.parametrize("bad", [-1, -100, 1.5, "0", None, True, False])
def test_invalid_after_seq_rejected(env, bad):
    conn, audit, reader = env
    with pytest.raises(ActivityQueryError):
        reader.read_after(A, bad)


def test_bools_are_rejected_not_coerced(env):
    """True would otherwise slip through as 1 (bool subclasses int)."""
    conn, audit, reader = env
    with pytest.raises(ActivityQueryError):
        reader.read_after(A, True)
    with pytest.raises(ActivityQueryError):
        reader.read_after(A, 0, limit=True)


@pytest.mark.parametrize("bad", ["", "  ", None, 42, "a b", "a;b", "s\n", "-s1",
                                 "$(id)", "../x"])
def test_invalid_session_id_rejected(env, bad):
    conn, audit, reader = env
    with pytest.raises(CommandValidationError):
        reader.read_after(bad, 0)


def test_nonexistent_but_wellformed_session_returns_empty(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create")
    assert reader.read_after("s-neverexisted", 0) == ()


# ===================== session isolation ====================================

def test_session_isolation_with_interleaved_global_seq(env):
    conn, audit, reader = env
    a1 = _emit(audit, A, "research.create")
    b1 = _emit(audit, B, "research.create")
    a2 = _emit(audit, A, "experiment.gate", gate="scope", result="ALLOWED")
    b2 = _emit(audit, B, "experiment.gate", gate="scope", result="BLOCKED")

    a_events = reader.read_after(A, 0)
    b_events = reader.read_after(B, 0)
    assert [e.seq for e in a_events] == [a1.seq, a2.seq]
    assert [e.seq for e in b_events] == [b1.seq, b2.seq]
    assert all(e.session_id == A for e in a_events)
    assert all(e.session_id == B for e in b_events)
    # global seq is monotonic across sessions, but no cross-session rows leak
    assert b1.seq > a1.seq
    assert {e.seq for e in a_events} & {e.seq for e in b_events} == set()


def test_cursor_from_one_session_does_not_reveal_another(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create")
    b_event = _emit(audit, B, "research.create")
    # A polls using a cursor below B's event: B must still be invisible
    assert reader.read_after(A, 0) and b_event.seq not in [
        e.seq for e in reader.read_after(A, 0)]


def test_global_events_without_a_session_are_not_returned(env):
    conn, audit, reader = env
    audit.record(Actor.SYSTEM, "system.global", None, {"reason": "startup"})
    _emit(audit, A, "research.create")
    events = reader.read_after(A, 0)
    assert len(events) == 1 and events[0].action == "research.create"
    assert all(e.session_id == A for e in events)


# ===================== DTO shape and payload safety =========================

def test_dto_is_frozen_and_primitive(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create", program="lab:juice-shop")
    (e,) = reader.read_after(A, 0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        e.summary = "x"                       # type: ignore[misc]
    for value in dataclasses.asdict(e).values():
        assert isinstance(value, (str, int))
    assert json.dumps(dataclasses.asdict(e))  # JSON-safe


def test_dto_fields_mirror_real_audit_columns_without_chain_data():
    names = {f.name for f in dataclasses.fields(ActivityEventDTO)}
    assert names == {"seq", "session_id", "created_at", "actor", "action", "summary"}
    # integrity machinery is not UI data
    assert names & {"prev_hash", "hash", "details"} == set()
    # nor is anything credential-shaped
    assert names & {"password", "secret", "token", "credential", "argv",
                    "command", "env"} == set()


def test_raw_row_connection_and_payload_are_never_returned(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create", program="p")
    (e,) = reader.read_after(A, 0)
    assert not isinstance(e, sqlite3.Row) and not isinstance(e, dict)
    assert not hasattr(e, "details") and not hasattr(e, "conn")
    for value in dataclasses.asdict(e).values():
        assert not isinstance(value, (dict, list, sqlite3.Connection))


def test_summary_is_deterministic(env):
    conn, audit, reader = env
    _emit(audit, A, "experiment.gate", experiment_id="x1", gate="scope",
          result="BLOCKED")
    first = reader.read_after(A, 0)[0].summary
    second = reader.read_after(A, 0)[0].summary
    assert first == second
    assert first.startswith("experiment.gate")
    # allowlisted keys appear in fixed order, no model text
    assert "gate=scope" in first and "result=BLOCKED" in first
    assert "experiment_id=x1" in first


def test_summary_drops_keys_outside_the_allowlist(env):
    conn, audit, reader = env
    _emit(audit, A, "research.advance", reason="ok", not_allowlisted="LEAKME",
          argv="/bin/sh -c id", some_path="/Users/metehan/secrets")
    (e,) = reader.read_after(A, 0)
    assert "LEAKME" not in e.summary
    assert "/bin/sh" not in e.summary and "secrets" not in e.summary
    assert "reason=ok" in e.summary


def test_summary_never_carries_a_redacted_secret_value(env):
    conn, audit, reader = env
    # AuditLog.record redacts well-known sensitive keys at write time...
    _emit(audit, A, "research.advance", password="hunter2", token="abc123",
          reason="done")
    (e,) = reader.read_after(A, 0)
    assert "hunter2" not in e.summary and "abc123" not in e.summary
    assert REDACTED not in e.summary          # ...and we do not forward them at all
    assert e.summary == "research.advance reason=done"


def test_summary_is_bounded(env):
    conn, audit, reader = env
    _emit(audit, A, "research.advance", reason="z" * 5000)
    (e,) = reader.read_after(A, 0)
    assert len(e.summary) <= 240


def test_nested_details_are_not_flattened(env):
    conn, audit, reader = env
    _emit(audit, A, "experiment.gate", gate="scope", result="BLOCKED",
          reasons=["scope_denied", "exclusion_match"])
    (e,) = reader.read_after(A, 0)
    assert "scope_denied" not in e.summary      # list value skipped
    assert "gate=scope" in e.summary


# ===================== read-only guarantees =================================

def test_reader_performs_no_writes(env):
    conn, audit, reader = env
    for i in range(3):
        _emit(audit, A, "research.advance", reason=str(i))
    before = conn.execute("SELECT COUNT(*) AS n, MAX(seq) AS m FROM audit_events").fetchone()
    for _ in range(5):
        reader.read_after(A, 0)
        reader.read_after(A, 1, limit=2)
    after = conn.execute("SELECT COUNT(*) AS n, MAX(seq) AS m FROM audit_events").fetchone()
    assert (before["n"], before["m"]) == (after["n"], after["m"])


def test_reader_does_not_disturb_the_hash_chain(env):
    conn, audit, reader = env
    _emit(audit, A, "research.create")
    _emit(audit, B, "research.create")
    _emit(audit, A, "experiment.gate", gate="budget", result="EXHAUSTED")
    assert audit.verify_chain() == (True, None)
    reader.read_after(A, 0)
    reader.read_after(B, 0)
    assert audit.verify_chain() == (True, None)     # still intact


def test_module_issues_only_select_statements():
    src = (_ROOT / "app" / "activity.py").read_text()
    tree = ast.parse(src)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and \
               isinstance(body[0].value, ast.Constant) and \
               isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and id(node) not in docstrings:
            upper = node.value.upper()
            for banned in ("INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ",
                           "CREATE ", "REPLACE "):
                assert banned not in upper, (banned, node.value)
            if "FROM AUDIT_EVENTS" in upper:
                assert upper.strip().startswith("SELECT")


def test_cursor_sql_semantics_are_exact():
    """seq > ? AND session_id = ?, ordered by seq ASC, with a LIMIT."""
    src = (_ROOT / "app" / "activity.py").read_text()
    sql = " ".join(src.split())
    assert "WHERE session_id = ? AND seq > ?" in sql
    assert "ORDER BY seq ASC LIMIT ?" in sql
    assert "ORDER BY created_at" not in sql        # never timestamp ordering


# ===================== static security boundary =============================

def _scan(rel):
    src = (_ROOT / rel).read_text()
    tree = ast.parse(src)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and \
               isinstance(body[0].value, ast.Constant) and \
               isinstance(body[0].value.value, str):
                docstrings.add(id(body[0].value))
    modules, names, identifiers = set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.name.split(".")[0] for a in node.names)
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                modules.add(node.module.split(".")[0])
            names.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}
            identifiers.add(node.id)
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "environ"}
            identifiers.add(node.attr)
    return modules, names, identifiers


def test_activity_module_has_no_execution_or_transport_imports():
    modules, names, identifiers = _scan("app/activity.py")
    forbidden_modules = {"subprocess", "socket", "threading", "asyncio", "http",
                         "requests", "urllib", "keyring", "ssl", "pathlib",
                         "shutil", "multiprocessing"}
    assert modules & forbidden_modules == set(), modules & forbidden_modules
    banned = {"ResearchLoop", "ExperimentRunner", "ToolAdapter", "ToolRegistry",
              "KaliControlledExecutor", "LabControlledToolExecutor",
              "MacOSKeychainCredentialProvider", "VmrunCredentialBoundary",
              "VmrunProgramAdapter", "GuestCredential", "Thread", "Popen"}
    assert names & banned == set(), names & banned
    assert identifiers & banned == set(), identifiers & banned


def test_activity_module_calls_no_lifecycle_methods():
    """Only conn.execute is permitted; nothing may be run/started/stopped."""
    src = (_ROOT / "app" / "activity.py").read_text()
    tree = ast.parse(src)
    lifecycle = {"run", "start", "stop", "pause", "resume", "emergency_stop",
                 "submit", "execute", "record", "commit"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr not in lifecycle:
                continue
            recv = node.func.value
            recv_name = (recv.attr if isinstance(recv, ast.Attribute)
                         else recv.id if isinstance(recv, ast.Name) else None)
            assert node.func.attr == "execute" and recv_name in {"_conn", "conn"}, \
                (node.func.attr, recv_name)


def test_public_api_is_minimal():
    import inspect
    public = sorted(n for n, _ in inspect.getmembers(NovaActivityReader,
                                                     inspect.isfunction)
                    if not n.startswith("_"))
    assert public == ["read_after"]
