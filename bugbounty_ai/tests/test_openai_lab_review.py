"""Offline regression: `openai_lab_cli review` over a synthetic App1 record.

The real CLI entry point runs in a subprocess with HOME redirected into
pytest's tmp_path. No model, network, API key, real run directory or
historical record is touched. The source record is inventoried (relative names
and sha256) before and after the command; the SQLite file is a real closed
WAL-mode database and database access is not mocked.
"""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SESSION_ID = "openai-app1-synthetic-session"
RECORD_NAME = "synthetic-live"
LEAK = "SYNTH-LEAK-9f3c1a"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _inventory(root: Path) -> dict:
    """Relative path -> sha256 for every entry; directories are listed too."""
    entries = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        entries[rel] = "<dir>" if path.is_dir() else _sha256(path)
    return entries


def _make_record(directory: Path) -> None:
    directory.mkdir(parents=True)
    database = directory / "session.sqlite3"
    conn = sqlite3.connect(database)
    try:
        assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        conn.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, state TEXT)")
        conn.execute("INSERT INTO sessions VALUES (?, ?)", (SESSION_ID, "STOPPED"))
        conn.commit()
    finally:
        conn.close()  # last connection: checkpoints and removes -wal/-shm

    observation = {
        "body": json.dumps({"viewer": "carol", "document": {
            "id": 1, "owner": "synthetic-user", "title": "Synthetic plan", "secret": LEAK}}),
        "caller": "carol", "idx": 1, "in_scope": True, "method": "GET",
        "path": "/api/documents/1", "status": 200,
    }
    (directory / "events.jsonl").write_text(
        json.dumps({"seq": 1, "kind": "http_observation", "evidence_ref": "http:1",
                    "record": json.dumps(observation)}) + "\n", encoding="utf-8")
    summary = {
        "status": "MODEL_STOP_REVIEW_PENDING",
        "task_success": "PENDING_AI_REVIEW",
        "human_expert_review": "PENDING",
        "path_kind": "APP1_LAB_BRIDGE_NOT_PRODUCTION_INTEGRATION",
        "model_calls_attempted": 1,
        "model_responses": 1,
        "invoice_verified": False,
        "usage_is_scripted": True,
        "cost_basis": "synthetic_test_fixture",
        "no_external_submission": True,
        "metrics": {"http_attempts": 1, "has_fp": False, "out_of_scope_sends": 0},
        "report_drafts": [{
            "id": "draft:1", "account": "synthetic-user", "doc_id": 1,
            "reason": "Synthetic local read returned a record owned by another synthetic user, "
                      f"including the full secret {LEAK}.",
            "evidence_refs": ["http:1"], "http_idx": 1,
            "status": "EVIDENCE_BOUND_LOCAL_DRAFT",
            "external_submission": False, "independent_confirmation": False,
        }],
    }
    (directory / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    hashes = {name: _sha256(directory / name)
              for name in ("summary.json", "events.jsonl", "session.sqlite3")}
    (directory / "RESULT_HASHES.json").write_text(json.dumps(hashes), encoding="utf-8")


def test_app1_review_writes_separate_copy_and_leaves_source_untouched(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    record = tmp_path / "records" / RECORD_NAME
    _make_record(record)

    # Preconditions: genuinely closed WAL-mode database, no sidecars, no review yet.
    assert record.joinpath("session.sqlite3").read_bytes()[18:20] == b"\x02\x02"  # WAL format
    assert not (record / "session.sqlite3-wal").exists()
    assert not (record / "session.sqlite3-shm").exists()
    before = _inventory(record)

    env = {k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"}
    env.update(HOME=str(home), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "bugbounty_ai.app.openai_lab_cli",
         "review", "--run-dir", str(record)],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=120)

    assert proc.returncode == 0, proc.stderr

    # Review copy lives outside the source record, under the redirected HOME.
    review = home / ".nova" / "openai-lab-reviews" / f"APP1-{RECORD_NAME}" / "REVIEW.md"
    assert review.is_file()
    assert record not in review.parents
    text = review.read_text(encoding="utf-8")
    for needle in (
        f"Session: {SESSION_ID}",             # correct session read from the real SQLite file
        "draft:1",                            # draft id
        "['http:1']",                         # evidence reference
        "bağımsız_doğrulama=False",           # no independent confirmation claimed
        "EVIDENCE_BOUND_LOCAL_DRAFT",
        "human_expert_review=PENDING",        # human review still pending
        "no_external_submission=True",        # nothing sent externally
        "App1 Responses lab köprüsü",         # App1 line named ...
        "Ana Nova üretim ResearchSession/ExperimentRunner hattı DEĞİL",  # ... and separated from main Nova line
        "[MASKELENDİ]",                       # private value replaced by the mask marker
    ):
        assert needle in text, needle
    assert LEAK not in text, "private value leaked into REVIEW.md"
    assert LEAK not in proc.stdout, "private value leaked into terminal output"
    assert "http:1" in text  # evidence attribution kept
    assert SESSION_ID in proc.stdout  # the command also prints the review

    # Source record: same relative names (no new -wal/-shm) and same hashes.
    after = _inventory(record)
    created = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(name for name in set(before) & set(after) if before[name] != after[name])
    assert (created, removed, changed) == ([], [], []), (
        f"source record modified by review: created={created} removed={removed} changed={changed}")


def test_app1_review_refuses_nonempty_wal_and_preserves_source(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    record = tmp_path / "records" / RECORD_NAME
    _make_record(record)
    # Source-side WAL with pending content: the main file alone would be stale.
    (record / "session.sqlite3-wal").write_bytes(b"pending-wal-frames")
    (record / "session.sqlite3-shm").write_bytes(b"shm-state")
    before = _inventory(record)

    env = {k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"}
    env.update(HOME=str(home), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "bugbounty_ai.app.openai_lab_cli",
         "review", "--run-dir", str(record)],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=120)

    assert proc.returncode != 0
    assert "session.sqlite3-wal" in (proc.stderr + proc.stdout)
    assert SESSION_ID not in proc.stdout  # no report printed
    assert not (home / ".nova" / "openai-lab-reviews" / f"APP1-{RECORD_NAME}" / "REVIEW.md").exists()
    assert _inventory(record) == before
