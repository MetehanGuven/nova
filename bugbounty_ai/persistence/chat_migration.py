"""Explicit offline rollback tool. Never defaults to the user's database."""
import argparse
import sqlite3
from pathlib import Path


def restore_pre_v16(path):
    path = Path(path)
    source_path = Path(str(path) + ".pre-v16.bak")
    if not path.is_file() or not source_path.is_file():
        raise ValueError("Database and pre-v16 backup are required.")
    source = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True)
    target = sqlite3.connect(str(path), timeout=0)
    try:
        version = source.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        if not version or int(version[0]) >= 16:
            raise ValueError("Backup is not a pre-v16 database.")
        # Fails if another writer is active. The documented prerequisite is
        # that Nova and its backend are closed before invoking this tool.
        target.execute("PRAGMA journal_mode=DELETE")
        snapshot_path = Path(str(path) + ".v16-rollback.bak")
        if snapshot_path.exists():
            raise ValueError("Rollback snapshot already exists; preserve it before retrying.")
        snapshot = sqlite3.connect(str(snapshot_path))
        try:
            target.backup(snapshot)
        finally:
            snapshot.close()
        snapshot_path.chmod(0o600)
        source.backup(target)
    finally:
        source.close()
        target.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Restore pre-v16 DB after closing Nova/backend; retain v16 snapshot.")
    parser.add_argument("database", help="Explicit database path")
    parser.add_argument("--restore-pre-v16", action="store_true", required=True)
    args = parser.parse_args()
    restore_pre_v16(args.database)
    print("Pre-v16 database restored; v16 data retained in rollback snapshot.")
