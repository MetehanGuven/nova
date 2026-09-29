"""Explicit offline rollback tool. Never defaults to the user's database."""
import argparse
import sqlite3
from pathlib import Path


def restore_pre_v16(path):
    return restore_backup(path, 16)


def restore_pre_v17(path):
    return restore_backup(path, 17)


def restore_backup(path, version_number):
    path = Path(path)
    source_path = Path(str(path) + f".pre-v{version_number}.bak")
    if not path.is_file() or not source_path.is_file():
        raise ValueError("Database and matching pre-migration backup are required.")
    source = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True)
    target = sqlite3.connect(str(path), timeout=0)
    try:
        version = source.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        if not version or int(version[0]) >= version_number:
            raise ValueError("Backup is not older than the requested migration.")
        # Fails if another writer is active. The documented prerequisite is
        # that Nova and its backend are closed before invoking this tool.
        target.execute("PRAGMA journal_mode=DELETE")
        snapshot_path = Path(str(path) + f".v{version_number}-rollback.bak")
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
    parser = argparse.ArgumentParser(description="Restore pre-migration DB after closing Nova/backend; retain newer snapshot.")
    parser.add_argument("database", help="Explicit database path")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--restore-pre-v16", action="store_true")
    group.add_argument("--restore-pre-v17", action="store_true")
    args = parser.parse_args()
    restore_backup(args.database, 17 if args.restore_pre_v17 else 16)
    print("Pre-migration database restored; newer data retained in rollback snapshot.")
