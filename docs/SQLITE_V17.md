# SQLite v17 migration and offline rollback

v17 adds `network_send_permits` and `network_authority_epochs`; existing tables
and user rows are retained. Total: 31 application tables, 32 with sqlite_sequence.
Migration DDL/version update is transactional. Before upgrading an existing older
file, SQLite backup captures committed WAL contents as `<database>.pre-v17.bak`
with 0600 permissions, published atomically and never overwritten. Repeat opens
preserve the first backup. New disposable databases do not need a prior backup.

Verified only in disposable databases: v16→v17 retains an existing chat project,
repeat opens preserve rows/backup, injected DDL failure retains schema v16, and
offline rollback restores v16 while preserving a v17 snapshot. The actual user
database was not opened for migration or testing during this work.

## Rollback procedure

1. Close Nova and every backend using the selected database; cancel/reconcile
   owned active work first. Do not clear emergency files or delete user records.
2. Preserve the database, WAL/SHM and pre-v17 backup. Choose an explicit absolute
   database path. There is deliberately no default user path in the tool.
3. Run `.venv/bin/python -m bugbounty_ai.persistence.chat_migration /absolute/database.db --restore-pre-v17`.
   It refuses a missing/incompatible backup or existing rollback snapshot, retains
   current data as `<database>.v17-rollback.bak`, then uses SQLite backup to restore
   the older file. Do not run against an active application.
4. Use the v16 code (`06b3569`) with the restored database. Running v17 code again
   migrates it again. Older code refuses the un-restored newer schema.

Rollback restores the old snapshot: newer conversations/permit decisions remain
in the preserved v17 snapshot, not in the restored live database. Never restart
old guest work or replay a consumed/UNKNOWN request after rollback. Offline
process shutdown is a prerequisite; a lock check alone cannot prove shutdown.
