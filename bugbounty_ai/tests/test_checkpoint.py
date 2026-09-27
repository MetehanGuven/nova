import pytest

from bugbounty_ai.persistence.checkpoint import CheckpointCorruption, CheckpointStore


def test_save_and_latest_valid(conn, machine):
    store = CheckpointStore(conn)
    store.save(machine.session_id, {"a": 1}, reason="unit")
    store.save(machine.session_id, {"a": 2}, reason="unit")
    cp = store.latest_valid(machine.session_id)
    assert cp.payload["a"] == 2
    assert cp.seq == 2  # note: machine.create wrote none; these are seq 1,2


def test_corrupt_latest_falls_back(conn, machine):
    store = CheckpointStore(conn)
    store.save(machine.session_id, {"v": "good"}, reason="unit")
    bad = store.save(machine.session_id, {"v": "bad"}, reason="unit")
    # Tamper with the newest checkpoint's payload without fixing checksum.
    conn.execute(
        "UPDATE checkpoints SET payload = ? WHERE checkpoint_id = ?",
        ('{"v": "tampered"}', bad.checkpoint_id),
    )
    conn.commit()
    cp = store.latest_valid(machine.session_id)
    assert cp.payload["v"] == "good"  # fell back to the earlier valid snapshot


def test_all_corrupt_raises(conn, machine):
    store = CheckpointStore(conn)
    only = store.save(machine.session_id, {"v": 1}, reason="unit")
    conn.execute(
        "UPDATE checkpoints SET payload = ? WHERE checkpoint_id = ?",
        ('{"v": 999}', only.checkpoint_id),
    )
    conn.commit()
    with pytest.raises(CheckpointCorruption):
        store.latest_valid(machine.session_id)


def test_idempotency_ledger(conn, machine):
    store = CheckpointStore(conn)
    first = store.record_operation(machine.session_id, "op-123")
    second = store.record_operation(machine.session_id, "op-123")
    assert first is True
    assert second is False
    assert store.is_operation_done("op-123") is True
    assert store.is_operation_done("never") is False
