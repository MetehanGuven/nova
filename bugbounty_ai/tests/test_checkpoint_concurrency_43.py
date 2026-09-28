"""Loop checkpoint and operator stop can save concurrently on separate connections."""
from concurrent.futures import ThreadPoolExecutor
import threading
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.checkpoint import CheckpointStore


def test_concurrent_checkpoint_sequences_are_atomic(tmp_path):
    path = str(tmp_path / 'concurrent.db')
    conn = db.connect(path)
    conn.execute("INSERT INTO sessions VALUES ('s-race','LIVE','RUNNING','now','now','lab:local','v1')")
    conn.commit(); conn.close()
    barrier = threading.Barrier(2)
    def save_many(actor):
        conn = db.connect(path)
        store = CheckpointStore(conn)
        try:
            barrier.wait()
            return [store.save('s-race', {'writer':actor, 'index':n}, reason='concurrency').seq for n in range(30)]
        finally:
            conn.close()
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(save_many, actor) for actor in ('loop', 'stop')]
        sequences = [seq for task in tasks for seq in task.result()]
    assert sorted(sequences) == list(range(1, 61))
    conn = db.connect(path)
    assert conn.execute("SELECT count(*) FROM checkpoints").fetchone()[0] == 60
    assert CheckpointStore(conn).latest_valid('s-race').seq == 60
    conn.close()
