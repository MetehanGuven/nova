"""End-to-end demo of the control/persistence layer.

Run from the repo root:  python3 -m bugbounty_ai.scripts.demo_lifecycle

It uses an on-disk SQLite file so you can see that state genuinely survives a
simulated process restart. No network. No target. Pure infrastructure.
"""
from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db


def print_journal(machine: SessionMachine) -> None:
    print("\n--- research journal (from audit log) ---")
    for e in machine.audit.events(machine.session_id):
        ts = e.created_at.split("T")[1].rstrip("Z")
        print(f"  {ts}  [{e.actor:<6}] {e.action}")
    ok, bad = machine.audit.verify_chain()
    print(f"--- audit chain intact: {ok} (first bad seq: {bad}) ---")


def main() -> None:
    workdir = Path(tempfile.mkdtemp(prefix="bbai_demo_"))
    db_path = str(workdir / "bugbounty_ai.db")
    settings = Settings(db_path=db_path, control_dir=str(workdir / ".control"))
    sid = f"demo-{uuid.uuid4().hex[:8]}"

    print(f"workdir: {workdir}")
    print(f"session: {sid}  mode: {settings.mode.value}\n")

    # --- process #1: do some work, then pause ---
    conn = db.connect(db_path)
    m = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    m.start()
    print(f"state after start:  {m.state.value}")
    m.pause(next_actions={"queue": ["map_attack_surface", "enumerate_endpoints"]})
    print(f"state after pause:  {m.state.value}")
    conn.close()  # simulate the process dying here

    # --- process #2: cold start, recover from disk ---
    print("\n*** simulating process restart ***")
    conn2 = db.connect(db_path)
    m2 = SessionMachine.load(conn2, settings, sid)
    print(f"state read from disk: {m2.state.value}")
    state, cp = m2.recover()
    print(f"state after recover:  {state.value}  (lands in PAUSED, never auto-RUNNING)")
    print(f"restored checkpoint:  seq={cp.seq} reason={cp.reason!r}")
    print(f"pending next_actions: {cp.payload.get('next_actions')}")

    # A human explicitly resumes -- only a human, never the model.
    m2.resume()
    print(f"state after resume:   {m2.state.value}")

    # Idempotency: an operation already recorded before the crash is skipped.
    first = m2.checkpoints.record_operation(sid, "experiment-batch-1")
    replay = m2.checkpoints.record_operation(sid, "experiment-batch-1")
    print(f"\nidempotency  first-record={first}  replay-record={replay}")

    print_journal(m2)
    conn2.close()
    print(f"\n(inspect the DB at {db_path} if you like)")


if __name__ == "__main__":
    main()
