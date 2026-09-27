import uuid

import pytest

from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.persistence import db
from bugbounty_ai.research.session import (
    InvalidSubstateTransition,
    OperationalStateError,
    ResearchSession,
)
from bugbounty_ai.research.states import ResearchSubstate
from bugbounty_ai.scope.authorization import AuthorizationContext


# ---- helpers ----------------------------------------------------------------

def _auth(scope_version="s1", policy_version="p1", source="lab:juice-shop"):
    return AuthorizationContext(
        program="lab:juice-shop", program_version="1",
        scope_version=scope_version, policy_version=policy_version,
        authorization_source=source,
    )


def _new(tmp_path, sid=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    rs = ResearchSession.create(conn, machine, _auth(), objective="find IDOR in lab")
    return conn, machine, rs, path, settings, sid


# ---- valid / invalid transitions --------------------------------------------

def test_initial_substate_is_scoping(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    assert rs.substate is ResearchSubstate.SCOPING
    conn.close()


def test_valid_forward_pipeline(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    chain = [ResearchSubstate.MODELING, ResearchSubstate.HYPOTHESIZING,
             ResearchSubstate.PLANNING, ResearchSubstate.EXPERIMENTING,
             ResearchSubstate.ANALYZING, ResearchSubstate.VALIDATING,
             ResearchSubstate.CONSOLIDATING]
    for dst in chain:
        rs.advance(dst)
    assert rs.substate is ResearchSubstate.CONSOLIDATING
    conn.close()


def test_invalid_transition_rejected(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    with pytest.raises(InvalidSubstateTransition):
        rs.advance(ResearchSubstate.VALIDATING)  # SCOPING -> VALIDATING not allowed
    conn.close()


def test_analyzing_can_loop_back_to_hypothesizing(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    for dst in [ResearchSubstate.MODELING, ResearchSubstate.HYPOTHESIZING,
                ResearchSubstate.PLANNING, ResearchSubstate.EXPERIMENTING,
                ResearchSubstate.ANALYZING]:
        rs.advance(dst)
    rs.advance(ResearchSubstate.HYPOTHESIZING)  # loop
    assert rs.substate is ResearchSubstate.HYPOTHESIZING
    conn.close()


# ---- operational (Phase 1) vs research state separation & sync --------------

def test_advance_requires_running(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    # Not started yet (CREATED) -> research cannot advance.
    with pytest.raises(OperationalStateError):
        rs.advance(ResearchSubstate.MODELING)
    conn.close()


def test_research_state_independent_of_operational_state(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    # Pausing operationally must not change the research substate value itself.
    rs.pause()
    assert machine.state is SessionState.PAUSED
    assert rs.substate is ResearchSubstate.MODELING
    # And research cannot advance while paused (operational authority is Phase 1).
    with pytest.raises(OperationalStateError):
        rs.advance(ResearchSubstate.HYPOTHESIZING)
    conn.close()


def test_phase1_still_owns_emergency_stop(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    machine.emergency_stop(reason="human")
    assert machine.state is SessionState.EMERGENCY_STOPPED
    # Research session has no method to override operational authority.
    assert not hasattr(rs, "emergency_stop")
    conn.close()


# ---- special states ---------------------------------------------------------

def test_approval_roundtrip_returns_to_prior_substate(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.advance(ResearchSubstate.HYPOTHESIZING)
    rs.request_approval(reason="risky experiment")
    assert rs.substate is ResearchSubstate.AWAITING_APPROVAL
    rs.grant_approval()
    assert rs.substate is ResearchSubstate.HYPOTHESIZING  # deterministic return
    conn.close()


def test_block_and_unblock(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.block(reason="provider unavailable")
    assert rs.substate is ResearchSubstate.BLOCKED
    rs.unblock()
    assert rs.substate is ResearchSubstate.MODELING
    conn.close()


def test_exhausted(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    rs.mark_exhausted(reason="budget")
    assert rs.substate is ResearchSubstate.EXHAUSTED
    conn.close()


# ---- checkpoint / recovery (healthy) ----------------------------------------

def test_checkpoint_and_recover_restores_substate(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.advance(ResearchSubstate.HYPOTHESIZING)
    rs.update_working(open_hypotheses=["h1", "h2"], pending_experiments=["e1"],
                      next_action="plan_experiment_for_h1")
    rs.pause()  # snapshots research state into the checkpoint
    conn.close()

    # "Restart": reopen from disk.
    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    report = rs2.recover(_auth())  # same authorization
    assert report.corrupted is False and report.stale is False and report.restored is True
    assert machine2.state is SessionState.PAUSED  # safe, never auto-RUNNING
    assert rs2.substate is ResearchSubstate.HYPOTHESIZING
    assert report.next_action == "plan_experiment_for_h1"
    conn2.close()


def test_recovery_is_idempotent(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.pause()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    r1 = rs2.recover(_auth())
    r2 = rs2.recover(_auth())  # second time -> same safe result
    assert r1.substate == r2.substate == ResearchSubstate.MODELING
    assert machine2.state is SessionState.PAUSED
    conn2.close()


def test_idempotency_ledger_survives_recovery(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    assert rs.record_operation("exp-batch-1") is True
    rs.pause()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    rs2.recover(_auth())
    # The pre-crash operation must not run again.
    assert rs2.is_operation_done("exp-batch-1") is True
    assert rs2.record_operation("exp-batch-1") is False
    conn2.close()


# ---- stale authorization ----------------------------------------------------

def test_stale_scope_version_blocks(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.pause()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    report = rs2.recover(_auth(scope_version="s2"))  # scope changed!
    assert report.stale is True
    assert report.restored is False
    assert rs2.substate is ResearchSubstate.BLOCKED
    assert rs2.stale is True
    conn2.close()


def test_stale_policy_version_blocks(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.pause()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    report = rs2.recover(_auth(policy_version="p2"))
    assert report.stale is True and rs2.substate is ResearchSubstate.BLOCKED
    conn2.close()


def test_authorization_source_change_blocks(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.pause()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    report = rs2.recover(_auth(source="hackerone:other-program"))
    assert report.stale is True and rs2.substate is ResearchSubstate.BLOCKED
    conn2.close()


def test_stale_recovery_never_auto_continues(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.advance(ResearchSubstate.HYPOTHESIZING)
    rs.pause()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    rs2.recover(_auth(scope_version="s99"))
    # Operational state must be PAUSED (never RUNNING) and substate BLOCKED.
    assert machine2.state is SessionState.PAUSED
    assert rs2.substate is ResearchSubstate.BLOCKED
    # A human must explicitly resume operationally before research can proceed.
    with pytest.raises(OperationalStateError):
        rs2.unblock()
    conn2.close()


# ---- corrupted checkpoint ---------------------------------------------------

def test_corrupted_checkpoint_safe_block(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    rs.pause()
    # Corrupt every checkpoint payload for this session.
    conn.execute("UPDATE checkpoints SET payload='{\"tampered\":true}' WHERE session_id=?", (sid,))
    conn.commit()
    conn.close()

    conn2 = db.connect(path)
    machine2 = SessionMachine.load(conn2, settings, sid)
    rs2 = ResearchSession.load(conn2, machine2)
    report = rs2.recover(_auth())
    assert report.corrupted is True
    assert rs2.substate is ResearchSubstate.BLOCKED
    # Never RUNNING after a corrupted recovery.
    assert machine2.state is not SessionState.RUNNING
    conn2.close()


# ---- secret / payload never leaks into checkpoint ---------------------------

def test_secret_not_persisted_in_checkpoint(tmp_path):
    conn, machine, rs, path, settings, sid = _new(tmp_path)
    machine.start()
    rs.update_working(validation_state={"api_key": "LEAKME", "step": "reproduce"},
                      next_action="do_x")
    rs.pause()
    # Inspect the stored checkpoint payload directly.
    row = conn.execute("SELECT payload FROM checkpoints WHERE session_id=? ORDER BY seq DESC LIMIT 1",
                       (sid,)).fetchone()
    assert "LEAKME" not in row["payload"]
    assert "***REDACTED***" in row["payload"]
    conn.close()


# ---- determinism ------------------------------------------------------------

def test_substate_machine_is_deterministic(tmp_path):
    conn, machine, rs, *_ = _new(tmp_path)
    machine.start()
    rs.advance(ResearchSubstate.MODELING)
    # Repeated invalid transition attempts always raise, never mutate.
    for _ in range(10):
        with pytest.raises(InvalidSubstateTransition):
            rs.advance(ResearchSubstate.CONSOLIDATING)
        assert rs.substate is ResearchSubstate.MODELING
    conn.close()
