import pytest

from bugbounty_ai.config.settings import Mode, Settings, UnsafeModeError
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState


def test_recover_lands_in_paused_not_running(machine):
    machine.start()
    machine.pause(next_actions={"queue": ["x"]})
    # Simulate a crash by dropping the in-memory object and reloading state.
    machine.stop()
    state, cp = machine.recover()
    assert state == SessionState.PAUSED  # never auto-RUNNING
    assert cp is not None


def test_recovery_hook_failure_keeps_paused_and_audited(machine):
    machine.start()
    machine.pause()
    machine.stop()

    def failing_hook(_cp):
        return False  # e.g. policy_version changed since checkpoint

    state, _ = machine.recover(hooks=[failing_hook])
    assert state == SessionState.PAUSED
    # The failure must be recorded in the audit trail.
    actions = [e.action for e in machine.audit.events(machine.session_id)]
    assert "session.recover.complete" in actions
    complete = [
        e for e in machine.audit.events(machine.session_id)
        if e.action == "session.recover.complete"
    ][-1]
    assert complete.details["hooks_passed"] is False


def test_recovery_blocked_while_kill_switch_engaged(machine):
    from bugbounty_ai.control.state_machine import EmergencyLatched

    machine.start()
    machine.pause()  # writes a checkpoint so recovery has something to restore
    machine.emergency_stop()
    with pytest.raises(EmergencyLatched):
        machine.recover()
    # After a human clears it, recovery proceeds to PAUSED.
    machine.clear_emergency()
    state, _ = machine.recover()
    assert state == SessionState.PAUSED


def test_lab_is_default_mode():
    s = Settings()
    assert s.mode is Mode.LAB


def test_live_mode_requires_ack():
    with pytest.raises(UnsafeModeError):
        Settings(mode=Mode.AUTHORIZED_BUG_BOUNTY)
    # With an explicit ack it is allowed (still no network happens here).
    ok = Settings(mode=Mode.AUTHORIZED_BUG_BOUNTY, authorization_ack="prog#123 signed")
    assert ok.mode is Mode.AUTHORIZED_BUG_BOUNTY
