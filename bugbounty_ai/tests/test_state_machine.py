import pytest

from bugbounty_ai.control.state_machine import InvalidTransition, SessionMachine
from bugbounty_ai.control.states import SessionState


def test_created_then_start(machine):
    assert machine.state == SessionState.CREATED
    machine.start()
    assert machine.state == SessionState.RUNNING


def test_pause_resume_roundtrip(machine):
    machine.start()
    machine.pause(next_actions={"queue": ["map_attack_surface"]})
    assert machine.state == SessionState.PAUSED
    machine.resume()
    assert machine.state == SessionState.RUNNING


def test_pause_writes_checkpoint(machine):
    machine.start()
    before = len(machine.checkpoints.all_for(machine.session_id))
    machine.pause()
    after = len(machine.checkpoints.all_for(machine.session_id))
    assert after == before + 1


def test_invalid_transition_rejected(machine):
    # Cannot resume something that was never running/paused.
    with pytest.raises(InvalidTransition):
        machine.resume()


def test_stop_is_terminalish(machine):
    machine.start()
    machine.stop()
    assert machine.state == SessionState.STOPPED
    with pytest.raises(InvalidTransition):
        machine.start()


def test_emergency_from_running(machine):
    machine.start()
    machine.emergency_stop(reason="test")
    assert machine.state == SessionState.EMERGENCY_STOPPED
    assert machine.kill_switch_engaged() is True


def test_emergency_is_idempotent(machine):
    machine.start()
    machine.emergency_stop()
    # Second call must not raise and must remain emergency-stopped.
    assert machine.emergency_stop() == SessionState.EMERGENCY_STOPPED


def test_latched_kill_switch_blocks_operations(machine):
    from bugbounty_ai.control.state_machine import EmergencyLatched

    machine.start()
    machine.emergency_stop()
    # While the kill switch is latched, any normal operation must be refused.
    with pytest.raises(EmergencyLatched):
        machine.start()


def test_status_shape(machine):
    st = machine.status()
    for key in ("session_id", "mode", "state", "kill_switch", "checkpoints"):
        assert key in st
    assert st["mode"] == "LAB"


# --- public fail() lifecycle API (step 4.1) ---------------------------------

def test_running_can_fail(machine):
    machine.start()
    assert machine.fail(reason="loop_error") == SessionState.FAILED
    assert machine.state == SessionState.FAILED


def test_fail_is_audited_with_its_reason(machine):
    machine.start()
    machine.fail(reason="loop_error")
    actions = [e.action for e in machine.audit.events(machine.session_id)]
    assert "session.failed" in actions
    event = next(e for e in machine.audit.events(machine.session_id)
                 if e.action == "session.failed")
    assert event.details.get("reason") == "loop_error"


def test_fail_defaults_to_the_system_actor(machine):
    machine.start()
    machine.fail()
    event = next(e for e in machine.audit.events(machine.session_id)
                 if e.action == "session.failed")
    assert event.actor == "SYSTEM"        # a failure is detected, not requested


def test_fail_from_created_is_allowed(machine):
    assert machine.fail(reason="startup") == SessionState.FAILED


def test_fail_from_stopped_is_rejected(machine):
    machine.start()
    machine.stop()
    with pytest.raises(InvalidTransition):
        machine.fail(reason="too late")
    assert machine.state == SessionState.STOPPED


def test_fail_refuses_while_the_kill_switch_is_latched(machine):
    """An emergency stop has already decided the outcome."""
    from bugbounty_ai.control.state_machine import EmergencyLatched
    machine.start()
    machine.emergency_stop(reason="human")
    with pytest.raises((EmergencyLatched, InvalidTransition)):
        machine.fail(reason="loop_error")
    assert machine.state == SessionState.EMERGENCY_STOPPED


def test_fail_does_not_reimplement_transition_logic():
    """The public wrapper must delegate to the single authoritative applier."""
    import ast
    import inspect
    from bugbounty_ai.control import state_machine as sm
    tree = ast.parse(inspect.getsource(sm))
    fn = next(n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "fail")
    called = {n.func.attr for n in ast.walk(fn)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert "_transition" in called          # delegates
    assert "_set_state" not in called       # does not bypass the applier
    assert "execute" not in called          # writes no SQL of its own
