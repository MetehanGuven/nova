import threading

import pytest

from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.persistence import db
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.load_lock import LocalModelLoadLock
from bugbounty_ai.resource.metrics import (
    FakeMetricProvider,
    GuestSnapshot,
    HostSnapshot,
    MetricValue,
)
from bugbounty_ai.resource.verdict import VerdictLevel, evaluate


def M(v):
    return MetricValue.ok(v)


U = MetricValue.unknown()


def host_normal():
    return HostSnapshot(
        memory_pressure=M(0.2),
        free_memory_gb=M(6.0),
        total_memory_gb=M(16.0),
        swap_used_gb=M(0.0),
        cpu_load_ratio=M(0.3),
        thermal_pressure=M(0.1),
        on_battery=M(0.0),
        vm_reserved_gb=M(4.0),
    )


def host_degraded():
    h = host_normal()
    return HostSnapshot(
        memory_pressure=M(0.7),          # >= degraded 0.6
        free_memory_gb=M(4.0),
        total_memory_gb=M(16.0),
        swap_used_gb=M(0.0),
        cpu_load_ratio=M(0.3),
        thermal_pressure=M(0.1),
        on_battery=M(0.0),
        vm_reserved_gb=M(4.0),
    )


def host_critical():
    return HostSnapshot(
        memory_pressure=M(0.9),          # >= critical 0.85
        free_memory_gb=M(1.0),           # <= critical 1.5
        total_memory_gb=M(16.0),
        swap_used_gb=M(4.0),             # >= critical 3.0
        cpu_load_ratio=M(1.6),
        thermal_pressure=M(0.9),
        on_battery=M(1.0),
        vm_reserved_gb=M(4.0),
    )


# --- verdict levels ----------------------------------------------------------

def test_normal_allows_local_load():
    v = evaluate(host_normal())
    assert v.level is VerdictLevel.NORMAL
    assert v.allow_local_load is True
    assert v.pause_requested is False


def test_degraded_restricts_but_does_not_kill():
    v = evaluate(host_degraded())
    assert v.level is VerdictLevel.DEGRADED
    assert v.allow_local_load is True          # not auto-killed (2c/5)
    assert v.pause_requested is False
    assert v.prefer_api_offload is True
    assert v.context_scale < 1.0 and v.parallelism_scale < 1.0


def test_critical_refuses_local_and_requests_pause():
    v = evaluate(host_critical())
    assert v.level is VerdictLevel.CRITICAL
    assert v.allow_local_load is False         # (2c/6)
    assert v.pause_requested is True


# --- UNKNOWN metrics are conservative ----------------------------------------

def test_unknown_metric_forces_at_least_degraded():
    h = HostSnapshot(
        memory_pressure=U, free_memory_gb=U, total_memory_gb=U,
        swap_used_gb=U, cpu_load_ratio=U, thermal_pressure=U,
    )
    v = evaluate(h)
    assert v.level in (VerdictLevel.DEGRADED, VerdictLevel.CRITICAL)
    assert v.level is not VerdictLevel.NORMAL   # never green-light on missing data


def test_unknown_does_not_fabricate_values():
    # A single unknown alongside otherwise-normal signals must still degrade,
    # proving we don't silently substitute a "healthy" number.
    h = host_normal()
    h = HostSnapshot(
        memory_pressure=h.memory_pressure,
        free_memory_gb=h.free_memory_gb,
        total_memory_gb=h.total_memory_gb,
        swap_used_gb=h.swap_used_gb,
        cpu_load_ratio=h.cpu_load_ratio,
        thermal_pressure=U,                     # only thermal unknown
        on_battery=h.on_battery,
        vm_reserved_gb=h.vm_reserved_gb,
    )
    assert evaluate(h).level is VerdictLevel.DEGRADED


# --- host vs guest separation ------------------------------------------------

def test_guest_cannot_override_host_to_looser():
    # Host is CRITICAL; a perfectly healthy guest must NOT loosen it.
    healthy_guest = GuestSnapshot(
        reachable=M(1.0), free_memory_gb=M(8.0), swap_used_gb=M(0.0), disk_free_gb=M(50.0)
    )
    v = evaluate(host_critical(), healthy_guest)
    assert v.level is VerdictLevel.CRITICAL


def test_guest_can_only_tighten():
    # Host NORMAL, but guest unreachable -> tighten to DEGRADED, not below.
    bad_guest = GuestSnapshot(reachable=M(0.0))
    v = evaluate(host_normal(), bad_guest)
    assert v.level is VerdictLevel.DEGRADED


def test_vm_reservation_does_not_override_host_free_memory():
    # A large VM reservation is just host accounting; it must not by itself flip
    # a NORMAL host verdict. Only actual host memory signals drive the verdict.
    h = HostSnapshot(
        memory_pressure=M(0.2), free_memory_gb=M(6.0), total_memory_gb=M(16.0),
        swap_used_gb=M(0.0), cpu_load_ratio=M(0.3), thermal_pressure=M(0.1),
        vm_reserved_gb=M(8.0),   # big reservation, but host still healthy
    )
    assert evaluate(h).level is VerdictLevel.NORMAL


# --- determinism -------------------------------------------------------------

def test_same_input_same_verdict():
    a = evaluate(host_degraded())
    b = evaluate(host_degraded())
    assert a == b


# --- load lock: single residency & race safety -------------------------------

def test_two_big_models_cannot_both_be_resident():
    lock = LocalModelLoadLock()
    d1 = lock.acquire("qwen-7b", 4.5, allow_load=True)
    d2 = lock.acquire("llama-8b", 5.0, allow_load=True)
    assert d1.granted is True
    assert d2.granted is False and d2.reason == "ANOTHER_MODEL_RESIDENT"
    assert lock.current_owner == "qwen-7b"


def test_owner_can_release_then_other_loads():
    lock = LocalModelLoadLock()
    lock.acquire("a", 4.0, allow_load=True)
    assert lock.release("a") is True
    d = lock.acquire("b", 4.0, allow_load=True)
    assert d.granted is True and lock.current_owner == "b"


def test_non_owner_cannot_release():
    lock = LocalModelLoadLock()
    lock.acquire("a", 4.0, allow_load=True)
    with pytest.raises(PermissionError):
        lock.release("b")


def test_concurrent_acquire_exactly_one_wins():
    lock = LocalModelLoadLock()
    n = 32
    barrier = threading.Barrier(n)
    results = []
    lk = threading.Lock()

    def worker(i):
        barrier.wait()  # maximise contention
        d = lock.acquire(f"owner-{i}", 4.0, allow_load=True)
        with lk:
            results.append(d.granted)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1
    assert results.count(False) == n - 1


# --- governor facade ---------------------------------------------------------

def test_governor_critical_refuses_local_load():
    gov = ResourceGovernor(FakeMetricProvider(host_critical()))
    d = gov.can_load_local("qwen-7b", 4.5)
    assert d.granted is False and d.reason == "REFUSED_RESOURCE_VERDICT"
    assert gov.local_loaded is False


def test_governor_normal_allows_then_single_residency():
    gov = ResourceGovernor(FakeMetricProvider(host_normal()))
    assert gov.can_load_local("qwen-7b", 4.5).granted is True
    assert gov.can_load_local("llama-8b", 5.0).granted is False
    assert gov.local_owner == "qwen-7b"


def test_governor_pause_signal_only():
    gov = ResourceGovernor(FakeMetricProvider(host_critical()))
    assert gov.pause_requested() is True


def test_governor_does_not_touch_session_state(tmp_path):
    # A CRITICAL verdict must NOT change any SessionMachine state (2c/7).
    conn = db.connect(":memory:")
    settings = Settings(db_path=":memory:", control_dir=str(tmp_path / "ctl"))
    m = SessionMachine.create(conn, settings, "s-gov")
    m.start()
    assert m.state is SessionState.RUNNING

    gov = ResourceGovernor(FakeMetricProvider(host_critical()))
    _ = gov.verdict()
    _ = gov.pause_requested()
    _ = gov.can_load_local("x", 4.0)

    # State is unchanged; only the control plane may transition it.
    assert m.state is SessionState.RUNNING
    conn.close()


def test_governor_has_no_session_or_scope_imports():
    # Structural guarantee: the governor module IMPORTS neither the control-plane
    # state machine nor any scope/authorization layer (2c/7,15). We inspect the
    # actual import statements via AST, not docstring text.
    import ast
    import bugbounty_ai.resource.governor as g

    tree = ast.parse(open(g.__file__, encoding="utf-8").read())
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    joined = " ".join(imported).lower()
    assert "state_machine" not in joined
    assert "control" not in joined
    assert "scope" not in joined
    assert "policy_gate" not in joined  # not a scope layer, but ensure no coupling


def test_emergency_stop_independent_of_governor(tmp_path):
    # Emergency stop works regardless of governor state (2c/8).
    conn = db.connect(":memory:")
    settings = Settings(db_path=":memory:", control_dir=str(tmp_path / "ctl"))
    m = SessionMachine.create(conn, settings, "s-em")
    m.start()
    m.emergency_stop(reason="human")
    assert m.state is SessionState.EMERGENCY_STOPPED
    # Governor knows nothing about this and has no method to undo it.
    gov = ResourceGovernor(FakeMetricProvider(host_normal()))
    assert not hasattr(gov, "clear_emergency")
    conn.close()
