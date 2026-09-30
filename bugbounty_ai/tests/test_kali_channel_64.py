"""Phase 6.4 -- KaliControlChannel seam.

Verifies the seam is a narrow, typed, fail-closed interface with a null default
that performs no I/O, that the executor holds the null channel by default and
rejects non-channel injection, and that none of it changes the LAB path.
"""
import ast
import inspect
import pathlib
import socket
import subprocess

import pytest

from bugbounty_ai.tools.kali_channel import (
    ChannelRequest,
    ChannelRequestError,
    ChannelResult,
    ControlChannelClosedError,
    ControlChannelError,
    KaliControlChannel,
    NullControlChannel,
    UnsafeChannelError,
)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor,
    KaliAccessMethod,
    KaliConnectionSpec,
    KaliControlledExecutor,
    KaliExecutorNotEnabledError,
    KaliNetworkMode,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _spec():
    return KaliConnectionSpec(
        hypervisor=Hypervisor.VMWARE_FUSION,
        access_method=KaliAccessMethod.UNCONFIGURED,
        network_mode=KaliNetworkMode.HOST_ONLY,
        guest_identifier="kali-lab")


def _req():
    return ChannelRequest(session_id="s1", experiment_id="x1",
                          action_type="observe.response")


# --- ABC contract ---------------------------------------------------------------

def test_channel_is_an_abc_with_one_operation():
    assert inspect.isabstract(KaliControlChannel)
    with pytest.raises(TypeError):
        KaliControlChannel()  # cannot instantiate the interface
    assert issubclass(NullControlChannel, KaliControlChannel)
    # Surface is intentionally tiny: exactly one public operation, `dispatch`.
    public = [n for n, _ in inspect.getmembers(KaliControlChannel, inspect.isfunction)
              if not n.startswith("_")]
    assert public == ["dispatch"]


def test_channel_surface_has_no_command_execution_field():
    fields = {f.name for f in __import__("dataclasses").fields(ChannelRequest)}
    assert fields == {"session_id", "experiment_id", "action_type", "target_ref"}
    forbidden = {"command", "cmd", "argv", "args", "script", "shell",
                 "env", "handler", "callable", "payload"}
    assert fields & forbidden == set()


def test_request_metadata_fails_closed():
    with pytest.raises(ChannelRequestError):
        ChannelRequest(session_id="", experiment_id="x", action_type="observe.response")
    with pytest.raises(ChannelRequestError):
        ChannelRequest(session_id="s", experiment_id="", action_type="observe.response")
    # action type must pass the F3 allowlist
    with pytest.raises(Exception):
        ChannelRequest(session_id="s", experiment_id="x", action_type="rm -rf /")


# --- null channel refuses every call --------------------------------------------

def test_null_channel_refuses_dispatch():
    ch = NullControlChannel()
    with pytest.raises(ControlChannelClosedError):
        ch.dispatch(_req())
    # catchable as the whole channel-error family
    with pytest.raises(ControlChannelError):
        ch.dispatch(_req())


def test_null_channel_performs_no_io(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("I/O attempted by NullControlChannel")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(ControlChannelError):
        NullControlChannel().dispatch(_req())


def test_channel_module_imports_no_execution_primitive():
    src = (_ROOT / "tools" / "kali_channel.py").read_text()
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden = {"subprocess", "socket", "ssl", "paramiko", "fabric", "requests",
                 "urllib", "http", "importlib", "os", "pty", "telnetlib", "asyncio"}
    assert imported & forbidden == set(), imported & forbidden


# --- executor <-> channel wiring ------------------------------------------------

def test_executor_defaults_to_null_channel():
    ex = KaliControlledExecutor(spec=_spec())
    assert isinstance(ex.channel, NullControlChannel)


def test_executor_accepts_a_real_channel_but_still_refuses_execute():
    ex = KaliControlledExecutor(spec=_spec(), channel=NullControlChannel())
    # Even with a channel present, execute() fails closed before any dispatch.
    with pytest.raises(KaliExecutorNotEnabledError):
        ex.execute(experiment=None)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [
    lambda r: r,                 # a callable "handler"
    object(),                    # arbitrary object
    "NullControlChannel",        # a string name
    {"dispatch": lambda r: r},   # a dict masquerading as a channel
])
def test_executor_rejects_non_channel_injection(bad):
    with pytest.raises(UnsafeChannelError):
        KaliControlledExecutor(spec=_spec(), channel=bad)  # type: ignore[arg-type]


def test_execute_with_channel_present_does_no_io(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("I/O attempted via the executor")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    ex = KaliControlledExecutor(spec=_spec())
    with pytest.raises(KaliExecutorNotEnabledError):
        ex.execute(experiment=None)  # type: ignore[arg-type]


# --- LAB path untouched, channel not wired into production -----------------------

def test_channel_is_confined_to_the_opt_in_coordinated_registry():
    # The core research pipeline stays free of the Kali control channel: the
    # loop, runner and tool boundary/adapter never reference it. (Step 32 added
    # Kali as a typed tool DEFINITION inside the explicit coordinated-registry
    # opt-in in registry.py, so registry.py is no longer part of this ban; the
    # channel itself is never imported into the core files below.)
    for rel in ("research/runner.py", "research/loop.py",
                "tools/execution.py", "tools/adapter.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "kali" not in text and "controlchannel" not in text, rel
    # The LAB default registry stays Kali-free; Kali enters only via the explicit
    # coordinated registry, whose execution remains gated.
    from bugbounty_ai.tools.registry import (
        default_coordinated_registry, default_lab_registry)
    assert not any("kali" in t.name.lower() for t in default_lab_registry().all())
    assert any("kali" in t.name.lower() for t in default_coordinated_registry().all())


def test_channel_result_is_a_typed_frozen_pair():
    r = ChannelResult(outcome="unknown", detail="x")
    with pytest.raises(Exception):
        r.outcome = "changed"  # type: ignore[misc]
