"""Phase 6.6 -- typed guest-action execution boundary.

No real guest I/O: the production transports fail closed, and a deterministic
fake transport stands in where a working transport is exercised.
"""
import ast
import dataclasses
import inspect
import pathlib
import subprocess

import pytest

from bugbounty_ai.research.experiment import (
    ALLOWED_ACTION_TYPES,
    ActionRisk,
    InvalidActionType,
    risk_for_action,
)
from bugbounty_ai.tools.guest_actions import (
    FailClosedGuestTransport,
    GuestActionMapper,
    GuestOperation,
    GuestOperationKind,
    GuestOperationTransport,
    UnsupportedGuestActionError,
    _ACTION_TO_OPERATION,
)
from bugbounty_ai.tools.kali_channel import ControlChannelClosedError, ControlChannelError
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.tools.vmware_kali_channel import (
    VMwareChannelConfig,
    VMwareGuestTransport,
    VMwareKaliChannel,
    VmrunAdapter,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"


class _FakeVmrun(VmrunAdapter):
    def check_tools_state(self, vmx_path):
        return "running"

    def get_guest_ip(self, vmx_path):
        return "172.16.17.128"


class FakeGuestTransport(GuestOperationTransport):
    """Deterministic test transport: never touches a guest, returns a fixed
    result keyed only by the operation kind."""
    _OUTCOMES = {
        GuestOperationKind.OBSERVE_RESPONSE: "unknown",
        GuestOperationKind.COMPARE_RESOURCE_ACCESS: "no_difference",
        GuestOperationKind.PROBE_PARAMETER: "unknown",
        GuestOperationKind.COMPARE_ROLE_ACCESS: "no_difference",
    }

    def execute(self, operation):
        from bugbounty_ai.tools.kali_channel import ChannelResult
        return ChannelResult(outcome=self._OUTCOMES[operation.kind],
                             detail=f"fake:{operation.kind.value}")


def _vmware_channel(sid="s1"):
    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                              vmrun_path=VMRUN)
    return VMwareKaliChannel(config=cfg, session_id=sid, adapter=_FakeVmrun(),
                             exists=lambda p: True)


# --- deterministic, complete mapping --------------------------------------------

def test_every_f3_action_has_a_deterministic_mapping():
    # The system IP task has its own gated terminal path, not an F3 guest operation.
    assert set(_ACTION_TO_OPERATION) == set(ALLOWED_ACTION_TYPES) - {"system.network_summary"}
    mapper = GuestActionMapper()
    for action in _ACTION_TO_OPERATION:
        op1 = mapper.to_operation(action, session_id="s1", experiment_id="x1")
        op2 = mapper.to_operation(action, session_id="s1", experiment_id="x1")
        assert op1 == op2                       # deterministic
        assert op1.kind is _ACTION_TO_OPERATION[action]
        assert op1.risk is risk_for_action(action)
    with pytest.raises(UnsupportedGuestActionError):
        mapper.to_operation("system.network_summary", session_id="s1", experiment_id="x1")


def test_unknown_action_fails_closed():
    mapper = GuestActionMapper()
    for bad in ("rm -rf /", "observe", "exec.shell", "", "OBSERVE.RESPONSE"):
        with pytest.raises((InvalidActionType, UnsupportedGuestActionError)):
            mapper.to_operation(bad, session_id="s1", experiment_id="x1")


# --- no command can enter the operation object ----------------------------------

def test_operation_has_no_command_field():
    names = {f.name for f in dataclasses.fields(GuestOperation)}
    assert names == {"kind", "action_type", "risk", "session_id",
                     "experiment_id", "target_ref", "parameters"}
    forbidden = {"command", "cmd", "argv", "args", "script", "shell", "exec",
                 "payload", "program", "env"}
    assert names & forbidden == set()


def test_operation_rejects_unknown_kwargs():
    mapper = GuestActionMapper()
    op = mapper.to_operation("observe.response", session_id="s1", experiment_id="x1")
    with pytest.raises(TypeError):
        dataclasses.replace(op, command="rm -rf /")  # no such field


def test_operation_is_frozen_and_kind_must_match_action():
    mapper = GuestActionMapper()
    op = mapper.to_operation("observe.response", session_id="s1", experiment_id="x1")
    with pytest.raises(dataclasses.FrozenInstanceError):
        op.action_type = "compare.role_access"  # type: ignore[misc]
    # A hand-built, inconsistent operation is refused.
    with pytest.raises(UnsupportedGuestActionError):
        GuestOperation(kind=GuestOperationKind.COMPARE_ROLE_ACCESS,
                       action_type="observe.response",
                       risk=risk_for_action("observe.response"),
                       session_id="s1", experiment_id="x1")


def test_parameters_must_be_str_to_str():
    mapper = GuestActionMapper()
    with pytest.raises(UnsupportedGuestActionError):
        mapper.to_operation("probe.parameter", session_id="s1", experiment_id="x1",
                            parameters={"k": 123})  # type: ignore[dict-item]
    # a well-formed structured param survives as an immutable tuple of pairs
    op = mapper.to_operation("probe.parameter", session_id="s1", experiment_id="x1",
                             parameters={"role": "user", "field": "id"})
    assert op.parameters == (("field", "id"), ("role", "user"))
    assert isinstance(op.parameters, tuple)


# --- transports: no generic command runner, fail closed for real execution ------

def test_transport_interface_has_no_command_runner():
    public = [n for n, _ in inspect.getmembers(GuestOperationTransport, inspect.isfunction)
              if not n.startswith("_")]
    assert public == ["execute"]
    for banned in ("run", "exec", "shell", "run_program", "runProgram", "system"):
        assert not hasattr(GuestOperationTransport, banned)


def test_failclosed_transport_refuses():
    mapper = GuestActionMapper()
    op = mapper.to_operation("observe.response", session_id="s1", experiment_id="x1")
    with pytest.raises(ControlChannelError):
        FailClosedGuestTransport().execute(op)


def test_vmware_transport_is_typed_and_fail_closed():
    transport = VMwareGuestTransport(_vmware_channel(sid="s1"))
    mapper = GuestActionMapper()
    op = mapper.to_operation("compare.role_access", session_id="s1", experiment_id="x1")
    with pytest.raises(ControlChannelClosedError):
        transport.execute(op)


def test_vmware_transport_session_isolation():
    transport = VMwareGuestTransport(_vmware_channel(sid="s1"))
    mapper = GuestActionMapper()
    foreign = mapper.to_operation("observe.response", session_id="s2", experiment_id="x1")
    with pytest.raises(Exception) as ei:
        transport.execute(foreign)
    assert not isinstance(ei.value, ControlChannelClosedError)  # rejected earlier


def test_fake_transport_is_deterministic():
    mapper = GuestActionMapper()
    op = mapper.to_operation("compare.resource_access", session_id="s1", experiment_id="x1")
    t = FakeGuestTransport()
    assert t.execute(op).outcome == t.execute(op).outcome == "no_difference"


# --- no subprocess / shell reachable from model-controlled text ------------------

def test_module_does_no_io_and_has_no_shell():
    src = (_ROOT / "tools" / "guest_actions.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
    forbidden = {"subprocess", "socket", "ssl", "paramiko", "fabric", "requests",
                 "urllib", "os", "pty", "telnetlib"}
    assert imported & forbidden == set(), imported & forbidden


def test_model_text_cannot_trigger_subprocess(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("subprocess triggered by a guest operation")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    mapper = GuestActionMapper()
    # Even with hostile-looking parameter text, mapping + transport touch nothing.
    op = mapper.to_operation("probe.parameter", session_id="s1", experiment_id="x1",
                             parameters={"payload": "; rm -rf / #", "x": "$(whoami)"})
    with pytest.raises(ControlChannelError):
        VMwareGuestTransport(_vmware_channel()).execute(op)
    with pytest.raises(ControlChannelError):
        FailClosedGuestTransport().execute(op)


# --- no credential leakage ------------------------------------------------------

def test_no_credentials_in_operation_or_errors():
    names = {f.name for f in dataclasses.fields(GuestOperation)}
    assert names & {"password", "secret", "token", "api_key", "credential",
                    "user", "username", "key", "passphrase"} == set()
    try:
        GuestActionMapper().to_operation("nope.nope", session_id="s", experiment_id="x")
    except Exception as exc:
        assert "password" not in str(exc).lower() and "secret" not in str(exc).lower()


# --- existing architecture untouched --------------------------------------------

def test_lab_default_registry_unchanged():
    names = sorted(t.name for t in default_lab_registry().all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_guest_action_layer_not_wired_into_pipeline():
    for rel in ("research/runner.py", "research/loop.py", "tools/execution.py",
                "tools/adapter.py", "tools/registry.py", "research/executor.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "guestoperation" not in text and "guest_actions" not in text, rel
