"""Phase 6.5 -- VMware Fusion control channel (readiness/query only).

Everything here runs against a FAKE vmrun adapter and a fake path-exists probe:
no test touches VMware, the host filesystem, a subprocess or the network.
"""
import ast
import inspect
import pathlib
import subprocess

import pytest

from bugbounty_ai.tools.kali_channel import (
    ChannelRequest,
    ChannelRequestError,
    ControlChannelError,
    KaliControlChannel,
)
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.tools.vmware_kali_channel import (
    SubprocessVmrunAdapter,
    VMwareChannelConfig,
    VMwareChannelConfigError,
    VMwareChannelNotReadyError,
    VMwareKaliChannel,
    VmrunAdapter,
    VmrunError,
    _VMRUN_READONLY_SUBCOMMANDS,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
VMX = "/Users/example/Virtual Machines.localized/Kali Linux.vmwarevm/Kali Linux.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
IP = "172.16.17.128"


class FakeVmrun(VmrunAdapter):
    def __init__(self, *, tools="running", ip=IP, calls=None):
        self._tools, self._ip, self.calls = tools, ip, calls if calls is not None else []

    def check_tools_state(self, vmx_path):
        self.calls.append(("checkToolsState", vmx_path))
        return self._tools

    def get_guest_ip(self, vmx_path):
        self.calls.append(("getGuestIPAddress", vmx_path))
        return self._ip


def _cfg(**over):
    base = dict(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                vmrun_path=VMRUN, expected_guest_ip=IP)
    base.update(over)
    return VMwareChannelConfig(**base)


def _chan(cfg=None, adapter=None, exists=None, sid="s1"):
    return VMwareKaliChannel(config=cfg or _cfg(), session_id=sid,
                             adapter=adapter or FakeVmrun(),
                             exists=exists or (lambda p: True))


# --- ABC conformance ------------------------------------------------------------

def test_conforms_to_kali_control_channel():
    ch = _chan()
    assert isinstance(ch, KaliControlChannel)
    assert issubclass(VMwareKaliChannel, KaliControlChannel)


# --- valid configuration + readiness --------------------------------------------

def test_valid_vmware_fusion_configuration_is_ready():
    fake = FakeVmrun()
    ch = _chan(adapter=fake, exists=lambda p: p in (VMX, VMRUN))
    readiness = ch.ensure_ready()
    assert readiness.tools_ready is True
    assert readiness.guest_ip == IP
    assert readiness.vmx_path == VMX
    # only the two read-only queries were ever issued
    assert {c[0] for c in fake.calls} <= {"checkToolsState", "getGuestIPAddress"}


# --- fail-closed configuration --------------------------------------------------

def test_wrong_hypervisor_rejected():
    class Other:  # not the VMware Fusion enum member
        pass
    with pytest.raises(VMwareChannelConfigError):
        _cfg(hypervisor=Other())


@pytest.mark.parametrize("over", [
    {"vmx_path": "Kali.vmx"},                 # not absolute
    {"vmx_path": "/tmp/Kali.txt"},            # wrong suffix
    {"vmx_path": ""},                         # empty
    {"vmrun_path": "vmrun"},                  # not absolute
    {"vmrun_path": ""},                       # empty
    {"expected_guest_ip": "not-an-ip"},       # invalid IP
])
def test_invalid_configuration_rejected(over):
    with pytest.raises(VMwareChannelConfigError):
        _cfg(**over)


def test_missing_vmrun_rejected():
    ch = _chan(exists=lambda p: p == VMX)  # vmrun absent
    with pytest.raises(VMwareChannelNotReadyError):
        ch.resolve_vmx()


def test_missing_vmx_rejected():
    ch = _chan(exists=lambda p: p == VMRUN)  # vmx absent
    with pytest.raises(VMwareChannelNotReadyError):
        ch.ensure_ready()


def test_vmware_tools_not_ready_rejected():
    ch = _chan(adapter=FakeVmrun(tools="installed"))
    assert ch.tools_ready() is False
    with pytest.raises(VMwareChannelNotReadyError):
        ch.ensure_ready()


@pytest.mark.parametrize("bad_ip", ["", "unknown", "10.0.0.5", "999.1.1.1"])
def test_guest_ip_invalid_or_mismatch_rejected(bad_ip):
    ch = _chan(adapter=FakeVmrun(ip=bad_ip))
    with pytest.raises(VMwareChannelNotReadyError):
        ch.guest_ip()


# --- subprocess isolation: no shell, fixed argv, no arbitrary command -----------

def test_subprocess_adapter_uses_list_argv_without_shell(monkeypatch):
    seen = {}

    class FakeProc:
        returncode = 0
        stdout = "running"
        stderr = ""

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return FakeProc()

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = SubprocessVmrunAdapter(VMRUN).check_tools_state(VMX)
    assert out == "running"
    assert seen["argv"] == [VMRUN, "checkToolsState", VMX]     # fixed structure
    assert isinstance(seen["argv"], list)
    assert seen["kwargs"].get("shell", False) is False         # never shell=True


def test_subprocess_adapter_refuses_non_allowlisted_subcommand(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("subprocess invoked for a non-allowlisted subcommand")
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(VmrunError):
        SubprocessVmrunAdapter(VMRUN)._query("start", VMX)  # blocked before subprocess


def test_allowlist_is_read_only_only():
    assert _VMRUN_READONLY_SUBCOMMANDS == {"checkToolsState", "getGuestIPAddress"}
    lifecycle = {"start", "stop", "reset", "suspend", "pause", "deleteVM",
                 "runProgramInGuest", "runScriptInGuest", "CopyFileFromHostToGuest"}
    assert _VMRUN_READONLY_SUBCOMMANDS & lifecycle == set()


def test_no_arbitrary_command_execution_surface():
    # The typed adapter exposes only the two read-only queries.
    public = [n for n, _ in inspect.getmembers(VmrunAdapter, inspect.isfunction)
              if not n.startswith("_")]
    assert sorted(public) == ["check_tools_state", "get_guest_ip"]
    # dispatch (the execution surface) refuses fail-closed.
    ch = _chan()
    with pytest.raises(ControlChannelError):
        ch.dispatch(ChannelRequest(session_id="s1", experiment_id="x1",
                                   action_type="observe.response"))


def test_module_source_has_no_shell_true_and_no_dynamic_exec():
    src = (_ROOT / "tools" / "vmware_kali_channel.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        # No real shell=True keyword on any call (ignore docstring prose).
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
        # No os.system / os.popen / eval / exec calls.
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
    forbidden = {"socket", "paramiko", "fabric", "requests", "urllib", "pty",
                 "telnetlib"}
    assert imported & forbidden == set(), imported & forbidden


# --- no credentials anywhere -----------------------------------------------------

def test_no_credential_fields_in_config():
    import dataclasses
    fields = {f.name for f in dataclasses.fields(VMwareChannelConfig)}
    assert fields == {"hypervisor", "vmx_path", "vmrun_path", "expected_guest_ip"}
    forbidden = {"password", "passwd", "secret", "token", "api_key", "apikey",
                 "credential", "credentials", "key", "passphrase", "gu", "gp",
                 "username", "user"}
    assert fields & forbidden == set()


def test_errors_do_not_leak_output(monkeypatch):
    class FakeProc:
        returncode = 7
        stdout = "SUPERSECRET-LEAK"
        stderr = "SUPERSECRET-LEAK"

    monkeypatch.setattr(subprocess, "run", lambda argv, **k: FakeProc())
    with pytest.raises(VmrunError) as ei:
        SubprocessVmrunAdapter(VMRUN).get_guest_ip(VMX)
    assert "SUPERSECRET-LEAK" not in str(ei.value)


# --- session isolation -----------------------------------------------------------

def test_session_isolation_on_dispatch():
    ch = _chan(sid="s1")
    with pytest.raises(ChannelRequestError):
        ch.dispatch(ChannelRequest(session_id="s2", experiment_id="x1",
                                   action_type="observe.response"))


# --- LAB default + gate/boundary authority untouched ----------------------------

def test_lab_default_registry_unchanged():
    names = sorted(t.name for t in default_lab_registry().all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_vmware_channel_not_wired_into_pipeline():
    # vmware/vmrun must appear in NONE of these files -- the VMware channel is
    # never wired into the research pipeline or the tool registry. Kali is now a
    # typed tool DEFINITION in registry.py's explicit coordinated-registry opt-in
    # (Step 32), so the "kali" substring ban applies only to the core pipeline
    # files, not to registry.py.
    for rel in ("research/runner.py", "research/loop.py", "tools/execution.py",
                "tools/adapter.py", "tools/registry.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "vmware" not in text and "vmrun" not in text, rel
    for rel in ("research/runner.py", "research/loop.py", "tools/execution.py",
                "tools/adapter.py"):
        assert "kali" not in (_ROOT / rel).read_text().lower(), rel
    from bugbounty_ai.tools.registry import (
        default_coordinated_registry, default_lab_registry)
    assert not any("kali" in t.name.lower() for t in default_lab_registry().all())
    assert any("kali" in t.name.lower() for t in default_coordinated_registry().all())
