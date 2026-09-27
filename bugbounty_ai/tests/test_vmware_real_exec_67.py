"""Phase 6.7 -- first real VMware vmrun typed guest execution.

The only real path is a credential-free, read-only guest-environment
observation, gated behind an explicit default-disabled switch. F3 target
actions stay fail-closed (they would need guest credentials, which we refuse to
add). No test contacts the real host/VMware: a fake vmrun adapter is injected,
and subprocess is tripwired.
"""
import ast
import inspect
import pathlib
import subprocess

import pytest

from bugbounty_ai.tools.guest_actions import (
    GuestActionMapper,
    GuestEnvironmentOperation,
    GuestOperationKind,
)
from bugbounty_ai.tools.kali_channel import ControlChannelClosedError, ControlChannelError
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.tools.vmware_kali_channel import (
    SubprocessVmrunAdapter,
    VMwareChannelConfig,
    VMwareChannelNotReadyError,
    VMwareGuestTransport,
    VMwareKaliChannel,
    VmrunAdapter,
    VmrunError,
    _VMRUN_READONLY_SUBCOMMANDS,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
VMX = "/Users/example/Virtual Machines.localized/Kali Linux.vmwarevm/Kali Linux.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
IP = "172.16.17.128"


class SpyVmrun(VmrunAdapter):
    def __init__(self, *, tools="running", ip=IP):
        self._tools, self._ip, self.calls = tools, ip, []

    def check_tools_state(self, vmx_path):
        self.calls.append(("checkToolsState", vmx_path))
        return self._tools

    def get_guest_ip(self, vmx_path):
        self.calls.append(("getGuestIPAddress", vmx_path))
        return self._ip


def _channel(adapter=None, exists=None, sid="s1", expected_ip=IP):
    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                              vmrun_path=VMRUN, expected_guest_ip=expected_ip)
    return VMwareKaliChannel(config=cfg, session_id=sid,
                             adapter=adapter or SpyVmrun(),
                             exists=exists or (lambda p: True))


def _env_op(sid="s1"):
    return GuestEnvironmentOperation(session_id=sid)


# --- switch: default disabled, explicit enable ----------------------------------

def test_real_execution_disabled_by_default():
    t = VMwareGuestTransport(_channel())
    assert t.real_execution_enabled is False
    with pytest.raises(ControlChannelClosedError):
        t.observe_environment(_env_op())


def test_enable_is_explicit_and_boolean():
    assert VMwareGuestTransport(_channel(), enabled=True).real_execution_enabled is True
    # a truthy non-True value does not silently enable
    assert VMwareGuestTransport(_channel(), enabled=1).real_execution_enabled is False  # type: ignore[arg-type]


def test_enabled_real_observation_returns_bounded_result():
    spy = SpyVmrun()
    t = VMwareGuestTransport(_channel(adapter=spy), enabled=True)
    result = t.observe_environment(_env_op())
    assert result.outcome == "guest_environment_observed"
    assert result.detail == f"tools_ready=True guest_ip={IP}"
    assert len(result.detail) < 200                      # bounded
    assert {c[0] for c in spy.calls} == {"checkToolsState", "getGuestIPAddress"}


# --- readiness rejections (only when enabled) -----------------------------------

def test_missing_vmrun_rejected():
    t = VMwareGuestTransport(_channel(exists=lambda p: p == VMX), enabled=True)
    with pytest.raises(VMwareChannelNotReadyError):
        t.observe_environment(_env_op())


def test_wrong_vmx_rejected():
    t = VMwareGuestTransport(_channel(exists=lambda p: p == VMRUN), enabled=True)
    with pytest.raises(VMwareChannelNotReadyError):
        t.observe_environment(_env_op())


def test_tools_not_ready_rejected():
    t = VMwareGuestTransport(_channel(adapter=SpyVmrun(tools="installed")), enabled=True)
    with pytest.raises(VMwareChannelNotReadyError):
        t.observe_environment(_env_op())


@pytest.mark.parametrize("bad_ip", ["", "unknown", "10.0.0.5"])
def test_invalid_or_mismatched_guest_ip_rejected(bad_ip):
    t = VMwareGuestTransport(_channel(adapter=SpyVmrun(ip=bad_ip)), enabled=True)
    with pytest.raises(VMwareChannelNotReadyError):
        t.observe_environment(_env_op())


# --- F3 target actions stay fail-closed even when enabled -----------------------

def test_f3_target_actions_remain_fail_closed_even_when_enabled():
    spy = SpyVmrun()
    t = VMwareGuestTransport(_channel(adapter=spy), enabled=True)
    mapper = GuestActionMapper()
    for action in ("observe.response", "compare.resource_access",
                   "probe.parameter", "compare.role_access"):
        op = mapper.to_operation(action, session_id="s1", experiment_id="x1")
        with pytest.raises(ControlChannelClosedError):
            t.execute(op)
    assert spy.calls == []                               # never reached vmrun


# --- only the static op reaches vmrun; hostile text cannot -----------------------

def test_hostile_parameter_text_cannot_reach_subprocess(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("subprocess triggered by an F3 operation")
    monkeypatch.setattr(subprocess, "run", boom)
    spy = SpyVmrun()
    t = VMwareGuestTransport(_channel(adapter=spy), enabled=True)
    op = GuestActionMapper().to_operation(
        "probe.parameter", session_id="s1", experiment_id="x1",
        parameters={"p": "; rm -rf / #", "q": "$(id)", "vmx": "/etc/passwd"})
    with pytest.raises(ControlChannelClosedError):
        t.execute(op)
    assert spy.calls == []


def test_environment_op_carries_no_command_or_parameters():
    import dataclasses
    fields = {f.name for f in dataclasses.fields(GuestEnvironmentOperation)}
    assert fields == {"session_id", "kind"}
    forbidden = {"command", "cmd", "argv", "args", "script", "shell", "payload",
                 "program", "env", "parameters", "target_ref"}
    assert fields & forbidden == set()


# --- subprocess safety: argv, no shell, timeout, sanitized ----------------------

def test_subprocess_uses_argv_no_shell_and_timeout(monkeypatch):
    seen = {}

    class P:
        returncode, stdout, stderr = 0, "running", ""

    def fake_run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return P()

    monkeypatch.setattr(subprocess, "run", fake_run)
    SubprocessVmrunAdapter(VMRUN, timeout_s=9).check_tools_state(VMX)
    assert seen["argv"] == [VMRUN, "checkToolsState", VMX]
    assert isinstance(seen["argv"], list)
    assert seen["kw"].get("shell", False) is False
    assert seen["kw"].get("timeout") == 9


def test_subprocess_timeout_is_sanitized(monkeypatch):
    def timeout_run(argv, **kw):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=kw.get("timeout"))
    monkeypatch.setattr(subprocess, "run", timeout_run)
    with pytest.raises(VmrunError) as ei:
        SubprocessVmrunAdapter(VMRUN).get_guest_ip(VMX)
    assert "getGuestIPAddress" in str(ei.value)


def test_subprocess_failure_output_is_sanitized(monkeypatch):
    class P:
        returncode, stdout, stderr = 3, "SECRET-TOKEN-XYZ", "SECRET-TOKEN-XYZ"
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: P())
    with pytest.raises(VmrunError) as ei:
        SubprocessVmrunAdapter(VMRUN).check_tools_state(VMX)
    assert "SECRET-TOKEN-XYZ" not in str(ei.value)


# --- no arbitrary exec / no lifecycle / no runProgramInGuest --------------------

def test_allowlist_is_read_only_and_has_no_program_run():
    assert _VMRUN_READONLY_SUBCOMMANDS == {"checkToolsState", "getGuestIPAddress"}
    banned = {"runProgramInGuest", "runScriptInGuest", "start", "stop", "reset",
              "suspend", "pause", "deleteVM", "listProcessesInGuest",
              "CopyFileFromHostToGuest", "CopyFileFromGuestToHost"}
    assert _VMRUN_READONLY_SUBCOMMANDS & banned == set()


def test_no_generic_command_runner_or_lifecycle_methods():
    for cls in (VMwareKaliChannel, VMwareGuestTransport, SubprocessVmrunAdapter):
        methods = {n for n, _ in inspect.getmembers(cls, inspect.isfunction)}
        for banned in ("run", "exec", "shell", "run_program", "runProgram",
                       "start", "stop", "reset", "suspend", "system", "popen"):
            assert banned not in methods, (cls.__name__, banned)


def test_subprocess_adapter_refuses_non_allowlisted_subcommand(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("non-allowlisted subcommand reached subprocess")
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(VmrunError):
        SubprocessVmrunAdapter(VMRUN)._query("runProgramInGuest", VMX)


def test_no_credentials_flags_in_source():
    src = (_ROOT / "tools" / "vmware_kali_channel.py").read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
    # No guest-credential flags anywhere in the module.
    for flag in ('"-gu"', "'-gu'", '"-gp"', "'-gp'", "runScriptInGuest"):
        assert flag not in src, flag


# --- session isolation ----------------------------------------------------------

def test_session_isolation_on_both_surfaces():
    t = VMwareGuestTransport(_channel(sid="s1"), enabled=True)
    with pytest.raises(Exception) as ei:
        t.observe_environment(GuestEnvironmentOperation(session_id="s2"))
    assert not isinstance(ei.value, ControlChannelClosedError)
    op = GuestActionMapper().to_operation("observe.response", session_id="s2",
                                          experiment_id="x1")
    with pytest.raises(Exception) as ei2:
        t.execute(op)
    assert not isinstance(ei2.value, ControlChannelClosedError)


# --- existing architecture untouched --------------------------------------------

def test_lab_default_registry_unchanged():
    names = sorted(t.name for t in default_lab_registry().all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_vmware_layer_not_wired_into_pipeline():
    # kali_executor.py legitimately names VMware Fusion (the Hypervisor enum
    # since 6.2); the pipeline files below must not reference the transport.
    for rel in ("research/runner.py", "research/loop.py", "tools/execution.py",
                "tools/adapter.py", "tools/registry.py", "research/executor.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "vmware" not in text and "vmrun" not in text, rel
