"""Phase 6.10 -- static guest program/argument allowlist (adversarial).

Nothing here executes: the module only selects a static program spec and builds
an argv of DATA. No subprocess, no vmrun, no credential, no VMware I/O, no DB.
"""
import ast
import dataclasses
import inspect
import pathlib

import pytest

from bugbounty_ai.tools.guest_actions import GuestOperation, GuestOperationKind
from bugbounty_ai.tools.guest_program_allowlist import (
    ALLOWLIST,
    GuestProgramSpec,
    ParameterRejected,
    ResolvedGuestArgv,
    UnknownGuestProgramError,
    build_argv,
    resolve_program,
)
from bugbounty_ai.tools.registry import default_lab_registry

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_MAPPED = (GuestOperationKind.OBSERVE_RESPONSE, GuestOperationKind.COMPARE_RESOURCE_ACCESS,
           GuestOperationKind.PROBE_PARAMETER, GuestOperationKind.COMPARE_ROLE_ACCESS)


# --- only statically registered operations resolve ------------------------------

def test_all_mapped_kinds_resolve_to_static_specs():
    # Exact static executables (stronger than a prefix check). OBSERVE_RESPONSE
    # maps to the Phase 6.16 safe real program /bin/true; the rest stay noop.
    expected = {
        GuestOperationKind.OBSERVE_RESPONSE: "/bin/true",
        GuestOperationKind.COMPARE_RESOURCE_ACCESS: "/opt/nova-lab/noop-compare-resource",
        GuestOperationKind.PROBE_PARAMETER: "/opt/nova-lab/noop-probe",
        GuestOperationKind.COMPARE_ROLE_ACCESS: "/opt/nova-lab/noop-compare-role",
    }
    for kind in _MAPPED:
        spec = resolve_program(kind)
        assert isinstance(spec, GuestProgramSpec)
        assert spec.kind is kind
        assert spec.executable == expected[kind]


def test_unmapped_kind_and_non_kind_fail_closed():
    with pytest.raises(UnknownGuestProgramError):
        resolve_program(GuestOperationKind.OBSERVE_GUEST_ENVIRONMENT)  # runs no program
    for bad in ("observe.response", "rm", 42, None, GuestOperation):
        with pytest.raises(UnknownGuestProgramError):
            resolve_program(bad)  # type: ignore[arg-type]


# --- caller cannot provide executable / argv / shell / env ----------------------

def test_api_takes_only_kind_and_typed_parameters():
    sig = inspect.signature(build_argv)
    assert list(sig.parameters) == ["kind", "parameters"]
    for banned in ("executable", "argv", "command", "cmd", "shell", "env",
                   "interpreter", "program", "flags"):
        assert banned not in sig.parameters


def test_happy_path_builds_data_only_argv():
    r = build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": "userId"})
    assert isinstance(r, ResolvedGuestArgv)
    assert r.as_list() == ["/opt/nova-lab/noop-probe", "--param", "userId"]
    # the fixed flag comes from code; the value is the only caller-supplied token
    assert r.argv[0].startswith("/opt/nova-lab/") and r.argv[1] == "--param"


def test_model_value_cannot_become_executable_or_flag():
    # An attacker-chosen value stays a single trailing DATA element; it never
    # becomes argv[0] (executable) or a flag position.
    r = build_argv(GuestOperationKind.COMPARE_RESOURCE_ACCESS, {"resource_id": "res42"})
    assert r.argv[0] == "/opt/nova-lab/noop-compare-resource"
    assert r.argv[1] == "--resource"
    assert r.argv[2] == "res42"


# --- unexpected parameters fail closed ------------------------------------------

def test_unexpected_missing_and_extra_parameters_rejected():
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {})                     # missing
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER,
                   {"parameter_name": "x", "extra": "y"})                      # extra
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"wrong_name": "x"})    # unknown
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.OBSERVE_RESPONSE, {"any": "x"})          # op takes none


def test_wrong_type_parameter_rejected():
    for bad in (123, None, ["x"], {"a": 1}, b"bytes"):
        with pytest.raises(ParameterRejected):
            build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": bad})  # type: ignore[dict-item]


# --- shell metacharacters / control / option injection rejected -----------------

@pytest.mark.parametrize("hostile", [
    "; rm -rf /", "a|b", "a&b", "$(id)", "`id`", "a>b", "a<b", "a b",
    "a\nb", "a\tb", "a;b", "x'y", 'x"y', "x/y", "../etc", "*", "?", "x{y}",
    "-rf", "--flag", "-", "", "x\x00y", "x$y", "x\\y",
])
def test_hostile_parameter_values_rejected(hostile):
    with pytest.raises(ParameterRejected):
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": hostile})


def test_rejection_message_does_not_echo_hostile_value():
    with pytest.raises(ParameterRejected) as ei:
        build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": "$(secret)"})
    assert "$(secret)" not in str(ei.value)


# --- immutability of specs / results / allowlist --------------------------------

def test_spec_and_result_are_immutable():
    spec = resolve_program(GuestOperationKind.PROBE_PARAMETER)
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.executable = "/bin/sh"  # type: ignore[misc]
    r = build_argv(GuestOperationKind.PROBE_PARAMETER, {"parameter_name": "userId"})
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.argv = ("/bin/sh",)  # type: ignore[misc]
    got = r.as_list()
    got.append("injected")
    assert r.as_list() == ["/opt/nova-lab/noop-probe", "--param", "userId"]


def test_allowlist_cannot_be_mutated_at_runtime():
    with pytest.raises(TypeError):
        ALLOWLIST[GuestOperationKind.OBSERVE_RESPONSE] = None  # type: ignore[index]
    with pytest.raises(TypeError):
        del ALLOWLIST[GuestOperationKind.OBSERVE_RESPONSE]  # type: ignore[misc]


# --- no real tools / interpreters anywhere in the specs -------------------------

def test_no_real_tools_or_interpreters_registered():
    banned = ("nmap", "ffuf", "curl", "wget", "sqlmap", "nikto", "burp",
              "bash", "/sh", "zsh", "python", "perl", "ruby", "node", "nc",
              "ncat", "socat", "ssh", "telnet")
    for spec in ALLOWLIST.values():
        blob = " ".join([spec.executable, *[t for t in spec.argv_template
                                            if isinstance(t, str)]]).lower()
        for tool in banned:
            assert tool not in blob, (spec.kind, tool)


# --- static: no execution / IO / credential / vmrun imports ---------------------

def test_module_does_no_io_and_no_execution():
    src = (_ROOT / "tools" / "guest_program_allowlist.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert node.value not in {"runProgramInGuest", "runScriptInGuest"}
    forbidden = {"subprocess", "socket", "os", "ssl", "paramiko", "fabric",
                 "requests", "urllib", "keyring", "sqlite3", "ctypes", "pty"}
    assert imported & forbidden == set(), imported & forbidden


# --- existing architecture untouched --------------------------------------------

def test_guest_operation_unchanged_and_credential_free():
    fields = {f.name for f in dataclasses.fields(GuestOperation)}
    assert fields == {"kind", "action_type", "risk", "session_id",
                      "experiment_id", "target_ref", "parameters"}
    assert fields & {"executable", "argv", "command", "credential", "secret"} == set()


def test_lab_default_registry_unchanged():
    names = sorted(t.name for t in default_lab_registry().all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_allowlist_not_wired_into_execution_path():
    for rel in ("research/runner.py", "research/executor.py", "tools/execution.py",
                "tools/adapter.py", "tools/registry.py", "tools/kali_executor.py",
                "tools/vmware_kali_channel.py", "tools/vmrun_credential_boundary.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "guest_program_allowlist" not in text and "resolve_program" not in text, rel
