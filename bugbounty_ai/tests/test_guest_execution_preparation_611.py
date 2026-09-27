"""Phase 6.11 -- typed guest execution preparation pipeline (adversarial).

Nothing here executes: a fake provider supplies a dummy secret, the Null
provider fails closed, and no subprocess/vmrun/VMware/DB is touched.
"""
import ast
import copy
import dataclasses
import inspect
import pathlib
import pickle

import pytest

from bugbounty_ai.core.redaction import REDACTED
from bugbounty_ai.tools.guest_actions import (
    GuestActionMapper,
    GuestOperation,
    GuestOperationKind,
)
from bugbounty_ai.tools.guest_credentials import (
    CredentialError,
    CredentialUnavailableError,
    GuestCredential,
    GuestCredentialProvider,
    NullCredentialProvider,
)
from bugbounty_ai.tools.guest_execution_preparation import (
    GuestExecutionPreparer,
    GuestPreparationError,
    PreparedGuestExecution,
)
from bugbounty_ai.tools.guest_program_allowlist import ParameterRejected, UnknownGuestProgramError
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "dummy-PASSWORD-not-real"


class SpyProvider(GuestCredentialProvider):
    def __init__(self):
        self.use_calls = 0

    def use(self, request, consumer):
        self.use_calls += 1
        return consumer(GuestCredential(username="kali", secret=SECRET))


def _preparer(provider=None):
    provider = provider or SpyProvider()
    return GuestExecutionPreparer(VmrunCredentialBoundary(provider)), provider


def _op(action="probe.parameter", params=None, sid="s1"):
    return GuestActionMapper().to_operation(
        action, session_id=sid, experiment_id="x1",
        parameters=params if params is not None else {"parameter_name": "userId"})


# --- architecture: ordering, static selection, immutability, no execution -------

def test_prepare_composes_allowlist_then_credential():
    preparer, spy = _preparer()
    prep = preparer.prepare(_op())
    assert isinstance(prep, PreparedGuestExecution)
    assert prep.program_argv() == ["/opt/nova-lab/noop-probe", "--param", "userId"]
    assert prep.reveal_credential_argv() == ["-gu", "kali", "-gp", SECRET]
    assert spy.use_calls == 1
    assert prep.kind is GuestOperationKind.PROBE_PARAMETER
    assert prep.session_id == "s1" and prep.experiment_id == "x1"


def test_program_selection_comes_only_from_static_allowlist():
    preparer, _ = _preparer()
    prep = preparer.prepare(_op("compare.resource_access", {"resource_id": "res42"}))
    assert prep.program_argv()[0] == "/opt/nova-lab/noop-compare-resource"
    # prepare() takes only a GuestOperation -- no executable/argv/env inputs.
    sig = inspect.signature(GuestExecutionPreparer.prepare)
    assert list(sig.parameters) == ["self", "operation"]


def test_no_credential_access_before_prepare():
    spy = SpyProvider()
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(spy))
    assert spy.use_calls == 0                       # construction did not touch it
    preparer.prepare(_op())
    assert spy.use_calls == 1                       # only the explicit call did


def test_preparation_is_immutable():
    preparer, _ = _preparer()
    prep = preparer.prepare(_op())
    with pytest.raises(AttributeError):
        prep._program_argv = ("x",)                # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        prep.new_attr = 1                          # type: ignore[attr-defined]
    got = prep.program_argv()
    got.append("injected")
    assert prep.program_argv() == ["/opt/nova-lab/noop-probe", "--param", "userId"]


# --- credential safety ----------------------------------------------------------

def test_null_provider_fails_closed_no_preparation():
    preparer, _ = _preparer(NullCredentialProvider())
    with pytest.raises(CredentialUnavailableError):
        preparer.prepare(_op())


def test_preparation_stores_no_credential_provider_or_callable():
    preparer, _ = _preparer()
    prep = preparer.prepare(_op())
    # slots are known and contain no provider/credential/callable
    assert set(PreparedGuestExecution.__slots__) == {
        "_session_id", "_experiment_id", "_kind", "_program_argv",
        "_credential_fragment"}
    for slot in PreparedGuestExecution.__slots__:
        val = getattr(prep, slot)
        assert not callable(val)
        assert not isinstance(val, (GuestCredential, GuestCredentialProvider,
                                    VmrunCredentialBoundary))


def test_secret_not_in_repr_str_format():
    preparer, _ = _preparer()
    prep = preparer.prepare(_op())
    for rendered in (repr(prep), str(prep), f"{prep}", format(prep), f"{prep!r}"):
        assert SECRET not in rendered
        assert REDACTED in rendered


def test_preparation_cannot_be_pickled_or_copied():
    preparer, _ = _preparer()
    prep = preparer.prepare(_op())
    with pytest.raises(Exception):
        pickle.dumps(prep)
    with pytest.raises(Exception):
        copy.copy(prep)
    with pytest.raises(Exception):
        copy.deepcopy(prep)


def test_secret_not_in_exception_messages():
    class BadProvider(GuestCredentialProvider):
        def use(self, request, consumer):
            return consumer("not-a-credential")     # boundary consumer rejects
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(BadProvider()))
    with pytest.raises(CredentialError) as ei:
        preparer.prepare(_op())
    assert SECRET not in str(ei.value)


# --- command safety -------------------------------------------------------------

def test_caller_cannot_inject_executable_or_argv_or_env():
    preparer, _ = _preparer()
    # A GuestOperation has no executable/argv/env/command fields to inject.
    fields = {f.name for f in dataclasses.fields(GuestOperation)}
    assert fields & {"executable", "argv", "command", "shell", "env",
                     "interpreter", "program", "flags"} == set()
    # prepare rejects anything that is not a GuestOperation.
    for bad in ({"cmd": "rm -rf /"}, ["/bin/sh"], "runProgramInGuest", 42, None):
        with pytest.raises(GuestPreparationError):
            preparer.prepare(bad)  # type: ignore[arg-type]


def test_hostile_parameter_values_still_rejected_by_allowlist():
    preparer, _ = _preparer()
    for hostile in ("; rm -rf /", "$(id)", "-rf", "a b", "x/y", "a\nb"):
        op = _op("probe.parameter", {"parameter_name": hostile})
        with pytest.raises(ParameterRejected):
            preparer.prepare(op)


def test_unknown_kind_and_bad_params_fail_closed():
    preparer, _ = _preparer()
    # observe.response takes no slots; supplying one is rejected downstream.
    with pytest.raises(ParameterRejected):
        preparer.prepare(_op("observe.response", {"parameter_name": "x"}))


# --- boundary safety: static inspection -----------------------------------------

def test_module_has_no_execution_capability():
    src = (_ROOT / "tools" / "guest_execution_preparation.py").read_text()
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


# --- regression -----------------------------------------------------------------

def test_experiment_and_execution_request_credential_free():
    from bugbounty_ai.research.experiment import Experiment
    from bugbounty_ai.tools.execution import ExecutionRequest
    forbidden = {"password", "secret", "token", "credential", "gu", "gp",
                 "username", "passphrase"}
    for cls in (Experiment, ExecutionRequest):
        names = {f.name for f in dataclasses.fields(cls)}
        assert names & forbidden == set()


def test_lab_default_registry_unchanged():
    names = sorted(t.name for t in default_lab_registry().all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_vmware_execution_still_disabled():
    from bugbounty_ai.tools.guest_actions import GuestEnvironmentOperation
    from bugbounty_ai.tools.kali_channel import ControlChannelClosedError
    from bugbounty_ai.tools.kali_executor import Hypervisor
    from bugbounty_ai.tools.vmware_kali_channel import (
        VMwareChannelConfig, VMwareGuestTransport, VMwareKaliChannel, VmrunAdapter)

    class FakeVmrun(VmrunAdapter):
        def check_tools_state(self, vmx_path): return "running"
        def get_guest_ip(self, vmx_path): return "172.16.17.128"

    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path="/x/Kali.vmx",
                              vmrun_path="/Applications/VMware Fusion.app/Contents/Library/vmrun")
    ch = VMwareKaliChannel(config=cfg, session_id="s1", adapter=FakeVmrun(),
                           exists=lambda p: True)
    assert VMwareGuestTransport(ch).real_execution_enabled is False
    with pytest.raises(ControlChannelClosedError):
        VMwareGuestTransport(ch).observe_environment(GuestEnvironmentOperation(session_id="s1"))


def test_preparation_not_wired_into_execution_path():
    # NOTE: tools/kali_executor.py is intentionally excluded from Phase 6.14 on:
    # the executor slot is the designated (gated, downstream) wiring point for
    # the preparation pipeline. These files -- the gate runner, the boundary, the
    # tool adapter, the registry and the VMware transport -- must stay unwired.
    for rel in ("research/runner.py", "research/executor.py", "tools/execution.py",
                "tools/adapter.py", "tools/registry.py",
                "tools/vmware_kali_channel.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "guest_execution_preparation" not in text and \
               "preparedguestexecution" not in text, rel
