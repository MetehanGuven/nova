"""Phase 6.9 -- typed vmrun credential boundary skeleton (adversarial).

No real credential is ever accessed: a fake provider supplies a dummy secret,
the Null provider fails closed, and nothing runs a subprocess or vmrun.
"""
import ast
import copy
import dataclasses
import pathlib
import pickle

import pytest

from bugbounty_ai.core.redaction import REDACTED
from bugbounty_ai.tools.guest_credentials import (
    CredentialError,
    CredentialUnavailableError,
    GuestCredential,
    GuestCredentialProvider,
    GuestCredentialRequest,
    NullCredentialProvider,
    UnsafeCredentialProviderError,
)
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.tools.vmrun_credential_boundary import (
    CredentialArgvFragment,
    VmrunCredentialBoundary,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "dummy-PASSWORD-not-real"


class SpyProvider(GuestCredentialProvider):
    def __init__(self, *, username="kali", secret=SECRET):
        self._u, self._s, self.use_calls = username, secret, 0

    def use(self, request, consumer):
        self.use_calls += 1
        if not isinstance(request, GuestCredentialRequest):
            raise CredentialError("bad request")
        return consumer(GuestCredential(username=self._u, secret=self._s))


def _req(sid="s1"):
    return GuestCredentialRequest(session_id=sid)


# --- fail closed with the default/null provider ---------------------------------

def test_null_provider_fails_closed_no_argv_built():
    b = VmrunCredentialBoundary(NullCredentialProvider())
    with pytest.raises(CredentialUnavailableError):
        b.build_credential_argv(_req())


# --- fake provider yields the expected typed fragment ---------------------------

def test_fake_provider_produces_expected_credential_argv():
    b = VmrunCredentialBoundary(SpyProvider())
    frag = b.build_credential_argv(_req())
    assert isinstance(frag, CredentialArgvFragment)
    assert frag.reveal_argv() == ["-gu", "kali", "-gp", SECRET]


def test_gu_gp_are_boundary_constants_not_caller_input():
    b = VmrunCredentialBoundary(SpyProvider(username="operator"))
    argv = b.build_credential_argv(_req()).reveal_argv()
    assert argv[0] == "-gu" and argv[2] == "-gp"   # generated, not supplied
    assert argv[1] == "operator"                    # from provider credential


# --- provider is used only on explicit call -------------------------------------

def test_no_provider_access_during_construction():
    spy = SpyProvider()
    VmrunCredentialBoundary(spy)
    assert spy.use_calls == 0


def test_provider_used_only_when_build_is_called():
    spy = SpyProvider()
    b = VmrunCredentialBoundary(spy)
    assert spy.use_calls == 0
    b.build_credential_argv(_req())
    assert spy.use_calls == 1


def test_no_provider_access_during_vmware_readiness():
    # The credential boundary is not wired to VMware readiness at all.
    from bugbounty_ai.tools.vmware_kali_channel import (
        VMwareChannelConfig, VMwareGuestTransport, VMwareKaliChannel, VmrunAdapter)

    class FakeVmrun(VmrunAdapter):
        def check_tools_state(self, vmx_path): return "running"
        def get_guest_ip(self, vmx_path): return "172.16.17.128"

    spy = SpyProvider()
    VmrunCredentialBoundary(spy)  # exists alongside, but unrelated
    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                              vmx_path="/x/Kali.vmx",
                              vmrun_path="/Applications/VMware Fusion.app/Contents/Library/vmrun",
                              expected_guest_ip="172.16.17.128")
    ch = VMwareKaliChannel(config=cfg, session_id="s1", adapter=FakeVmrun(),
                           exists=lambda p: True)
    VMwareGuestTransport(ch, enabled=True).observe_environment.__self__  # no call
    ch.ensure_ready()
    assert spy.use_calls == 0


# --- GuestCredential itself is never returned -----------------------------------

def test_boundary_never_returns_a_guest_credential():
    b = VmrunCredentialBoundary(SpyProvider())
    frag = b.build_credential_argv(_req())
    assert not isinstance(frag, GuestCredential)
    assert not hasattr(frag, "reveal")            # no credential.reveal() surface
    assert not hasattr(frag, "username")


# --- leak resistance: repr/str/format/pickle/copy -------------------------------

def test_secret_never_in_repr_str_or_format():
    frag = VmrunCredentialBoundary(SpyProvider()).build_credential_argv(_req())
    for rendered in (repr(frag), str(frag), f"{frag}", format(frag), f"{frag!r}"):
        assert SECRET not in rendered
        assert REDACTED in rendered


def test_fragment_cannot_be_pickled_or_copied():
    frag = VmrunCredentialBoundary(SpyProvider()).build_credential_argv(_req())
    with pytest.raises(Exception):
        pickle.dumps(frag)
    with pytest.raises(Exception):
        copy.copy(frag)
    with pytest.raises(Exception):
        copy.deepcopy(frag)


def test_fragment_is_immutable():
    frag = VmrunCredentialBoundary(SpyProvider()).build_credential_argv(_req())
    with pytest.raises(AttributeError):
        frag._argv = ("-gu", "x")          # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        frag.new_attr = 1                  # type: ignore[attr-defined]
    # reveal_argv returns a copy; mutating it does not affect the fragment
    got = frag.reveal_argv()
    got.append("injected")
    assert frag.reveal_argv() == ["-gu", "kali", "-gp", SECRET]


# --- credentials never in exception messages ------------------------------------

def test_secret_not_in_exception_messages():
    with pytest.raises(CredentialUnavailableError) as ei:
        VmrunCredentialBoundary(NullCredentialProvider()).build_credential_argv(_req())
    assert SECRET not in str(ei.value)
    # a provider that supplies a credential then a consumer error still must not
    # leak: force a type error inside consume via a bad credential
    class BadProvider(GuestCredentialProvider):
        def use(self, request, consumer):
            return consumer("not-a-credential")   # boundary consumer rejects it
    with pytest.raises(CredentialError) as ei2:
        VmrunCredentialBoundary(BadProvider()).build_credential_argv(_req())
    assert SECRET not in str(ei2.value)


# --- arbitrary provider injection rejected --------------------------------------

@pytest.mark.parametrize("bad", ["root:toor", {"u": "x"}, lambda r, c: c(None),
                                 object(), None, ["-gu", "x"]])
def test_arbitrary_provider_injection_rejected(bad):
    with pytest.raises(UnsafeCredentialProviderError):
        VmrunCredentialBoundary(bad)


# --- model-controlled fields cannot become credential argv ----------------------

def test_request_has_no_credential_or_argv_fields():
    fields = {f.name for f in dataclasses.fields(GuestCredentialRequest)}
    assert fields == {"session_id", "purpose"}
    forbidden = {"username", "password", "secret", "gu", "gp", "argv", "command",
                 "executable", "user", "token"}
    assert fields & forbidden == set()


def test_module_does_no_io():
    src = (_ROOT / "tools" / "vmrun_credential_boundary.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        # No vmrun guest-exec subcommand as an actual string literal (prose in
        # the docstring is fine); no real shell=True keyword.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert node.value not in {"runProgramInGuest", "runScriptInGuest"}
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
    forbidden = {"subprocess", "socket", "os", "ssl", "paramiko", "requests",
                 "urllib", "keyring", "sqlite3", "ctypes", "pty"}
    assert imported & forbidden == set(), imported & forbidden


# --- existing architecture untouched --------------------------------------------

def test_guest_operation_remains_credential_free():
    from bugbounty_ai.tools.guest_actions import GuestOperation
    fields = {f.name for f in dataclasses.fields(GuestOperation)}
    assert fields & {"username", "password", "secret", "gu", "gp", "credential"} == set()


def test_lab_default_registry_unchanged():
    names = sorted(t.name for t in default_lab_registry().all())
    assert names == ["lab.observer", "lab.parameter-probe",
                     "lab.resource-compare", "lab.role-compare"]


def test_vmware_guest_execution_still_disabled():
    from bugbounty_ai.tools.guest_actions import GuestActionMapper, GuestEnvironmentOperation
    from bugbounty_ai.tools.kali_channel import ControlChannelClosedError
    from bugbounty_ai.tools.vmware_kali_channel import (
        VMwareChannelConfig, VMwareGuestTransport, VMwareKaliChannel, VmrunAdapter)

    class FakeVmrun(VmrunAdapter):
        def check_tools_state(self, vmx_path): return "running"
        def get_guest_ip(self, vmx_path): return "172.16.17.128"

    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path="/x/Kali.vmx",
                              vmrun_path="/Applications/VMware Fusion.app/Contents/Library/vmrun")
    ch = VMwareKaliChannel(config=cfg, session_id="s1", adapter=FakeVmrun(),
                           exists=lambda p: True)
    t = VMwareGuestTransport(ch)                     # default: disabled
    assert t.real_execution_enabled is False
    with pytest.raises(ControlChannelClosedError):
        t.observe_environment(GuestEnvironmentOperation(session_id="s1"))
    op = GuestActionMapper().to_operation("observe.response", session_id="s1",
                                          experiment_id="x1")
    with pytest.raises(ControlChannelClosedError):
        VMwareGuestTransport(ch, enabled=True).execute(op)   # F3 still closed
