"""Phase 6.12 -- macOS Keychain guest credential provider (adversarial).

No real Keychain is touched: a fake lookup adapter is injected, and where the
real `security` adapter is exercised, subprocess.run is monkeypatched.
"""
import ast
import pathlib
import subprocess

import pytest

from bugbounty_ai.core.redaction import REDACTED
from bugbounty_ai.tools.guest_credentials import (
    CredentialError,
    CredentialUnavailableError,
    GuestCredential,
    GuestCredentialRequest,
    NullCredentialProvider,
)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainCredentialNotFound,
    KeychainItemSpec,
    KeychainItemSpecError,
    KeychainLookupAdapter,
    KeychainLookupError,
    KeychainUnavailableError,
    MacOSKeychainCredentialProvider,
    SecurityCommandKeychainAdapter,
    _SECURITY_PATH,
)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "dummy-PASSWORD-not-real"
ITEM = KeychainItemSpec(service="nova-lab-kali", account="kali")


class FakeAdapter(KeychainLookupAdapter):
    def __init__(self, *, result=("kali", SECRET), error=None):
        self._result, self._error, self.calls = result, error, []

    def lookup(self, item):
        self.calls.append(item)
        if self._error is not None:
            raise self._error
        return self._result


def _provider(adapter=None):
    return MacOSKeychainCredentialProvider(adapter=adapter or FakeAdapter(), item=ITEM)


def _req():
    return GuestCredentialRequest(session_id="s1")


# --- valid typed lookup ---------------------------------------------------------

def test_valid_lookup_delivers_credential_to_consumer():
    fake = FakeAdapter()
    got = _provider(fake).use(_req(), lambda c: (c.username, c.reveal()))
    assert got == ("kali", SECRET)
    assert fake.calls == [ITEM]


def test_credential_delivered_is_a_guest_credential():
    seen = {}
    _provider().use(_req(), lambda c: seen.update(t=type(c).__name__, u=c.username))
    assert seen["t"] == "GuestCredential" and seen["u"] == "kali"


# --- fail-closed paths ----------------------------------------------------------

def test_missing_credential_fails_closed():
    p = _provider(FakeAdapter(error=KeychainCredentialNotFound("no item")))
    with pytest.raises(CredentialUnavailableError):
        p.use(_req(), lambda c: c.reveal())


def test_lookup_failure_fails_closed():
    p = _provider(FakeAdapter(error=KeychainLookupError("Keychain lookup failed (exit 1)")))
    with pytest.raises(KeychainLookupError):
        p.use(_req(), lambda c: c.reveal())


def test_non_macos_is_fail_closed():
    adapter = SecurityCommandKeychainAdapter(platform="linux")
    with pytest.raises(KeychainUnavailableError):
        adapter.lookup(ITEM)


# --- construction does no lookup ------------------------------------------------

def test_construction_does_not_access_keychain():
    fake = FakeAdapter()
    MacOSKeychainCredentialProvider(adapter=fake, item=ITEM)
    assert fake.calls == []            # nothing looked up at construction


def test_lookup_happens_only_during_use_and_is_not_cached():
    fake = FakeAdapter()
    p = _provider(fake)
    assert fake.calls == []
    p.use(_req(), lambda c: c.username)
    p.use(_req(), lambda c: c.username)
    assert len(fake.calls) == 2        # fresh lookup each time -> no cache
    # no secret cached on the provider
    for attr in vars(p).values():
        assert not isinstance(attr, GuestCredential)


# --- scoped access: secret confined to the consumer -----------------------------

def test_use_returns_consumer_value_not_the_credential():
    result = _provider().use(_req(), lambda c: f"user={c.username}")
    assert result == "user=kali" and SECRET not in result


def test_credential_not_accessible_outside_consumer():
    captured = {}
    _provider().use(_req(), lambda c: captured.update(cred=c))
    cred = captured["cred"]
    # even if a hostile consumer leaks the object, it stays leak-resistant
    assert SECRET not in repr(cred)


# --- secret never in repr/str/format or exceptions ------------------------------

def test_secret_not_in_repr_str_format():
    holder = {}
    _provider().use(_req(), lambda c: holder.update(r=repr(c), s=str(c), f=f"{c}"))
    for v in holder.values():
        assert SECRET not in v and REDACTED in v


def test_secret_not_in_exception_messages(monkeypatch):
    class P:
        returncode, stdout, stderr = 1, SECRET, SECRET
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: P())
    with pytest.raises(KeychainLookupError) as ei:
        SecurityCommandKeychainAdapter(platform="darwin").lookup(ITEM)
    assert SECRET not in str(ei.value)


# --- subprocess safety: fixed argv, no shell, no arbitrary executable -----------

def test_real_adapter_uses_fixed_argv_no_shell(monkeypatch):
    seen = {}

    class P:
        returncode, stdout, stderr = 0, SECRET + "\n", ""

    def fake_run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return P()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(
        "bugbounty_ai.tools.keychain_credential_provider.os.path.exists",
        lambda p: True)
    user, secret = SecurityCommandKeychainAdapter(platform="darwin").lookup(ITEM)
    assert user == "kali" and secret == SECRET
    assert seen["argv"] == [_SECURITY_PATH, "find-generic-password",
                            "-s", "nova-lab-kali", "-a", "kali", "-w"]
    assert isinstance(seen["argv"], list)
    assert seen["kw"].get("shell", False) is False
    assert _SECURITY_PATH == "/usr/bin/security"


def test_no_executable_parameter_exists():
    import inspect
    params = inspect.signature(SecurityCommandKeychainAdapter.__init__).parameters
    for banned in ("security_path", "executable", "path", "cmd", "command", "argv"):
        assert banned not in params


# --- arbitrary keychain identifiers rejected (option injection etc.) ------------

@pytest.mark.parametrize("bad", ["-rf", "--flag", "-w", "a b", "$(id)", "a;b",
                                 "a|b", "a/b", "a\nb", "", "x`y"])
def test_hostile_keychain_identifiers_rejected(bad):
    with pytest.raises(KeychainItemSpecError):
        KeychainItemSpec(service=bad, account="kali")
    with pytest.raises(KeychainItemSpecError):
        KeychainItemSpec(service="ok", account=bad)


# --- no env / file persistence surface in the module ----------------------------

def test_module_has_no_env_write_or_file_or_shell():
    src = (_ROOT / "tools" / "keychain_credential_provider.py").read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
        # No writes to os.environ and no file opens.
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen", "environ"}
        if isinstance(node, ast.Name):
            assert node.id != "open"
    # No obvious persistence imports.
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported & {"sqlite3", "pathlib", "shelve", "pickle", "socket"} == set()


# --- regression -----------------------------------------------------------------

def test_null_provider_regression():
    with pytest.raises(CredentialUnavailableError):
        NullCredentialProvider().use(_req(), lambda c: c.reveal())


def test_preparer_regression_with_keychain_provider():
    # 6.11 GuestExecutionPreparer works unchanged with the new provider type.
    from bugbounty_ai.tools.guest_actions import GuestActionMapper, GuestOperationKind
    from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
    from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary

    provider = _provider(FakeAdapter(result=("kali", SECRET)))
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(provider))
    op = GuestActionMapper().to_operation("probe.parameter", session_id="s1",
                                          experiment_id="x1",
                                          parameters={"parameter_name": "userId"})
    prep = preparer.prepare(op)
    assert prep.kind is GuestOperationKind.PROBE_PARAMETER
    assert prep.program_argv() == ["/opt/nova-lab/noop-probe", "--param", "userId"]
    assert prep.reveal_credential_argv() == ["-gu", "kali", "-gp", SECRET]
    assert SECRET not in repr(prep)


def test_provider_alone_does_not_enable_guest_execution():
    # The provider exists, but VMware guest execution stays disabled/fail-closed.
    from bugbounty_ai.tools.guest_actions import GuestActionMapper
    from bugbounty_ai.tools.kali_channel import ControlChannelClosedError
    from bugbounty_ai.tools.kali_executor import Hypervisor
    from bugbounty_ai.tools.vmware_kali_channel import (
        VMwareChannelConfig, VMwareGuestTransport, VMwareKaliChannel, VmrunAdapter)

    class FakeVmrun(VmrunAdapter):
        def check_tools_state(self, vmx_path): return "running"
        def get_guest_ip(self, vmx_path): return "172.16.17.128"

    _provider()  # provider present
    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path="/x/Kali.vmx",
                              vmrun_path="/Applications/VMware Fusion.app/Contents/Library/vmrun")
    ch = VMwareKaliChannel(config=cfg, session_id="s1", adapter=FakeVmrun(),
                           exists=lambda p: True)
    op = GuestActionMapper().to_operation("observe.response", session_id="s1",
                                          experiment_id="x1")
    with pytest.raises(ControlChannelClosedError):
        VMwareGuestTransport(ch, enabled=True).execute(op)


# --- return-code mapping (Phase 6.18 diagnosis regression) ----------------------
# Pins exactly which `security` outcome means "no item" versus "lookup problem",
# so an access/permission failure can never be misreported as a missing item.
# Deterministic: subprocess is monkeypatched; no real Keychain, no real password.

def _proc(rc, out=""):
    class P:
        returncode, stdout, stderr = rc, out, ""
    return P


def test_exit_44_means_item_not_found(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: _proc(44)())
    with pytest.raises(KeychainCredentialNotFound):
        SecurityCommandKeychainAdapter(platform="darwin").lookup(ITEM)


def test_access_denied_is_a_lookup_error_not_a_missing_item(monkeypatch):
    # e.g. exit 45: user interaction not allowed / authorization denied.
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: _proc(45)())
    with pytest.raises(KeychainLookupError) as ei:
        SecurityCommandKeychainAdapter(platform="darwin").lookup(ITEM)
    # must NOT be swallowed into the "credential unavailable" family
    assert not isinstance(ei.value, CredentialUnavailableError)


def test_empty_secret_is_treated_as_not_found(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: _proc(0, "\n")())
    with pytest.raises(KeychainCredentialNotFound):
        SecurityCommandKeychainAdapter(platform="darwin").lookup(ITEM)


def test_success_strips_trailing_newline_only(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: _proc(0, "s3cr3t\n")())
    user, secret = SecurityCommandKeychainAdapter(platform="darwin").lookup(ITEM)
    assert user == "kali" and secret == "s3cr3t"
