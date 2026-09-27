"""Phase 6.19H -- typed guest environment read (deterministic, fakes only).

No real vmrun, no real Kali, no real Keychain: a fake Keychain adapter supplies
a dummy secret and a spy runner returns canned outcomes. Nothing here executes.
"""
import ast
import dataclasses
import inspect
import pathlib
import subprocess

import pytest

from bugbounty_ai.research.execution_semantics import (
    ExecutionSemantics, classify_observation)
from bugbounty_ai.tools.guest_actions import InvalidGuestIdentity
from bugbounty_ai.tools.guest_environment_read import (
    _VMRUN_GUEST_READ_SUBCOMMANDS,
    CredentialLeakDetected,
    GuestEnvironmentConfigError,
    GuestEnvironmentRead,
    GuestEnvironmentReadError,
    GuestEnvironmentReader,
    GuestEnvironmentScope,
    GuestEnvironmentValue,
    GuestEnvironmentVariable,
)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec, KeychainLookupAdapter, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    NullVmrunSubprocessRunner, RawRunOutcome, VmrunSubprocessRunner)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

_ROOT = pathlib.Path(__file__).resolve().parent.parent
DUMMY = "dummy-not-the-real-password"
USER = "metehan"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
SID, XID = "s-1", "x-1"


class FakeKeychain(KeychainLookupAdapter):
    def __init__(self, *, secret=DUMMY):
        self.calls, self._secret = 0, secret

    def lookup(self, item):
        self.calls += 1
        return (item.account, self._secret)


class SpyRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None):
        self.calls, self.last_argv, self.last_timeout = 0, None, None
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout=USER + "\n", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        self.last_timeout = timeout_s
        return self._outcome


def _config():
    return VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                               vmx_path=VMX, vmrun_path=VMRUN)


def _boundary(secret=DUMMY, account=USER):
    provider = MacOSKeychainCredentialProvider(
        adapter=FakeKeychain(secret=secret),
        item=KeychainItemSpec(service="nova-lab-kali", account=account))
    return VmrunCredentialBoundary(provider)


def _reader(runner=None, *, secret=DUMMY, account=USER, **kw):
    return GuestEnvironmentReader(config=_config(), credential_boundary=_boundary(secret, account),
                                  runner=runner or SpyRunner(), **kw)


def _op(session_id=SID, experiment_id=XID, variable=GuestEnvironmentVariable.USER):
    return GuestEnvironmentRead(session_id=session_id, experiment_id=experiment_id,
                                variable=variable)


# ===================== scope / variable are code-fixed =======================

def test_only_user_variable_exists():
    assert [m.name for m in GuestEnvironmentVariable] == ["USER"]
    assert GuestEnvironmentVariable.USER.value == "USER"


def test_only_guestenv_scope_exists():
    assert [m.name for m in GuestEnvironmentScope] == ["GUEST_ENV"]
    assert GuestEnvironmentScope.GUEST_ENV.value == "guestEnv"
    assert _op().scope is GuestEnvironmentScope.GUEST_ENV


@pytest.mark.parametrize("bad", ["guestVar", "runtimeConfig", "guestenv", "", None])
def test_guestvar_and_runtimeconfig_are_not_representable(bad):
    with pytest.raises(ValueError):
        GuestEnvironmentScope(bad)


@pytest.mark.parametrize("bad", ["PATH", "HOME", "USER ", "user", "", None, 1,
                                 "USER;id", "$(id)"])
def test_arbitrary_variable_fails_closed(bad):
    with pytest.raises(ValueError):
        GuestEnvironmentVariable(bad)
    with pytest.raises(GuestEnvironmentReadError):
        GuestEnvironmentRead(session_id=SID, experiment_id=XID, variable=bad)


def test_operation_has_no_command_or_scope_field():
    names = {f.name for f in dataclasses.fields(GuestEnvironmentRead)}
    assert names == {"session_id", "experiment_id", "variable"}
    assert names & {"scope", "command", "argv", "executable", "shell", "env"} == set()


def test_separate_allowlist_contains_only_readvariable():
    assert _VMRUN_GUEST_READ_SUBCOMMANDS == {"readVariable"}
    assert "writeVariable" not in _VMRUN_GUEST_READ_SUBCOMMANDS
    # kept apart from the credential-free channel allowlist
    from bugbounty_ai.tools.vmware_kali_channel import _VMRUN_READONLY_SUBCOMMANDS
    assert _VMRUN_READONLY_SUBCOMMANDS == {"checkToolsState", "getGuestIPAddress"}
    assert _VMRUN_GUEST_READ_SUBCOMMANDS & _VMRUN_READONLY_SUBCOMMANDS == set()


# ===================== argv construction =====================================

def test_argv_is_auth_first_and_fixed():
    spy = SpyRunner()
    _reader(spy).read(_op())
    argv = spy.last_argv
    assert argv[0] == VMRUN
    assert argv[1] == "-gu" and argv[2] == USER and argv[3] == "-gp" and argv[4] == DUMMY
    assert argv[5] == "readVariable"                 # auth flags precede command
    assert argv.index("-gu") < argv.index("readVariable")
    assert argv[6] == VMX and argv[7] == "guestEnv" and argv[8] == "USER"
    assert len(argv) == 9                            # nothing else
    assert spy.calls == 1


def test_bounded_timeout_is_passed():
    spy = SpyRunner()
    _reader(spy, timeout_s=7).read(_op())
    assert spy.last_timeout == 7


@pytest.mark.parametrize("bad", [0, -1, 301, 1.5, True, "15"])
def test_invalid_timeout_fails_closed(bad):
    with pytest.raises(GuestEnvironmentConfigError):
        _reader(SpyRunner(), timeout_s=bad)


def test_default_runner_is_fail_closed():
    from bugbounty_ai.tools.vmrun_program_adapter import VmrunExecutionDisabled
    reader = GuestEnvironmentReader(config=_config(), credential_boundary=_boundary())
    assert isinstance(reader._runner, NullVmrunSubprocessRunner)
    with pytest.raises(VmrunExecutionDisabled):
        reader.read(_op())


@pytest.mark.parametrize("bad", ["cfg", {"vmx": VMX}, None, 42])
def test_bad_config_or_boundary_fails_closed(bad):
    with pytest.raises(GuestEnvironmentConfigError):
        GuestEnvironmentReader(config=bad, credential_boundary=_boundary())
    with pytest.raises(GuestEnvironmentConfigError):
        GuestEnvironmentReader(config=_config(), credential_boundary=bad)


# ===================== result validation =====================================

def test_happy_path_returns_typed_value():
    value = _reader(SpyRunner()).read(_op())
    assert isinstance(value, GuestEnvironmentValue)
    assert value.value == USER and value.variable is GuestEnvironmentVariable.USER
    assert value.session_id == SID and value.experiment_id == XID


def test_value_without_newline_is_accepted():
    assert _reader(SpyRunner(RawRunOutcome(0, USER, ""))).read(_op()).value == USER


def test_crlf_is_normalised():
    assert _reader(SpyRunner(RawRunOutcome(0, USER + "\r\n", ""))).read(_op()).value == USER


@pytest.mark.parametrize("stdout", [
    "", "\n", "metehan\nroot\n", "metehan\nextra", "user: metehan",
    "metehan other", " metehan", "metehan ", "\tmetehan\n", "metehan\n\n",
    "x" * 200,
])
def test_invalid_output_fails_closed(stdout):
    with pytest.raises((InvalidGuestIdentity, GuestEnvironmentReadError)):
        _reader(SpyRunner(RawRunOutcome(0, stdout, ""))).read(_op())


def test_nonzero_exit_fails_closed():
    with pytest.raises(GuestEnvironmentReadError):
        _reader(SpyRunner(RawRunOutcome(255, USER + "\n", ""))).read(_op())


def test_timeout_fails_closed():
    with pytest.raises(GuestEnvironmentReadError):
        _reader(SpyRunner(RawRunOutcome(-1, "", "", True))).read(_op())


def test_oversized_output_fails_closed():
    big = "a" * 5000
    with pytest.raises(GuestEnvironmentReadError):
        _reader(SpyRunner(RawRunOutcome(0, big, ""))).read(_op())


def test_session_and_experiment_bind_to_the_operation():
    value = _reader(SpyRunner()).read(_op(session_id="s-9", experiment_id="x-9"))
    assert value.session_id == "s-9" and value.experiment_id == "x-9"


@pytest.mark.parametrize("bad_op", ["USER", {"variable": "USER"}, 42, None])
def test_non_operation_rejected(bad_op):
    with pytest.raises(GuestEnvironmentReadError):
        _reader(SpyRunner()).read(bad_op)


@pytest.mark.parametrize("field", ["session_id", "experiment_id"])
def test_empty_identifiers_fail_closed(field):
    with pytest.raises(GuestEnvironmentReadError):
        GuestEnvironmentRead(**{"session_id": SID, "experiment_id": XID, field: ""})


# ===================== credential handling ===================================

def test_secret_never_appears_in_the_result_model():
    names = {f.name for f in dataclasses.fields(GuestEnvironmentValue)}
    assert names == {"session_id", "experiment_id", "variable", "value"}
    assert names & {"secret", "password", "credential", "argv", "gu", "gp"} == set()
    value = _reader(SpyRunner()).read(_op())
    assert DUMMY not in repr(value) and DUMMY not in str(value)


def test_secret_in_stderr_is_refused_as_a_leak():
    leaky = SpyRunner(RawRunOutcome(0, USER + "\n", f"warning: -gp {DUMMY}"))
    with pytest.raises(CredentialLeakDetected):
        _reader(leaky).read(_op())


def test_value_equal_to_the_secret_is_not_masked_or_refused():
    """Phase 6.19G reality: when the guest password equals the username, naive
    substring redaction would destroy a legitimate value. stdout is therefore
    never substring-matched against the secret -- only stderr is."""
    reader = _reader(SpyRunner(RawRunOutcome(0, USER + "\n", "")), secret=USER)
    value = reader.read(_op())
    assert value.value == USER            # returned intact, not masked
    # ...and the secret still never enters the model itself
    assert not hasattr(value, "secret")


def test_failure_messages_never_contain_the_secret():
    leaky = SpyRunner(RawRunOutcome(7, DUMMY, DUMMY))
    with pytest.raises(GuestEnvironmentReadError) as ei:
        _reader(leaky).read(_op())
    assert DUMMY not in str(ei.value)


def test_credential_is_requested_once_per_read():
    kc = FakeKeychain()
    provider = MacOSKeychainCredentialProvider(
        adapter=kc, item=KeychainItemSpec(service="nova-lab-kali", account=USER))
    reader = GuestEnvironmentReader(config=_config(),
                                    credential_boundary=VmrunCredentialBoundary(provider),
                                    runner=SpyRunner())
    reader.read(_op())
    assert kc.calls == 1


# ===================== research isolation ====================================

def test_value_is_not_a_research_observation():
    value = _reader(SpyRunner()).read(_op())
    assert not hasattr(value, "outcome")
    assert classify_observation(value) is ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION


def test_no_conversion_to_observation_evidence_or_finding():
    value = _reader(SpyRunner()).read(_op())
    for banned in ("to_observation", "as_observation", "to_evidence", "to_finding",
                   "observation", "evidence", "finding"):
        assert not hasattr(value, banned), banned
    public = [n for n, _ in inspect.getmembers(GuestEnvironmentReader, inspect.isfunction)
              if not n.startswith("_")]
    assert public == ["read"]


def test_module_has_no_research_store_or_execution_surface():
    src = (_ROOT / "tools" / "guest_environment_read.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert node.value not in {"runProgramInGuest", "runScriptInGuest",
                                      "CopyFileFromGuestToHost", "writeVariable",
                                      "guestVar", "runtimeConfig"}
    assert imported & {"subprocess", "socket", "os", "requests", "urllib"} == set()
    for banned in ("ObservationStore", "EvidenceStore", "FindingStore",
                   "create_from_observation", "create_from_result"):
        assert banned not in src, banned


def test_not_wired_into_the_gated_execution_path():
    for rel in ("research/runner.py", "research/loop.py", "tools/execution.py",
                "tools/adapter.py", "tools/kali_executor.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "guest_environment_read" not in text
        assert "guestenvironmentvalue" not in text


# ===================== subprocess hygiene of the shared runner ===============

def test_real_runner_uses_shell_false_and_devnull_stdin(monkeypatch):
    from bugbounty_ai.tools.vmrun_program_adapter import RealVmrunSubprocessRunner
    seen = {}

    class P:
        returncode, stdout, stderr = 0, "metehan\n", ""

    def fake_run(argv, **kw):
        seen["kw"] = kw
        return P()

    monkeypatch.setattr(subprocess, "run", fake_run)
    RealVmrunSubprocessRunner().run([VMRUN, "readVariable"], timeout_s=9)
    assert seen["kw"].get("shell") is False
    assert seen["kw"].get("stdin") is subprocess.DEVNULL   # no interactive prompt
    assert seen["kw"].get("timeout") == 9


# ===================== Phase 6.19I: the real harness stays manual ============

def test_real_environment_read_harness_is_manual_only():
    """The real-VM harness must never be collected or executed by pytest, and
    must drive the PRODUCTION boundary rather than subprocess/vmrun directly."""
    import bugbounty_ai.tools.real_kali_environment_read as harness
    assert hasattr(harness, "main") and hasattr(harness, "run_environment_read")
    assert not any(n.startswith("test_") for n in dir(harness))

    src = (_ROOT / "tools" / "real_kali_environment_read.py").read_text()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            # no other guest capability may appear as a literal here
            assert node.value not in {"runProgramInGuest", "runScriptInGuest",
                                      "CopyFileFromGuestToHost", "writeVariable",
                                      "guestVar", "runtimeConfig", "/usr/bin/whoami",
                                      "/bin/true"}
    assert "subprocess" not in imported          # never calls a process itself
    assert "GuestEnvironmentReader" in src       # uses the production boundary
    # it must not extract or print a credential
    for banned in ("reveal_argv", "reveal_credential_argv", "reveal()", "-gp"):
        assert banned not in src, banned
