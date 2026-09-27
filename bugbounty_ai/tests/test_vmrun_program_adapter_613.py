"""Phase 6.13 -- vmrun runProgramInGuest low-level adapter (adversarial).

No real subprocess/vmrun/Keychain/VMware/Kali is touched: a fake keychain
adapter supplies a dummy secret, a fake subprocess runner captures argv, and the
real runner is only exercised with subprocess.run monkeypatched.
"""
import ast
import dataclasses
import pathlib
import subprocess

import pytest

from bugbounty_ai.tools.guest_actions import GuestActionMapper, GuestOperationKind
from bugbounty_ai.tools.guest_execution_preparation import (
    GuestExecutionPreparer,
    PreparedGuestExecution,
)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec,
    KeychainLookupAdapter,
    MacOSKeychainCredentialProvider,
)
from bugbounty_ai.tools.kali_executor import Hypervisor
from bugbounty_ai.tools.vmrun_credential_boundary import (
    CredentialArgvFragment,
    VmrunCredentialBoundary,
)
from bugbounty_ai.tools.vmrun_program_adapter import (
    NullVmrunSubprocessRunner,
    RawRunOutcome,
    RealVmrunSubprocessRunner,
    VmrunConfigError,
    VmrunExecutionDisabled,
    VmrunInvalidPreparation,
    VmrunProgramAdapter,
    VmrunProgramPolicy,
    VmrunProgramResult,
    VmrunSubprocessError,
    VmrunSubprocessRunner,
)
from bugbounty_ai.tools.vmware_kali_channel import VMwareChannelConfig

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "dummy-PASSWORD-not-real"
VMX = "/Users/example/Virtual Machines.localized/Kali Linux.vmwarevm/Kali Linux.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"


class _FakeKeychain(KeychainLookupAdapter):
    def lookup(self, item):
        return ("kali", SECRET)


class FakeRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None, error=None):
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="ok", stderr="")
        self._error = error
        self.argv = None
        self.timeout = None

    def run(self, argv, *, timeout_s):
        self.argv = list(argv)
        self.timeout = timeout_s
        if self._error is not None:
            raise self._error
        return self._outcome


def _config():
    return VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                              vmrun_path=VMRUN, expected_guest_ip="172.16.17.128")


def _prepared(action="probe.parameter", params=None, sid="s1", xid="x1"):
    provider = MacOSKeychainCredentialProvider(adapter=_FakeKeychain(),
                                               item=KeychainItemSpec(service="nova-lab",
                                                                     account="kali"))
    preparer = GuestExecutionPreparer(VmrunCredentialBoundary(provider))
    op = GuestActionMapper().to_operation(
        action, session_id=sid, experiment_id=xid,
        parameters=params if params is not None else {"parameter_name": "userId"})
    return preparer.prepare(op)


# --- deterministic argv ---------------------------------------------------------

def test_valid_prepared_builds_deterministic_argv():
    runner = FakeRunner()
    adapter = VmrunProgramAdapter(config=_config(), runner=runner)
    adapter.run_prepared(_prepared())
    # Auth flags precede the command (vmrun requires this; Phase 6.18A).
    assert runner.argv == [
        VMRUN, "-gu", "kali", "-gp", SECRET,
        "runProgramInGuest", VMX,
        "/opt/nova-lab/noop-probe", "--param", "userId"]


def test_runprograminguest_and_flags_are_fixed():
    runner = FakeRunner()
    VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert runner.argv[5] == "runProgramInGuest"
    assert runner.argv[1] == "-gu" and runner.argv[3] == "-gp"   # from the boundary
    assert runner.argv[0] == VMRUN and runner.argv[6] == VMX


def test_vmrun_and_vmx_come_from_config_not_caller():
    # A different config yields different fixed positions; the caller of
    # run_prepared() supplies neither.
    cfg = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION,
                              vmx_path="/other/K.vmx", vmrun_path="/opt/vmrun")
    runner = FakeRunner()
    VmrunProgramAdapter(config=cfg, runner=runner).run_prepared(_prepared())
    assert runner.argv[0] == "/opt/vmrun" and runner.argv[6] == "/other/K.vmx"
    import inspect
    assert list(inspect.signature(VmrunProgramAdapter.run_prepared).parameters) == \
        ["self", "prepared"]


# --- executable / argv cannot be arbitrary --------------------------------------

def test_non_allowlisted_executable_rejected():
    frag = CredentialArgvFragment(("-gu", "kali", "-gp", SECRET))
    rogue = PreparedGuestExecution(
        session_id="s1", experiment_id="x1",
        kind=GuestOperationKind.PROBE_PARAMETER,
        program_argv=("/bin/sh", "-c", "id"), credential_fragment=frag)
    runner = FakeRunner()
    with pytest.raises(VmrunInvalidPreparation):
        VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(rogue)
    assert runner.argv is None                     # never reached the runner


def test_malformed_credential_fragment_rejected():
    frag = CredentialArgvFragment(("--evil", "kali", "-gp", SECRET))
    bad = PreparedGuestExecution(
        session_id="s1", experiment_id="x1",
        kind=GuestOperationKind.OBSERVE_RESPONSE,
        program_argv=("/bin/true",), credential_fragment=frag)  # allowlisted exe
    with pytest.raises(VmrunInvalidPreparation):
        VmrunProgramAdapter(config=_config(), runner=FakeRunner()).run_prepared(bad)


def test_run_prepared_rejects_non_prepared_input():
    adapter = VmrunProgramAdapter(config=_config(), runner=FakeRunner())
    for bad in ("runProgramInGuest", ["/bin/sh"], {"argv": []}, 42, None):
        with pytest.raises(VmrunInvalidPreparation):
            adapter.run_prepared(bad)


# --- fail-closed default runner -------------------------------------------------

def test_default_runner_is_null_and_fails_closed():
    adapter = VmrunProgramAdapter(config=_config())   # no runner -> null
    with pytest.raises(VmrunExecutionDisabled):
        adapter.run_prepared(_prepared())


# --- credential never leaks -----------------------------------------------------

def test_secret_absent_from_result_repr_and_fields():
    result = VmrunProgramAdapter(config=_config(), runner=FakeRunner()).run_prepared(_prepared())
    assert isinstance(result, VmrunProgramResult)
    fields = {f.name for f in dataclasses.fields(VmrunProgramResult)}
    assert fields & {"credential", "secret", "password", "gu", "gp", "argv"} == set()
    assert SECRET not in repr(result) and SECRET not in str(result)


def test_secret_absent_from_subprocess_exception(monkeypatch):
    def raising_run(argv, **kw):
        raise OSError(f"boom {SECRET}")            # OS error carrying the secret
    monkeypatch.setattr(subprocess, "run", raising_run)
    prepared = _prepared()
    with pytest.raises(VmrunSubprocessError) as ei:
        VmrunProgramAdapter(config=_config(),
                            runner=RealVmrunSubprocessRunner()).run_prepared(prepared)
    assert SECRET not in str(ei.value)


def test_stdout_stderr_are_bounded_and_secret_free():
    big = "A" * 10_000 + SECRET
    runner = FakeRunner(RawRunOutcome(exit_code=0, stdout=big, stderr=big))
    policy = VmrunProgramPolicy(timeout_s=10, max_output_bytes=100)
    result = VmrunProgramAdapter(config=_config(), policy=policy,
                                 runner=runner).run_prepared(_prepared())
    assert len(result.stdout_preview) == 100 and len(result.stderr_preview) == 100
    assert result.stdout_bytes == len(big)
    # the secret sat past the 100-char bound, so the preview cannot contain it
    assert SECRET not in result.stdout_preview and SECRET not in result.stderr_preview


# --- timeout handling -----------------------------------------------------------

@pytest.mark.parametrize("bad", [0, -1, 3601, 1.5, True, "30", float("inf")])
def test_invalid_timeout_fails_closed(bad):
    with pytest.raises(VmrunConfigError):
        VmrunProgramPolicy(timeout_s=bad)


def test_timeout_produces_typed_result_flag():
    runner = FakeRunner(RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True))
    result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert result.timed_out is True and result.success is False
    assert result.exit_code is None


def test_real_runner_maps_timeout(monkeypatch):
    def timeout_run(argv, **kw):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=kw.get("timeout"))
    monkeypatch.setattr(subprocess, "run", timeout_run)
    result = VmrunProgramAdapter(config=_config(),
                                 runner=RealVmrunSubprocessRunner()).run_prepared(_prepared())
    assert result.timed_out is True


# --- non-zero exit + subprocess safety ------------------------------------------

def test_non_zero_exit_reported():
    runner = FakeRunner(RawRunOutcome(exit_code=3, stdout="", stderr="fail"))
    result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert result.success is False and result.exit_code == 3


def test_real_runner_uses_shell_false(monkeypatch):
    seen = {}

    class P:
        returncode, stdout, stderr = 0, "ok", ""

    def fake_run(argv, **kw):
        seen["kw"] = kw
        seen["argv"] = argv
        return P()

    monkeypatch.setattr(subprocess, "run", fake_run)
    RealVmrunSubprocessRunner().run([VMRUN, "runProgramInGuest", VMX], timeout_s=10)
    assert seen["kw"].get("shell") is False
    assert seen["kw"].get("timeout") == 10
    assert isinstance(seen["argv"], list)


# --- metadata preserved ---------------------------------------------------------

def test_session_and_experiment_metadata_preserved():
    result = VmrunProgramAdapter(config=_config(), runner=FakeRunner()).run_prepared(
        _prepared(sid="sess-9", xid="exp-9"))
    assert result.session_id == "sess-9" and result.experiment_id == "exp-9"
    assert result.kind is GuestOperationKind.PROBE_PARAMETER


# --- static: single subprocess boundary, no shell=True --------------------------

def test_module_has_single_subprocess_boundary_no_shell_true():
    src = (_ROOT / "tools" / "vmrun_program_adapter.py").read_text()
    tree = ast.parse(src)
    subprocess_calls = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            # count subprocess.run(...) uses
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr == "run" and \
               isinstance(f.value, ast.Name) and f.value.id == "subprocess":
                subprocess_calls += 1
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert isinstance(kw.value, ast.Constant) and kw.value.value is False
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}
    assert subprocess_calls == 1                   # exactly one subprocess boundary


# --- integration boundary remains open ------------------------------------------

def test_adapter_not_wired_into_execution_or_gates():
    # NOTE: tools/kali_executor.py is intentionally excluded from Phase 6.14 on:
    # the executor slot is where the adapter is wired in, gated and downstream of
    # the 7 gates. The runner, boundary, tool adapter, VMware transport and loop
    # must stay unwired -- so a new execution route cannot bypass the gates.
    for rel in ("research/runner.py", "research/executor.py", "tools/execution.py",
                "tools/adapter.py", "tools/vmware_kali_channel.py", "research/loop.py"):
        text = (_ROOT / rel).read_text().lower()
        assert "vmrun_program_adapter" not in text and \
               "runprograminguest" not in text, rel


# --- regressions ----------------------------------------------------------------

def test_keychain_provider_regression():
    from bugbounty_ai.tools.guest_credentials import GuestCredentialRequest
    provider = MacOSKeychainCredentialProvider(
        adapter=_FakeKeychain(), item=KeychainItemSpec(service="nova-lab", account="kali"))
    got = provider.use(GuestCredentialRequest(session_id="s1"),
                       lambda c: (c.username, c.reveal()))
    assert got == ("kali", SECRET)


def test_preparation_regression():
    prep = _prepared()
    assert prep.program_argv() == ["/opt/nova-lab/noop-probe", "--param", "userId"]
    assert prep.reveal_credential_argv() == ["-gu", "kali", "-gp", SECRET]


# --- Phase 6.18A: vmrun exit-code semantics + argument ORDER -------------------
# vmrun's own usage: "AUTHENTICATION-FLAGS ... must appear before the command and
# any command parameters." Emitting -gu/-gp after the subcommand made vmrun treat
# them as command parameters, failing with exit 255 before reaching the guest.

def test_auth_flags_precede_the_subcommand():
    runner = FakeRunner()
    VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    argv = runner.argv
    gu, gp = argv.index("-gu"), argv.index("-gp")
    cmd = argv.index("runProgramInGuest")
    assert gu < cmd and gp < cmd, argv            # auth before the command
    assert argv.index(VMX) > cmd                  # vmx is the command's parameter
    assert argv[0] == VMRUN                       # executable first


def test_case_a_vmrun_itself_fails_with_255():
    """vmrun failed (bad args / auth / VM off). 255 is vmrun's OWN exit code and
    is reported verbatim -- never rewritten, never treated as success."""
    runner = FakeRunner(RawRunOutcome(exit_code=255, stdout="Error: ...", stderr=""))
    result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert result.success is False and result.exit_code == 255
    assert result.timed_out is False


def test_case_b_vmrun_succeeds():
    runner = FakeRunner(RawRunOutcome(exit_code=0, stdout="", stderr=""))
    result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert result.success is True and result.exit_code == 0


def test_case_c_timeout():
    runner = FakeRunner(RawRunOutcome(exit_code=-1, stdout="", stderr="", timed_out=True))
    result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert result.timed_out is True and result.success is False and result.exit_code is None


def test_case_d_guest_auth_failure_is_not_success_and_does_not_leak():
    """vmrun reports a guest credential failure on stdout with a non-zero exit.
    It stays a failure, and no credential text reaches the result."""
    runner = FakeRunner(RawRunOutcome(
        exit_code=255, stdout="Error: Invalid user name or password for the guest OS",
        stderr=""))
    result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
    assert result.success is False and result.exit_code == 255
    assert SECRET not in result.stdout_preview and SECRET not in repr(result)


def test_exit_code_is_never_synthesised_by_the_adapter():
    """Any exit code the runner reports is passed through unchanged."""
    for rc in (1, 2, 44, 126, 127, 255):
        runner = FakeRunner(RawRunOutcome(exit_code=rc, stdout="", stderr=""))
        result = VmrunProgramAdapter(config=_config(), runner=runner).run_prepared(_prepared())
        assert result.exit_code == rc and result.success is False
