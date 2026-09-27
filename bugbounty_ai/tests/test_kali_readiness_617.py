"""Phase 6.17 -- VMware/Kali readiness + credential boundary verification.

Everything here uses fakes: no real VMware, no real Keychain, no subprocess, and
no guest program is ever executed (readiness never touches runProgramInGuest).
"""
import dataclasses
import inspect
import pathlib
import subprocess
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.guest_credentials import (
    CredentialError, GuestCredential, GuestCredentialProvider, NullCredentialProvider)
from bugbounty_ai.tools.kali_executor import (
    Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliNetworkMode)
from bugbounty_ai.tools.kali_readiness import (
    CredentialBoundaryStatus, KaliReadinessChecker, ReadinessError, ReadinessReport,
    ReadinessStatus, verify_credential_boundary)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainCredentialNotFound, KeychainItemSpec, KeychainLookupAdapter,
    KeychainUnavailableError, MacOSKeychainCredentialProvider)
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmware_kali_channel import (
    VmrunAdapter, VmrunError, VMwareChannelConfig, VMwareKaliChannel,
    _VMRUN_READONLY_SUBCOMMANDS)

_ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "dummy-PASSWORD-not-real"
VMX = "/Users/x/Kali.vmwarevm/Kali.vmx"
VMRUN = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
IP = "172.16.17.128"


class FakeVmrun(VmrunAdapter):
    def __init__(self, *, tools="running", ip=IP, error=None):
        self._tools, self._ip, self._error = tools, ip, error
        self.calls = []

    def check_tools_state(self, vmx_path):
        self.calls.append("checkToolsState")
        if self._error is not None:
            raise self._error
        return self._tools

    def get_guest_ip(self, vmx_path):
        self.calls.append("getGuestIPAddress")
        if self._error is not None:
            raise self._error
        return self._ip


class FakeKeychain(KeychainLookupAdapter):
    def __init__(self, *, result=("kali", SECRET), error=None):
        self._result, self._error, self.calls = result, error, 0

    def lookup(self, item):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return self._result


def _config(expected_ip=IP):
    return VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                               vmrun_path=VMRUN, expected_guest_ip=expected_ip)


def _spec(guest_address=IP):
    return KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier="kali", guest_address=guest_address)


def _checker(*, adapter=None, config=None, spec=None, exists=None, machine=None):
    channel = VMwareKaliChannel(config=config or _config(), session_id="s1",
                                adapter=adapter or FakeVmrun(),
                                exists=exists or (lambda p: True))
    return KaliReadinessChecker(channel=channel, spec=spec or _spec(),
                                machine=machine, exists=exists or (lambda p: True))


def _boundary(keychain=None, provider=None):
    provider = provider or MacOSKeychainCredentialProvider(
        adapter=keychain or FakeKeychain(),
        item=KeychainItemSpec(service="nova-lab", account="kali"))
    return VmrunCredentialBoundary(provider)


# ============================ READY / classification ===========================

def test_ready_when_everything_checks_out():
    fake = FakeVmrun()
    report = _checker(adapter=fake).check()
    assert report.status is ReadinessStatus.READY and report.is_ready
    assert report.tools_ready is True and report.guest_ip == IP
    # only the two read-only allowlisted subcommands were used
    assert set(fake.calls) <= {"checkToolsState", "getGuestIPAddress"}


def test_report_is_frozen_and_secret_free():
    report = _checker().check()
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.status = ReadinessStatus.VM_NOT_READY  # type: ignore[misc]
    names = {f.name for f in dataclasses.fields(ReadinessReport)}
    assert names & {"password", "secret", "credential", "token", "argv"} == set()


def test_vmrun_missing_is_classified():
    report = _checker(exists=lambda p: p != VMRUN).check()
    assert report.status is ReadinessStatus.VMRUN_UNAVAILABLE


def test_vmx_missing_is_classified():
    report = _checker(exists=lambda p: p != VMX).check()
    assert report.status is ReadinessStatus.VMX_UNAVAILABLE


def test_tools_not_ready_is_classified():
    report = _checker(adapter=FakeVmrun(tools="installed")).check()
    assert report.status is ReadinessStatus.TOOLS_NOT_READY


def test_unreachable_guest_is_vm_not_ready():
    # vmrun query fails (VM powered off / unreachable). No network probing.
    report = _checker(adapter=FakeVmrun(error=VmrunError("vmrun checkToolsState exited with 255"))).check()
    assert report.status is ReadinessStatus.VM_NOT_READY
    assert SECRET not in report.detail


def test_invalid_guest_ip_is_classified():
    report = _checker(adapter=FakeVmrun(ip="not-an-ip")).check()
    assert report.status is ReadinessStatus.GUEST_IP_UNAVAILABLE


def test_guest_ip_mismatch_against_spec_fails_closed():
    # channel does not pin the IP; the spec does -> mismatch is detected here
    report = _checker(adapter=FakeVmrun(ip="10.0.0.9"), config=_config(expected_ip=None),
                      spec=_spec(guest_address=IP)).check()
    assert report.status is ReadinessStatus.GUEST_IP_MISMATCH
    assert report.guest_ip == "10.0.0.9"


def test_config_spec_disagreement_is_invalid_configuration():
    report = _checker(config=_config(expected_ip="10.0.0.1"),
                      spec=_spec(guest_address=IP)).check()
    assert report.status is ReadinessStatus.INVALID_CONFIGURATION


def test_checker_rejects_wrong_types():
    with pytest.raises(ReadinessError):
        KaliReadinessChecker(channel="not-a-channel", spec=_spec())  # type: ignore[arg-type]
    channel = VMwareKaliChannel(config=_config(), session_id="s1", adapter=FakeVmrun(),
                                exists=lambda p: True)
    with pytest.raises(ReadinessError):
        KaliReadinessChecker(channel=channel, spec="not-a-spec")  # type: ignore[arg-type]


# ============================ EMERGENCY STOP ===================================

def _session(tmp_path):
    sid = f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    policy = ProgramPolicy(program="lab:juice-shop", policy_version="p1",
                           scope_version="s1", authorization_source="lab:juice-shop",
                           rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),))
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="p617")
    machine.start()
    BudgetStore(path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=5))
    return conn, machine, rs, sid


def test_emergency_stop_blocks_readiness_and_uses_no_vmrun(tmp_path):
    conn, machine, rs, sid = _session(tmp_path)
    machine.emergency_stop(reason="human")
    fake = FakeVmrun()
    report = _checker(adapter=fake, machine=machine).check()
    assert report.status is ReadinessStatus.EMERGENCY_STOPPED
    assert fake.calls == []            # emergency vetoes before any query
    conn.close()


def test_healthy_session_does_not_block_readiness(tmp_path):
    conn, machine, rs, sid = _session(tmp_path)
    report = _checker(machine=machine).check()
    assert report.status is ReadinessStatus.READY
    conn.close()


# ============================ CREDENTIAL BOUNDARY ==============================

def test_readiness_never_requests_a_credential():
    """Structural: the checker takes no provider and its signature has no
    credential parameter, so readiness cannot trigger a Keychain lookup."""
    params = inspect.signature(KaliReadinessChecker.__init__).parameters
    for banned in ("provider", "credential", "credential_provider", "boundary",
                   "keychain", "preparer"):
        assert banned not in params
    kc = FakeKeychain()
    _checker().check()
    assert kc.calls == 0


def test_credential_boundary_produces_shaped_fragment_without_execution():
    kc = FakeKeychain()
    report = verify_credential_boundary(_boundary(kc), session_id="s1")
    assert report.status is CredentialBoundaryStatus.OK and report.ok
    assert report.fragment_len == 4
    assert report.username_present is True and report.secret_present is True
    assert kc.calls == 1


def test_credential_report_never_carries_the_secret():
    report = verify_credential_boundary(_boundary(), session_id="s1")
    names = {f.name for f in dataclasses.fields(type(report))}
    assert names & {"password", "secret", "username", "argv", "credential"} == set()
    assert SECRET not in repr(report) and SECRET not in str(report)
    assert "kali" not in repr(report)          # not even the username


def test_missing_keychain_item_fails_closed_without_fabrication():
    kc = FakeKeychain(error=KeychainCredentialNotFound("no item"))
    report = verify_credential_boundary(_boundary(kc), session_id="s1")
    assert report.status is CredentialBoundaryStatus.UNAVAILABLE
    assert report.username_present is False and report.secret_present is False


def test_non_macos_keychain_fails_closed():
    kc = FakeKeychain(error=KeychainUnavailableError("not macOS"))
    report = verify_credential_boundary(_boundary(kc), session_id="s1")
    assert report.status is CredentialBoundaryStatus.UNAVAILABLE


def test_null_provider_fails_closed():
    report = verify_credential_boundary(VmrunCredentialBoundary(NullCredentialProvider()),
                                        session_id="s1")
    assert report.status is CredentialBoundaryStatus.UNAVAILABLE


def test_wrong_credential_material_fails_closed():
    """An empty/invalid secret cannot become a usable fragment -- it fails at the
    GuestCredential contract, long before any guest execution."""
    class BadProvider(GuestCredentialProvider):
        def use(self, request, consumer):
            return consumer(GuestCredential(username="kali", secret=""))  # rejected
    report = verify_credential_boundary(VmrunCredentialBoundary(BadProvider()),
                                        session_id="s1")
    assert report.status is CredentialBoundaryStatus.MALFORMED
    assert report.secret_present is False


def test_raw_credential_cannot_be_injected_as_a_boundary():
    for bad in ("root:toor", {"u": "x"}, lambda r, c: c(None), object(), None):
        report = verify_credential_boundary(bad, session_id="s1")  # type: ignore[arg-type]
        assert report.status is CredentialBoundaryStatus.INVALID_BOUNDARY


def test_credential_verification_error_messages_carry_no_secret():
    class Leaky(GuestCredentialProvider):
        def use(self, request, consumer):
            raise CredentialError(f"boom {SECRET}")
    report = verify_credential_boundary(VmrunCredentialBoundary(Leaky()), session_id="s1")
    assert report.status is CredentialBoundaryStatus.MALFORMED
    assert SECRET not in report.detail


# ============================ NO EXECUTION SURFACE =============================

def _scan(rel):
    """AST scan: exact string literals + imports + calls (docstring prose is not
    code, so it must not trip these checks)."""
    import ast
    src = (_ROOT / rel).read_text()
    tree = ast.parse(src)
    literals, imported = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            literals.add(node.value)
        elif isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell":
                    assert not (isinstance(kw.value, ast.Constant) and kw.value.value is True)
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"system", "popen"}
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
    return literals, imported


def test_readiness_module_has_no_execution_or_guest_program():
    # NOTE: "-gu"/"-gp" literals are legitimate here -- they validate the shape of
    # an existing fragment; this module never builds a vmrun invocation.
    literals, imported = _scan("tools/kali_readiness.py")
    assert literals & {"runProgramInGuest", "runScriptInGuest", "/bin/true"} == set()
    assert imported & {"subprocess", "socket", "pty", "paramiko"} == set()


def test_readiness_api_accepts_no_command_or_executable():
    for fn in (KaliReadinessChecker.__init__, KaliReadinessChecker.check,
               verify_credential_boundary):
        params = inspect.signature(fn).parameters
        for banned in ("command", "cmd", "argv", "executable", "shell", "program",
                       "subcommand", "env"):
            assert banned not in params, (fn, banned)


def test_readiness_never_spawns_a_subprocess(monkeypatch):
    def boom(*a, **k):  # pragma: no cover - must never run
        raise AssertionError("readiness spawned a subprocess")
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert _checker().check().status is ReadinessStatus.READY   # fake adapter only


def test_vmrun_allowlist_still_read_only():
    assert _VMRUN_READONLY_SUBCOMMANDS == {"checkToolsState", "getGuestIPAddress"}
    assert "runProgramInGuest" not in _VMRUN_READONLY_SUBCOMMANDS


def test_readiness_harness_is_not_pytest_collected():
    import bugbounty_ai.tools.real_kali_readiness_check as harness
    assert hasattr(harness, "main") and hasattr(harness, "run_check")
    assert not any(n.startswith("test_") for n in dir(harness))
    literals, _ = _scan("tools/real_kali_readiness_check.py")
    assert literals & {"runProgramInGuest", "runScriptInGuest", "/bin/true"} == set()


# ============================ LAB DEFAULT / ROUTE UNCHANGED ====================

def test_lab_remains_the_default_backend(tmp_path):
    from bugbounty_ai.research.runner import ExperimentRunner
    from bugbounty_ai.resource.governor import ResourceGovernor
    from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
    from bugbounty_ai.scope.guard import ScopeGuard
    from bugbounty_ai.tools.lab_executor import LabControlledToolExecutor

    conn, machine, rs, sid = _session(tmp_path)

    def M(v):
        return MetricValue.ok(v)
    snap = HostSnapshot(memory_pressure=M(0.2), free_memory_gb=M(6.0),
                        total_memory_gb=M(16.0), swap_used_gb=M(0.0),
                        cpu_load_ratio=M(0.3), thermal_pressure=M(0.1))
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=BudgetStore(str(tmp_path / "bb.db")),
        resource_governor=ResourceGovernor(FakeMetricProvider(snap)))
    assert isinstance(runner._executor, LabControlledToolExecutor)
    conn.close()


def test_loop_route_unchanged_no_readiness_bypass():
    src = (_ROOT / "research" / "loop.py").read_text().lower()
    for banned in ("subprocess", "vmrun", "keychain", "readiness", "runprograminguest"):
        assert banned not in src, banned
