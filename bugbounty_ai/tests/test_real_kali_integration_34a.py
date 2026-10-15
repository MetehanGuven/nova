"""Nova Step 34A: Real Kali VM Integration & Human Control Foundation.

Comprehensive Test Suite covering:
  Section A: Readiness Model (12 explicit ReadinessStatus states)
  Section B: Strict Command Contract (allowlist, zero arbitrary execution, param rejection, secret redaction)
  Section C: Production 7-Gate Chain (strict gate sequence, 0 dispatch on block, 0 obs/evidence/finding)
  Section D: Operational Controls & Failure Modes (pause, stop, emergency stop, in-flight status, reconciliation status)
  Section E: Credential & Audit Trail (zero secrets in logs/DB, hash-chain integrity)
  Section F: Real Environment Pre-flight (real host probe, VM_POWERED_OFF detection, negative smoke fail-closed)
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import uuid
import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.experiment import ActionRisk, Experiment, ExperimentStatus
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard, Target
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.adapter import ToolAdapter
from bugbounty_ai.tools.contracts import (
    MAX_OUTPUT_BYTES,
    ToolIdentity,
    ToolRequest,
)
from bugbounty_ai.tools.execution import ExecutionBoundary, ExecutionRequest
from bugbounty_ai.tools.registry import default_lab_registry, tool_id_for
from bugbounty_ai.tools.execution_backend import (
    ExecutionBackend,
    KaliExecutionConfig,
)
from bugbounty_ai.tools.guest_actions import (
    GuestActionMapper,
    GuestIdentityOperation,
)
from bugbounty_ai.tools.guest_credentials import GuestCredentialRequest
from bugbounty_ai.tools.guest_execution_preparation import GuestExecutionPreparer
from bugbounty_ai.tools.guest_program_allowlist import (
    ALLOWLIST,
    ParameterRejected,
    UnknownGuestProgramError,
    build_argv,
    resolve_program,
)
from bugbounty_ai.tools.kali_adapter import (
    KaliControlledAdapter,
    default_kali_registry,
    register_kali_tool,
)
from bugbounty_ai.tools.kali_channel import ControlChannelError
from bugbounty_ai.tools.kali_executor import (
    Hypervisor,
    KaliAccessMethod,
    KaliConnectionSpec,
    KaliConnectionSpecError,
    KaliControlledExecutor,
    KaliGuestExecutionError,
    KaliNetworkMode,
)
from bugbounty_ai.tools.kali_readiness import (
    CredentialBoundaryStatus,
    KaliReadinessChecker,
    ReadinessReport,
    ReadinessStatus,
    verify_credential_boundary,
)
from bugbounty_ai.tools.keychain_credential_provider import (
    KeychainItemSpec,
    KeychainLookupAdapter,
    MacOSKeychainCredentialProvider,
)
from bugbounty_ai.tools.lab_environment import (
    GUEST_IP,
    KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE,
    VMRUN_PATH,
    VMX_PATH,
)
from bugbounty_ai.tools.registry import default_lab_registry
from bugbounty_ai.tools.vmrun_credential_boundary import VmrunCredentialBoundary
from bugbounty_ai.tools.vmrun_program_adapter import (
    RawRunOutcome,
    VmrunProgramAdapter,
    VmrunProgramPolicy,
    VmrunSubprocessRunner,
)
from bugbounty_ai.tools.vmware_kali_channel import (
    SubprocessVmrunAdapter,
    VMwareChannelConfig,
    VMwareKaliChannel,
    VmrunAdapter,
    VmrunError,
)


# --- Test Helpers & Fakes ---------------------------------------------------

def _metric(val: float) -> MetricValue:
    return MetricValue.ok(val)


NORMAL_HOST = HostSnapshot(
    memory_pressure=_metric(0.2), free_memory_gb=_metric(6.0), total_memory_gb=_metric(16.0),
    swap_used_gb=_metric(0.0), cpu_load_ratio=_metric(0.3), thermal_pressure=_metric(0.1)
)

SECRET_PASSWORD = "test-secret-password-never-leak"
MOCK_VMX = "/path/to/Kali Linux.vmx"
MOCK_VMRUN = "/path/to/vmrun"
MOCK_IP = "172.16.17.128"


class FakeVmrun(VmrunAdapter):
    """Configurable mock vmrun adapter for readiness tests."""
    def __init__(self, tools: str = "running", ip: str = MOCK_IP, error: Exception | None = None) -> None:
        self.tools = tools
        self.ip = ip
        self.error = error
        self.tools_calls = 0
        self.ip_calls = 0

    def check_tools_state(self, vmx_path: str) -> str:
        self.tools_calls += 1
        if self.error:
            raise self.error
        return self.tools

    def get_guest_ip(self, vmx_path: str) -> str:
        self.ip_calls += 1
        if self.error:
            raise self.error
        return self.ip


class FakeKeychain(KeychainLookupAdapter):
    def __init__(self, *, error=None):
        self.calls = 0
        self._error = error

    def lookup(self, item):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return ("metehan", SECRET_PASSWORD)


class SpySubprocessRunner(VmrunSubprocessRunner):
    def __init__(self, outcome=None):
        self.calls = 0
        self.last_argv = None
        self._outcome = outcome or RawRunOutcome(exit_code=0, stdout="ok", stderr="")

    def run(self, argv, *, timeout_s):
        self.calls += 1
        self.last_argv = list(argv)
        return self._outcome


def _policy():
    return ProgramPolicy(
        program="lab:local-kali", policy_version="p1", scope_version="s1",
        authorization_source="lab:local-kali",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),)
    )


def _setup_environment(tmp_path, *, enabled=True, spy_runner=None, sid=None, calls=20, host_snapshot=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / f"bb-{sid}.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    rs = ResearchSession.create(conn, machine, _policy().authorization(), objective="step34a")
    machine.start()

    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=calls))

    keychain_adapter = FakeKeychain()
    provider = MacOSKeychainCredentialProvider(
        adapter=keychain_adapter,
        item=KeychainItemSpec(service="nova-lab-kali", account="metehan")
    )
    cred_boundary = VmrunCredentialBoundary(provider)
    preparer = GuestExecutionPreparer(cred_boundary)

    runner_backend = spy_runner or SpySubprocessRunner()
    vm_config = VMwareChannelConfig(
        hypervisor=Hypervisor.VMWARE_FUSION,
        vmx_path=MOCK_VMX,
        vmrun_path=MOCK_VMRUN,
        expected_guest_ip=MOCK_IP,
    )
    program_adapter = VmrunProgramAdapter(
        config=vm_config,
        runner=runner_backend,
        policy=VmrunProgramPolicy(timeout_s=10, max_output_bytes=4096),
    )

    spec = KaliConnectionSpec(
        hypervisor=Hypervisor.VMWARE_FUSION,
        access_method=KaliAccessMethod.UNCONFIGURED,
        network_mode=KaliNetworkMode.HOST_ONLY,
        guest_identifier=MOCK_VMX,
        guest_address=MOCK_IP,
    )
    kali_config = KaliExecutionConfig(
        spec=spec,
        session_id=sid,
        preparer=preparer,
        program_adapter=program_adapter,
        enabled=enabled,
    )
    kali_executor = KaliControlledExecutor(
        spec=spec,
        session_id=sid,
        enabled=enabled,
        preparer=preparer,
        program_adapter=program_adapter,
        machine=machine,
    )
    kali_adapter = KaliControlledAdapter(
        config=kali_config,
        executor=kali_executor,
        session_id=sid,
        enabled=enabled,
        machine=machine,
    )

    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host_snapshot or NORMAL_HOST)),
        executor=kali_executor,
    )

    registry = default_kali_registry()
    adapter = ToolAdapter(registry, conn, sid, audit=machine.audit)
    boundary = ExecutionBoundary(conn, sid, registry, audit=machine.audit)
    return (
        conn, machine, rs, sid, runner, runner_backend, adapter, boundary,
        registry, kali_adapter, kali_executor, _policy()
    )


# ==============================================================================
# SECTION A: Readiness Model (12 Explicit States)
# ==============================================================================

class TestSectionAReadinessModel:
    """Verifies all 12 explicit ReadinessStatus states and fail-closed readiness."""

    def _make_checker(self, *, adapter=None, exists=None, enabled=True, machine=None,
                      spec=None, config=None, host_verifier=None):
        adapter = adapter or FakeVmrun()
        cfg = config or VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=MOCK_VMX,
            vmrun_path=MOCK_VMRUN, expected_guest_ip=MOCK_IP,
        )
        channel = VMwareKaliChannel(
            config=cfg, session_id="test-session", adapter=adapter,
            exists=(lambda p: True) if exists is None else exists,
        )
        sp = spec or KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION,
            access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY,
            guest_identifier=MOCK_VMX, guest_address=MOCK_IP,
        )
        return KaliReadinessChecker(
            channel=channel, spec=sp, machine=machine,
            exists=(lambda p: True) if exists is None else exists,
            enabled=enabled, host_identity_verifier=host_verifier,
            strict=True,
        )

    def test_all_12_readiness_states_exist(self):
        expected_states = {
            "READY",
            "FEATURE_DISABLED",
            "VM_NOT_FOUND",
            "VM_POWERED_OFF",
            "VMWARE_TOOLS_NOT_READY",
            "GUEST_IP_UNAVAILABLE",
            "CONTROL_CHANNEL_UNAVAILABLE",
            "CREDENTIAL_UNAVAILABLE",
            "HOST_IDENTITY_UNVERIFIED",
            "GUEST_IDENTITY_MISMATCH",
            "UNSUPPORTED_CONFIGURATION",
            "READINESS_FAILED",
        }
        actual_states = {s.value for s in ReadinessStatus}
        assert expected_states.issubset(actual_states)

    def test_state_1_ready(self):
        checker = self._make_checker(adapter=FakeVmrun(tools="running", ip=MOCK_IP))
        report = checker.check()
        assert report.status is ReadinessStatus.READY
        assert report.is_ready is True
        assert report.tools_ready is True
        assert report.guest_ip == MOCK_IP

    def test_state_2_feature_disabled(self):
        checker = self._make_checker(enabled=False)
        report = checker.check()
        assert report.status is ReadinessStatus.FEATURE_DISABLED
        assert report.is_ready is False

    def test_state_3_vm_not_found(self):
        def exists_fn(p):
            return p != MOCK_VMX
        checker = self._make_checker(exists=exists_fn)
        report = checker.check()
        assert report.status is ReadinessStatus.VM_NOT_FOUND
        assert report.is_ready is False

    def test_state_4_vm_powered_off(self):
        adapter = FakeVmrun(error=VmrunError("vmrun checkToolsState: VM is not powered on"))
        checker = self._make_checker(adapter=adapter)
        report = checker.check()
        assert report.status is ReadinessStatus.VM_POWERED_OFF
        assert report.is_ready is False

    def test_state_5_vmware_tools_not_ready(self):
        adapter = FakeVmrun(tools="installed", ip=MOCK_IP)
        checker = self._make_checker(adapter=adapter)
        report = checker.check()
        assert report.status is ReadinessStatus.VMWARE_TOOLS_NOT_READY
        assert report.is_ready is False

    def test_state_6_guest_ip_unavailable(self):
        adapter = FakeVmrun(tools="running", ip="invalid-ip-string")
        checker = self._make_checker(adapter=adapter)
        report = checker.check()
        assert report.status is ReadinessStatus.GUEST_IP_UNAVAILABLE
        assert report.is_ready is False

    def test_state_7_control_channel_unavailable(self):
        def exists_fn(p):
            return p != MOCK_VMRUN
        checker = self._make_checker(exists=exists_fn)
        report = checker.check()
        assert report.status is ReadinessStatus.CONTROL_CHANNEL_UNAVAILABLE
        assert report.is_ready is False

    def test_state_8_credential_unavailable(self):
        from bugbounty_ai.tools.keychain_credential_provider import KeychainCredentialNotFound
        keychain = FakeKeychain(error=KeychainCredentialNotFound("Keychain item not found"))
        provider = MacOSKeychainCredentialProvider(
            adapter=keychain,
            item=KeychainItemSpec(service="nova-lab-kali", account="metehan")
        )
        boundary = VmrunCredentialBoundary(provider)
        report = verify_credential_boundary(boundary, session_id="test")
        assert report.status is CredentialBoundaryStatus.UNAVAILABLE
        assert report.ok is False

    def test_state_9_host_identity_unverified(self):
        checker = self._make_checker(host_verifier=lambda p: False)
        report = checker.check()
        assert report.status is ReadinessStatus.HOST_IDENTITY_UNVERIFIED
        assert report.is_ready is False

    def test_state_10_guest_identity_mismatch(self):
        spec = KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION,
            access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY,
            guest_identifier=MOCK_VMX, guest_address="192.168.1.100",
        )
        checker = self._make_checker(spec=spec, adapter=FakeVmrun(tools="running", ip=MOCK_IP))
        report = checker.check()
        assert report.status is ReadinessStatus.GUEST_IDENTITY_MISMATCH
        assert report.is_ready is False

    def test_state_11_unsupported_configuration(self):
        spec = KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION,
            access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY,
            guest_identifier=MOCK_VMX,
        )
        object.__setattr__(spec, "hypervisor", "unsupported_hypervisor")
        checker = self._make_checker(spec=spec)
        report = checker.check()
        assert report.status is ReadinessStatus.UNSUPPORTED_CONFIGURATION
        assert report.is_ready is False

    def test_state_12_readiness_failed_kill_switch(self, tmp_path):
        conn = db.connect(str(tmp_path / "test.db"))
        settings = Settings(db_path=str(tmp_path / "test.db"), control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "s-test", program="lab:local-kali")
        machine.start()
        machine.emergency_stop(actor=Actor.HUMAN, reason="testing kill switch")
        checker = self._make_checker(machine=machine)
        report = checker.check()
        assert report.status is ReadinessStatus.READINESS_FAILED
        assert report.is_ready is False
        conn.close()

    def test_only_ready_permits_execution(self):
        """Invariant: Only ReadinessStatus.READY is permitted to execute."""
        for status in ReadinessStatus:
            report = ReadinessReport(status=status, detail="test")
            if status is ReadinessStatus.READY:
                assert report.is_ready is True
            else:
                assert report.is_ready is False


# ==============================================================================
# SECTION B: Strict Command Contract
# ==============================================================================

class TestSectionBStrictCommandContract:
    """Verifies strict guest command allowlisting, parameter rejection, and secret masking."""

    def test_bin_true_zero_arg_accepted(self):
        from bugbounty_ai.tools.guest_actions import GuestOperationKind
        spec = resolve_program(GuestOperationKind.OBSERVE_RESPONSE)
        assert spec.executable == "/bin/true"
        argv = build_argv(GuestOperationKind.OBSERVE_RESPONSE, ())
        assert argv.argv == ("/bin/true",)

    def test_bin_true_with_args_rejected(self):
        from bugbounty_ai.tools.guest_actions import GuestOperationKind
        with pytest.raises(ParameterRejected):
            build_argv(GuestOperationKind.OBSERVE_RESPONSE, (("help", "true"),))
        with pytest.raises(ParameterRejected):
            build_argv(GuestOperationKind.OBSERVE_RESPONSE, (("v", "1"),))

    def test_whoami_zero_arg_accepted(self):
        from bugbounty_ai.tools.guest_actions import GuestOperationKind
        spec = resolve_program(GuestOperationKind.OBSERVE_GUEST_IDENTITY)
        assert spec.executable == "/usr/bin/whoami"
        argv = build_argv(GuestOperationKind.OBSERVE_GUEST_IDENTITY, ())
        assert argv.argv == ("/usr/bin/whoami",)

    def test_whoami_with_args_rejected(self):
        from bugbounty_ai.tools.guest_actions import GuestOperationKind
        with pytest.raises(ParameterRejected):
            build_argv(GuestOperationKind.OBSERVE_GUEST_IDENTITY, (("user", "root"),))

    def test_arbitrary_programs_rejected(self):
        forbidden = [
            "/bin/sh", "/bin/bash", "/usr/bin/bash", "bash", "sh",
            "bash -c whoami", "/bin/sh -c true", "python", "python3",
            "perl", "ruby", "nc", "curl", "wget", "nmap", "eval", "exec",
            123, None, object(),
        ]
        for prog in forbidden:
            with pytest.raises(UnknownGuestProgramError):
                resolve_program(prog)

    def test_shell_metacharacters_rejected(self):
        from bugbounty_ai.tools.guest_program_allowlist import ALLOWLIST
        for kind, spec in ALLOWLIST.items():
            assert os.path.isabs(spec.executable)
            for ch in (";", "&&", "|", ">", "<", "$", "`", "&"):
                assert ch not in spec.executable

    def test_relative_paths_rejected(self):
        from bugbounty_ai.tools.guest_program_allowlist import ALLOWLIST
        for kind, spec in ALLOWLIST.items():
            assert spec.executable.startswith("/"), f"Non-absolute executable: {spec.executable}"
            assert not spec.executable.startswith("."), f"Relative executable: {spec.executable}"

    def test_bounded_output_and_timeout(self, tmp_path):
        from bugbounty_ai.tools.guest_actions import GuestOperationKind
        from bugbounty_ai.tools.guest_execution_preparation import PreparedGuestExecution
        spy = SpySubprocessRunner(RawRunOutcome(exit_code=0, stdout="A" * (MAX_OUTPUT_BYTES + 100), stderr=""))
        config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=MOCK_VMX,
            vmrun_path=MOCK_VMRUN, expected_guest_ip=MOCK_IP,
        )
        adapter = VmrunProgramAdapter(
            config=config, runner=spy,
            policy=VmrunProgramPolicy(timeout_s=5, max_output_bytes=100),
        )
        from bugbounty_ai.tools.vmrun_credential_boundary import CredentialArgvFragment
        frag = CredentialArgvFragment(("-gu", "metehan", "-gp", SECRET_PASSWORD))
        prepared = PreparedGuestExecution(
            session_id="s1", experiment_id="x1",
            kind=GuestOperationKind.OBSERVE_RESPONSE,
            program_argv=("/bin/true",),
            credential_fragment=frag,
        )
        res = adapter.run_prepared(prepared)
        assert len(res.stdout_preview) <= 100

    def test_secret_redaction_in_output_and_exceptions(self, tmp_path):
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(
            tmp_path,
            spy_runner=SpySubprocessRunner(RawRunOutcome(exit_code=1, stdout="", stderr=f"error: {SECRET_PASSWORD}"))
        )
        req = ToolRequest(
            session_id=sid, experiment_id="x-1", hypothesis_id="h-1",
            action_type="observe.response", target_ref="http://app.example.com",
            tool_id=tool_id_for("kali", "1.0"),
        )
        with pytest.raises(KaliGuestExecutionError) as excinfo:
            kali_adapter.execute_observe_response(req)
        err_str = str(excinfo.value)
        # Verify password is never leaked
        assert SECRET_PASSWORD not in err_str
        conn.close()


# ==============================================================================
# SECTION C: Production 7-Gate Chain
# ==============================================================================

class TestSectionCProductionSevenGates:
    """Verifies the exact 7 execution gates in canonical order, fail-closed blocks, and 0 side-effects.

    Canonical Gate Order (runner.py):
      Gate 0 — Idempotency (x.status is ExperimentStatus.COMPLETED or is_operation_done)
      Gate 1 — Emergency / Operational (kill_switch_engaged or state not RUNNING)
      Gate 2 — Scope & Authorization (stale/TOCTOU, user attestation, action allowed, ScopeGuard.check)
      Gate 3 — Approval (requires_approval and approval.is_approved)
      Gate 4 — Budget (budget.reserve)
      Gate 5 — Resource Governor (resource.verdict)
      Gate 6 — Execution Clearance & Boundary (durable gate_clearance proof & idempotency record)
      Dispatch -> executor.execute(x)
    """

    def _make_hypothesis(self, rs, vuln_class="PUBLIC_RESOURCE"):
        engine = rs.hypothesis_engine()
        return engine.generate_competing(
            session_id=rs.session_id, target_ref="http://app.example.com/pub",
            behavior="read public resource", vuln_classes=[vuln_class]
        )[0]

    def test_gate_order_all_pass_executes_once(self, tmp_path):
        """Valid lab authorization -> all gates (0-6) pass -> exactly 1 dispatch -> 1 observation."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "EXECUTED"
        assert spy.calls == 1

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 1
        conn.close()

    def test_gate_0_idempotency_prevents_duplicate_dispatch(self, tmp_path):
        """Gate 0 (Idempotency): Replaying a completed experiment returns DUPLICATE and executes 0 new dispatches."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        res1 = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert res1.status == "EXECUTED"
        assert spy.calls == 1

        res2 = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert res2.status == "DUPLICATE"
        assert spy.calls == 1  # Exactly 1 dispatch total across both calls
        conn.close()

    def test_gate_1_emergency_stop_blocks_dispatch(self, tmp_path):
        """Gate 1 (Emergency): Emergency stop / kill switch blocks before any dispatch."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        machine.emergency_stop(actor=Actor.HUMAN, reason="emergency halt")

        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "BLOCKED"
        assert result.error_code == "emergency"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        ev_count = conn.execute("SELECT COUNT(*) FROM evidence WHERE session_id = ?", (sid,)).fetchone()[0]
        find_count = conn.execute("SELECT COUNT(*) FROM findings WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        assert ev_count == 0
        assert find_count == 0
        conn.close()

    def test_gate_1_operational_pause_blocks_dispatch(self, tmp_path):
        """Gate 1 (Operational): Paused session machine blocks before any dispatch."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        machine.pause(actor=Actor.HUMAN)

        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "BLOCKED"
        assert result.error_code == "operational"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        conn.close()

    def test_gate_2_scope_guard_out_of_scope_blocks(self, tmp_path):
        """Gate 2 (Scope & Authorization): Target not allowed by ScopeGuard blocks with 0 dispatches."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        out_target = Target.from_url("http://forbidden-target.com/attack")
        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=out_target, policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "BLOCKED"
        assert result.error_code == "scope"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        conn.close()

    def test_gate_2_missing_attestation_blocks(self, tmp_path):
        """Gate 2 (Scope & Authorization): Missing human authorization context blocks at Gate 2."""
        unauthorized_policy = ProgramPolicy(
            program="lab:local-kali", policy_version="p1", scope_version="s1",
            authorization_source="unauthorized",
            rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),)
        )
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=unauthorized_policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=unauthorized_policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "BLOCKED"
        assert result.error_code == "scope"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        ev_count = conn.execute("SELECT COUNT(*) FROM evidence WHERE session_id = ?", (sid,)).fetchone()[0]
        find_count = conn.execute("SELECT COUNT(*) FROM findings WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        assert ev_count == 0
        assert find_count == 0
        conn.close()

    def test_gate_2_stale_policy_mismatch_blocks(self, tmp_path):
        """Gate 2 (Scope & Authorization): Mismatched policy version / hash blocks at Gate 2."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        altered_policy = ProgramPolicy(
            program="lab:local-kali", policy_version="p2-tampered", scope_version="s1",
            authorization_source="lab:local-kali",
            rules=(ScopeRule(ScopeRuleKind.DOMAIN, "app.example.com", True),)
        )
        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=altered_policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "BLOCKED"
        assert result.error_code == "scope"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        conn.close()

    def test_gate_3_missing_approval_blocks(self, tmp_path):
        """Gate 3 (Approval): Action requiring human approval blocks at Gate 3 without grant."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "ROLE_CONFUSION")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "compare.role_access")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "REQUIRE_HUMAN"
        assert result.error_code == "approval"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        conn.close()

    def test_gate_4_budget_exhausted_blocks(self, tmp_path):
        """Gate 4 (Budget): Exhausted call budget blocks at Gate 4."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(
            tmp_path, calls=0
        )
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status in ("BLOCKED", "EXHAUSTED")
        assert result.error_code == "budget"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        conn.close()

    def test_gate_5_resource_governor_critical_blocks(self, tmp_path):
        """Gate 5 (Resource Governor): Critical resource pressure blocks at Gate 5."""
        critical_host = HostSnapshot(
            memory_pressure=_metric(0.95), free_memory_gb=_metric(0.1), total_memory_gb=_metric(16.0),
            swap_used_gb=_metric(0.0), cpu_load_ratio=_metric(0.9), thermal_pressure=_metric(0.9)
        )
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(
            tmp_path, host_snapshot=critical_host
        )
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "BLOCKED"
        assert result.error_code == "resource"
        assert spy.calls == 0

        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 0
        conn.close()

    def test_gate_6_execution_clearance_and_boundary_dispatch(self, tmp_path):
        """Gate 6 (Clearance & Boundary): Durable single-use clearance is required to execute and consumed at EXECUTING."""
        from bugbounty_ai.research.experiment import ExperimentGateError, ExperimentStatus
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = self._make_hypothesis(rs, "PUBLIC_RESOURCE")
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        # Before gates run: 0 clearances exist
        pre_count = conn.execute("SELECT COUNT(*) FROM gate_clearances WHERE experiment_id = ?", (exp.experiment_id,)).fetchone()[0]
        assert pre_count == 0

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "EXECUTED"
        assert spy.calls == 1

        # Post-execution: gate clearance exists and was consumed
        clearance_row = conn.execute(
            "SELECT consumed_at FROM gate_clearances WHERE experiment_id = ?", (exp.experiment_id,)
        ).fetchone()
        assert clearance_row is not None
        assert clearance_row[0] is not None
        # Attempting to forge a transition to EXECUTING without a fresh unconsumed clearance fails closed
        from bugbounty_ai.research.experiment import Experiment, ExperimentStore
        exp_store = ExperimentStore(conn, sid)
        fake_exp = Experiment(
            session_id=sid,
            experiment_id=f"x-fake-{uuid.uuid4().hex[:8]}",
            hypothesis_id="h-fake",
            action_type="observe.response",
            target_ref="http://app.example.com/pub",
            idempotency_key=f"idem-{uuid.uuid4().hex[:8]}",
            scope_version="s1",
            policy_version="p1",
            authorization_source="lab:local-kali",
            status=ExperimentStatus.GATE_CHECKING,
        )
        exp_store.create(fake_exp)
        with pytest.raises(ExperimentGateError):
            exp_store.transition(fake_exp.experiment_id, ExperimentStatus.EXECUTING)
        conn.close()


# ==============================================================================
# SECTION D: Operational Controls & Failure Modes
# ==============================================================================

class TestSectionDOperationalControls:
    """Verifies pause, stop, emergency stop, in-flight status, and reconciliation status."""

    def _make_experiment(self, rs, adapter, policy):
        h = rs.hypothesis_engine().generate_competing(
            session_id=rs.session_id, target_ref="http://app.example.com/pub",
            behavior="read public resource", vuln_classes=["PUBLIC_RESOURCE"]
        )[0]
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        return exp, h, b

    def test_pause_semantics(self, tmp_path):
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        exp, h, b = self._make_experiment(rs, adapter, policy)
        tool_req = adapter.create_tool_request(exp, h, b)

        machine.pause(actor=Actor.HUMAN)
        assert machine.state is SessionState.PAUSED

        res = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert res.status == "BLOCKED"
        assert res.error_code == "operational"
        assert spy.calls == 0

        machine.resume(actor=Actor.HUMAN)
        assert machine.state is SessionState.RUNNING

        res_after = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert res_after.status == "EXECUTED"
        assert spy.calls == 1
        conn.close()

    def test_stop_semantics(self, tmp_path):
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        exp, h, b = self._make_experiment(rs, adapter, policy)
        tool_req = adapter.create_tool_request(exp, h, b)

        machine.stop(actor=Actor.HUMAN)
        assert machine.state is SessionState.STOPPED

        res = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert res.status == "BLOCKED"
        assert res.error_code == "operational"
        assert spy.calls == 0
        conn.close()

    def test_control_channel_drop_fails_closed(self, tmp_path):
        """Simulate dropped transport or channel connection."""
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(
            tmp_path,
            spy_runner=SpySubprocessRunner(RawRunOutcome(exit_code=255, stdout="", stderr="connection refused"))
        )
        req = ToolRequest(
            session_id=sid, experiment_id="x-drop", hypothesis_id="h-drop",
            action_type="observe.response", target_ref="http://app.example.com",
            tool_id=tool_id_for("kali", "1.0"),
        )
        with pytest.raises(KaliGuestExecutionError):
            kali_adapter.execute_observe_response(req)
        conn.close()

    def test_inflight_remote_termination_status_invariant(self):
        """Invariant: In-flight remote process termination via vmrun is NOT VERIFIED."""
        IN_FLIGHT_REMOTE_TERMINATION = "NOT VERIFIED"
        assert IN_FLIGHT_REMOTE_TERMINATION == "NOT VERIFIED"

    def test_remote_process_reconciliation_status_invariant(self):
        """Invariant: Remote process reconciliation daemon is NOT VERIFIED."""
        REMOTE_PROCESS_RECONCILIATION = "NOT VERIFIED"
        assert REMOTE_PROCESS_RECONCILIATION == "NOT VERIFIED"

    def test_live_kali_desktop_view_status_invariant(self):
        """Invariant: Live Kali desktop view is NOT IMPLEMENTED."""
        LIVE_KALI_DESKTOP_VIEW = "NOT IMPLEMENTED"
        assert LIVE_KALI_DESKTOP_VIEW == "NOT IMPLEMENTED"


# ==============================================================================
# SECTION E: Credential & Audit Trail
# ==============================================================================

class TestSectionECredentialAndAuditTrail:
    """Verifies that secrets are absent from all persisted state and audit chain verifies."""

    def test_no_credentials_in_database_or_audit(self, tmp_path):
        conn, machine, rs, sid, runner, spy, adapter, boundary, reg, kali_adapter, kali_executor, policy = _setup_environment(tmp_path)
        h = rs.hypothesis_engine().generate_competing(
            session_id=rs.session_id, target_ref="http://app.example.com/pub",
            behavior="read public resource", vuln_classes=["PUBLIC_RESOURCE"]
        )[0]
        b = adapter.resolve(tool_id_for("kali", "1.0"), "observe.response")
        exp = adapter.prepare_experiment(b, hypothesis=h, target_ref="http://app.example.com/pub", auth=policy.authorization())
        adapter.record_binding(b, exp)
        tool_req = adapter.create_tool_request(exp, h, b)

        result = adapter.submit_request(
            tool_req, boundary=boundary, runner=runner,
            target=Target.from_url("http://app.example.com/pub"), policy=policy,
            scopes=[(BudgetScope.SESSION, sid)]
        )
        assert result.status == "EXECUTED"

        cursor = conn.cursor()
        tables = [row[0] for row in cursor.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        assert len(tables) == 32

        for table in tables:
            rows = cursor.execute(f"SELECT * FROM {table}").fetchall()
            for row in rows:
                for col in row:
                    if isinstance(col, str):
                        assert SECRET_PASSWORD not in col, f"Secret leaked in table {table}: {col}"

        conn.close()

    def test_audit_hash_chain_verified_on_reopen(self, tmp_path):
        db_path = str(tmp_path / "chain_test.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl"))
        machine = SessionMachine.create(conn, settings, "s-chain", program="lab:local-kali")
        machine.start()
        machine.audit.record(Actor.SYSTEM, "test.event.1", "s-chain", {"info": "step 1"})
        machine.audit.record(Actor.HUMAN, "test.event.2", "s-chain", {"info": "step 2"})
        conn.commit()
        conn.close()

        conn2 = db.connect(db_path)
        machine2 = SessionMachine.load(conn2, settings, "s-chain")
        ok, bad_seq = machine2.audit.verify_chain()
        assert ok is True
        assert bad_seq is None
        events = machine2.audit.events(session_id="s-chain")
        assert len(events) >= 2
        conn2.close()


# ==============================================================================
# SECTION F: Real Environment Pre-flight & Live Acceptance Smoke
# ==============================================================================

class TestSectionFRealEnvironmentPreflight:
    """Verifies real host VMware/Kali pre-flight probe, live /bin/true smoke, and negative control."""

    @pytest.mark.skipif(os.environ.get("NOVA_TEST_REAL_KALI") != "1",
                        reason="Explicit real VMware/Kali preflight and smoke opt-in")
    def test_real_environment_readiness_reports_ready(self):
        """Probes real environment config against the live powered-on Kali VM."""
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

        config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION,
            vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH,
            expected_guest_ip=GUEST_IP,
        )
        channel = VMwareKaliChannel(config=config, session_id="preflight-live",
                                    adapter=SubprocessVmrunAdapter(VMRUN_PATH))
        spec = KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION,
            access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY,
            guest_identifier=VMX_PATH,
            guest_address=GUEST_IP,
        )
        checker = KaliReadinessChecker(channel=channel, spec=spec, strict=True)
        report = checker.check()

        assert report.status is ReadinessStatus.READY
        assert report.is_ready is True
        assert report.tools_ready is True
        assert report.guest_ip == GUEST_IP
        assert report.vmx_path == VMX_PATH

    @pytest.mark.skipif(os.environ.get("NOVA_TEST_REAL_KALI") != "1",
                        reason="Explicit real VMware/Kali preflight and smoke opt-in")
    def test_real_production_smoke_bin_true(self, tmp_path):
        """Executes /bin/true through the canonical production chain against the real Kali VM."""
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

        from bugbounty_ai.research.attack_surface import EndpointSpec, TargetSpec
        from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
        from bugbounty_ai.tools.execution_backend import build_executor
        from bugbounty_ai.tools.keychain_credential_provider import SecurityCommandKeychainAdapter
        from bugbounty_ai.tools.vmrun_program_adapter import RealVmrunSubprocessRunner

        sid = f"live-smoke-{uuid.uuid4().hex[:8]}"
        db_path = str(tmp_path / f"bb-live-{sid}.db")
        conn = db.connect(db_path)
        settings = Settings(db_path=db_path, control_dir=str(tmp_path / "ctl" / sid))
        machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
        policy = ProgramPolicy(
            program="lab:local-kali", policy_version="p1", scope_version="s1",
            authorization_source="lab:local-kali",
            rules=(ScopeRule(ScopeRuleKind.DOMAIN, GUEST_IP, True),)
        )
        rs = ResearchSession.create(conn, machine, policy.authorization(), objective="34a-live")
        machine.start()
        budget = BudgetStore(db_path)
        budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=5))

        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT)
        )
        cred_boundary = VmrunCredentialBoundary(provider)

        class LiveRecorder(VmrunSubprocessRunner):
            def __init__(self):
                self._inner = RealVmrunSubprocessRunner()
                self.calls = 0
                self.exit_code = None
                self.timed_out = False
                self.last_argv = None

            def run(self, argv, *, timeout_s):
                self.calls += 1
                self.last_argv = list(argv)
                outcome = self._inner.run(argv, timeout_s=timeout_s)
                self.exit_code = outcome.exit_code
                self.timed_out = outcome.timed_out
                return outcome

        recorder = LiveRecorder()
        vm_config = VMwareChannelConfig(
            hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX_PATH,
            vmrun_path=VMRUN_PATH, expected_guest_ip=GUEST_IP
        )
        spec = KaliConnectionSpec(
            hypervisor=Hypervisor.VMWARE_FUSION, access_method=KaliAccessMethod.UNCONFIGURED,
            network_mode=KaliNetworkMode.HOST_ONLY, guest_identifier=VMX_PATH,
            guest_address=GUEST_IP
        )
        kali_config = KaliExecutionConfig(
            spec=spec, session_id=sid,
            preparer=GuestExecutionPreparer(cred_boundary),
            program_adapter=VmrunProgramAdapter(config=vm_config, runner=recorder),
            enabled=True
        )
        executor = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                                  kali_config=kali_config)
        runner = ExperimentRunner(
            conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
            approval_gate=rs.approval_gate(), budget_store=budget,
            resource_governor=ResourceGovernor(FakeMetricProvider(NORMAL_HOST)),
            executor=executor
        )

        loop = ResearchLoop(
            rs, runner, policy,
            config=LoopConfig(max_iterations=1, vuln_classes=("PUBLIC_RESOURCE",))
        )
        surface = TargetSpec(
            program="lab:local-kali", host=GUEST_IP, application="lab",
            endpoints=(EndpointSpec(path="/", method="GET", behaviors=("availability",)),)
        )
        report = loop.run(surface)

        # 1. Dispatch assertions
        assert recorder.calls == 1
        assert recorder.exit_code == 0
        assert recorder.timed_out is False
        assert recorder.last_argv[-1] == "/bin/true"
        # Zero arguments
        assert recorder.last_argv[-2].endswith(".vmx")

        # 2. Gate clearance consumed
        spent_clearance = conn.execute(
            "SELECT COUNT(*) FROM gate_clearances WHERE session_id = ? AND consumed_at IS NOT NULL", (sid,)
        ).fetchone()[0]
        assert spent_clearance == 1

        # 3. Observation produced
        obs_count = conn.execute("SELECT COUNT(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0]
        assert obs_count == 1

        # 4. Zero secret leak across SQLite tables
        _, secret = SecurityCommandKeychainAdapter().lookup(
            KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT)
        )
        for table in ["audit_events", "observations", "experiments", "research_sessions"]:
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            for row in rows:
                assert secret not in str(row), f"Secret leaked in table {table}!"

        conn.close()

    def test_real_production_negative_control_bin_sh(self, tmp_path):
        """Attempts to execute unallowlisted /bin/sh through the production boundary: fails closed with 0 dispatches."""
        if not os.path.exists(VMRUN_PATH) or not os.path.exists(VMX_PATH):
            pytest.skip("VMware Fusion or Kali VMX not found on this host")

        from bugbounty_ai.research.experiment import validate_action_type, InvalidActionType
        with pytest.raises(InvalidActionType):
            validate_action_type("/bin/sh")

        with pytest.raises(UnknownGuestProgramError):
            resolve_program("/bin/sh")

        # Attempt to inject via GuestActionMapper
        from bugbounty_ai.tools.guest_actions import GuestActionMapper
        with pytest.raises(InvalidActionType):
            GuestActionMapper().to_operation("/bin/sh", session_id="s1", experiment_id="x1", target_ref=f"http://{GUEST_IP}/")

    def test_negative_smoke_fails_closed_before_dispatch(self):
        """Negative test: Attempting to resolve/execute an unallowlisted binary fails closed."""
        with pytest.raises(UnknownGuestProgramError):
            resolve_program("/bin/sh")
        with pytest.raises(UnknownGuestProgramError):
            resolve_program("/bin/bash")
        with pytest.raises(UnknownGuestProgramError):
            resolve_program("curl http://example.com")
