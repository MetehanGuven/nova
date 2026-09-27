"""Manual real-Kali execution harness (Phase 6.18) -- NOT part of the test suite.

Run ONLY by hand, against a prepared local lab:

    python3 -m bugbounty_ai.tools.real_kali_smoke_test

It performs the Phase 6.17 read-only readiness pre-flight and, only if the result
is READY, drives exactly ONE iteration of the REAL production route:

    ResearchLoop -> Registry -> ToolAdapter -> ExecutionRequest
      -> ExecutionBoundary -> ExperimentRunner -> 7 gates
      -> KaliControlledExecutor -> GuestActionMapper -> GuestExecutionPreparer
      -> VmrunCredentialBoundary -> VmrunProgramAdapter
      -> vmrun runProgramInGuest -> Kali -> /bin/true

No shortcut and no second execution path: every authority component above is the
production one. The only guest program reachable is the statically allowlisted
/bin/true with zero arguments (a PUBLIC_RESOURCE hypothesis maps to
observe.response, which the allowlist binds to /bin/true).

The loop is bounded to a single iteration. Credentials come only from the real
macOS Keychain provider, are used strictly inside the credential boundary, and
never reach this harness: the exit-code recorder below captures the exit code and
nothing else -- never the credential-bearing argv.

This module defines NO test_* functions, so pytest never collects it.
"""
from __future__ import annotations

import os
import time
import uuid

# Single source of truth for this lab's identity (Phase 6.18B). The Keychain
# ACCOUNT is the guest username handed to vmrun as -gu, so they cannot drift.
from .lab_environment import (  # noqa: E402
    GUEST_IP, KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE, SAFE_PROGRAM,
    VMRUN_PATH as VMRUN, VMX_PATH as VMX)


def _line(k: str, v: object) -> None:
    print(f"{k}: {v}")


def check_host_prereqs() -> list[str]:
    """Read-only host filesystem checks. No subprocess, no guest, no credential."""
    missing = []
    if not os.path.exists(VMRUN):
        missing.append(f"vmrun not found at {VMRUN}")
    if not os.path.exists(VMX):
        missing.append(f"VMX not found at {VMX}")
    return missing


def run_smoke() -> int:
    """Readiness pre-flight, then one gated real execution of /bin/true."""
    from ..budget.limits import BudgetScope, LimitSet
    from ..budget.store import BudgetStore
    from ..config.settings import Settings
    from ..control.state_machine import SessionMachine
    from ..persistence import db
    from ..research.attack_surface import EndpointSpec, TargetSpec
    from ..research.loop import LoopConfig, ResearchLoop
    from ..research.runner import RunOutcome, ExperimentRunner
    from ..research.session import ResearchSession
    from ..resource.governor import ResourceGovernor
    from ..resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
    from ..scope.guard import ScopeGuard
    from ..scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
    from .execution_backend import ExecutionBackend, KaliExecutionConfig, build_executor
    from .guest_execution_preparation import GuestExecutionPreparer
    from .kali_executor import (
        Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliNetworkMode)
    from .kali_readiness import (
        CredentialBoundaryStatus, KaliReadinessChecker, ReadinessStatus,
        verify_credential_boundary)
    from .keychain_credential_provider import (
        KeychainItemSpec, MacOSKeychainCredentialProvider, SecurityCommandKeychainAdapter)
    from .vmrun_credential_boundary import VmrunCredentialBoundary
    from .vmrun_program_adapter import (
        RawRunOutcome, RealVmrunSubprocessRunner, VmrunProgramAdapter, VmrunSubprocessRunner)
    from .vmware_kali_channel import (
        SubprocessVmrunAdapter, VMwareChannelConfig, VMwareKaliChannel)

    print("REAL KALI EXECUTION")
    print("-------------------")

    missing = check_host_prereqs()
    if missing:
        for m in missing:
            print(f"blocker: {m}")
        print("result: NOT RUN (host prerequisites missing)")
        return 2

    # --- 1) Read-only readiness pre-flight (Phase 6.17) ----------------------
    vm_config = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                                    vmrun_path=VMRUN, expected_guest_ip=GUEST_IP)
    spec = KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier=VMX, guest_address=GUEST_IP)
    channel = VMwareKaliChannel(config=vm_config, session_id="smoke",
                                adapter=SubprocessVmrunAdapter(VMRUN))
    readiness = KaliReadinessChecker(channel=channel, spec=spec).check()
    _line("readiness", readiness.status.value)
    if readiness.status is not ReadinessStatus.READY:
        _line("detail", readiness.detail)
        print("result: NOT RUN (environment not ready)")
        return 3
    _line("guest_ip", readiness.guest_ip)

    # --- 2) Session + policy scoped to the lab guest -------------------------
    path = f"/tmp/nova-smoke-{uuid.uuid4().hex[:8]}.db"
    conn = db.connect(path)
    sid = f"smoke-{uuid.uuid4().hex[:8]}"
    settings = Settings(db_path=path, control_dir=f"/tmp/nova-smoke-ctl-{sid}")
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    # DOMAIN rule with the literal lab host: an exact host match needs no IP
    # resolution, so the scope verdict is decidable. (An IP rule would require
    # Target.ip, which the loop's Target.from_url does not set, and the guard
    # would correctly fail safe to REQUIRE_HUMAN.)
    policy = ProgramPolicy(program="lab:local-kali", policy_version="p1",
                           scope_version="s1", authorization_source="lab:local-kali",
                           rules=(ScopeRule(ScopeRuleKind.DOMAIN, GUEST_IP, True),))
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="6.18")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=5))

    # --- 3) Real Kali backend (explicit opt-in) ------------------------------
    provider = MacOSKeychainCredentialProvider(
        adapter=SecurityCommandKeychainAdapter(),
        item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT))
    boundary = VmrunCredentialBoundary(provider)

    class ExitCodeRecorder(VmrunSubprocessRunner):
        """Records the exit code, the timeout flag and a BOUNDED, REDACTED
        snippet of vmrun's own message (vmrun writes its errors to stdout).

        Never stores the argv, which carries the credential. The snippet goes
        through the project's redaction helper and is capped, so an operator can
        tell "auth failed" from "VM off" from "file not found" without any secret
        being retained."""
        _SNIPPET = 300

        def __init__(self) -> None:
            self._inner = RealVmrunSubprocessRunner()
            self.calls = 0
            self.exit_code: int | None = None
            self.timed_out = False
            self.message = ""

        def run(self, argv, *, timeout_s) -> RawRunOutcome:
            from ..core.redaction import redact
            self.calls += 1
            outcome = self._inner.run(argv, timeout_s=timeout_s)
            self.exit_code = outcome.exit_code
            self.timed_out = outcome.timed_out
            raw = (outcome.stdout or "") + (outcome.stderr or "")
            self.message = redact({"m": raw.strip()[: self._SNIPPET]})["m"]
            return outcome

    recorder = ExitCodeRecorder()
    kali_config = KaliExecutionConfig(
        spec=spec, session_id=sid,
        preparer=GuestExecutionPreparer(boundary),
        program_adapter=VmrunProgramAdapter(config=vm_config, runner=recorder),
        enabled=True)
    executor = build_executor(ExecutionBackend.KALI, conn=conn, session_id=sid,
                              kali_config=kali_config)

    def _m(v):
        return MetricValue.ok(v)
    snapshot = HostSnapshot(memory_pressure=_m(0.2), free_memory_gb=_m(6.0),
                            total_memory_gb=_m(16.0), swap_used_gb=_m(0.0),
                            cpu_load_ratio=_m(0.3), thermal_pressure=_m(0.1))
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(snapshot)),
        executor=executor)

    # --- 4) One iteration of the REAL loop route -----------------------------
    # PUBLIC_RESOURCE -> observe.response -> allowlisted /bin/true, zero args.
    loop = ResearchLoop(rs, runner, policy,
                        config=LoopConfig(max_iterations=1,
                                          vuln_classes=("PUBLIC_RESOURCE",)))
    surface = TargetSpec(program="lab:local-kali", host=GUEST_IP, application="lab",
                         endpoints=(EndpointSpec(path="/", method="GET",
                                                 behaviors=("availability",)),))
    _line("program", SAFE_PROGRAM)
    _line("arguments", [])
    started = time.monotonic()
    report = loop.run(surface)
    duration = time.monotonic() - started

    executed = [i for i in report.iterations
                if i.run_outcome == RunOutcome.EXECUTED.value]
    _line("loop stop_reason", report.stop_reason.value)
    _line("iterations", len(report.iterations))
    _line("vmrun invocations", recorder.calls)
    _line("exit_code", recorder.exit_code)
    _line("duration_s", f"{duration:.3f}")

    ok = bool(executed) and recorder.exit_code == 0 and not recorder.timed_out
    if not ok:
        for it in report.iterations:
            _line("gate_failed", it.gate_failed)
            _line("note", it.note)
        if recorder.message:
            _line("vmrun message (redacted)", recorder.message)
        if recorder.calls == 0:
            # Diagnose (post-hoc) whether the blocker was the Keychain item.
            cred = verify_credential_boundary(boundary, session_id=sid)
            if cred.status is not CredentialBoundaryStatus.OK:
                _line("credential status", cred.status.value)
                print(f"blocker: Keychain item missing -- provision service="
                      f"'{KEYCHAIN_SERVICE}' account='{KEYCHAIN_ACCOUNT}' yourself; "
                      f"Nova will not create it.")
    conn.close()
    print("result: " + ("SUCCESS" if ok else "FAILED"))
    return 0 if ok else 1


def main() -> int:
    try:
        return run_smoke()
    except Exception as exc:  # noqa: BLE001 - class only, never secrets
        print(f"result: FAILED ({type(exc).__name__})")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
