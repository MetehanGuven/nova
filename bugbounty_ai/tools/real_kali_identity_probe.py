"""Manual REAL guest identity probe (Phase 6.19D) -- exactly one execution.

    python3 -m bugbounty_ai.tools.real_kali_identity_probe

Read-only readiness pre-flight, then ONE call to the existing controlled route:

    KaliControlledExecutor.observe_identity
      -> GuestIdentityOperation (typed, no parameters)
      -> static allowlist (/usr/bin/whoami, zero arguments)
      -> GuestExecutionPreparer -> VmrunCredentialBoundary (Keychain)
      -> VmrunProgramAdapter -> vmrun runProgramInGuest
      -> typed result adapter -> GuestIdentityObservation

No shell, no wrapper, no extra arguments, no retry, and vmrun is never invoked
directly from here. The recorder below keeps only the exit code, the invocation
count and a bounded REDACTED message -- never the credential-bearing argv.

Defines no test_* functions, so pytest never collects it.
"""
from __future__ import annotations

import uuid

from .lab_environment import GUEST_IP, VMRUN_PATH as VMRUN, VMX_PATH as VMX


def _line(k: str, v: object) -> None:
    print(f"{k}: {v}")


def run_probe() -> int:
    from ..config.settings import Settings
    from ..control.state_machine import SessionMachine
    from ..persistence import db
    from ..research.session import ResearchSession
    from ..scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
    from .guest_actions import GuestIdentityOperation
    from .guest_execution_preparation import GuestExecutionPreparer
    from .guest_program_allowlist import resolve_program
    from .guest_actions import GuestOperationKind
    from .kali_executor import (
        Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliControlledExecutor,
        KaliNetworkMode)
    from .kali_readiness import KaliReadinessChecker, ReadinessStatus
    from .keychain_credential_provider import (
        MacOSKeychainCredentialProvider, SecurityCommandKeychainAdapter)
    from .lab_environment import keychain_item
    from .vmrun_credential_boundary import VmrunCredentialBoundary
    from .vmrun_program_adapter import (
        RawRunOutcome, RealVmrunSubprocessRunner, VmrunProgramAdapter, VmrunSubprocessRunner)
    from .vmware_kali_channel import (
        SubprocessVmrunAdapter, VMwareChannelConfig, VMwareKaliChannel)

    print("REAL GUEST IDENTITY PROBE")
    print("-------------------------")

    vm_config = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                                    vmrun_path=VMRUN, expected_guest_ip=GUEST_IP)
    spec = KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier=VMX, guest_address=GUEST_IP)

    # --- 1) read-only readiness pre-flight --------------------------------
    channel = VMwareKaliChannel(config=vm_config, session_id="probe",
                                adapter=SubprocessVmrunAdapter(VMRUN))
    readiness = KaliReadinessChecker(channel=channel, spec=spec).check()
    _line("readiness", readiness.status.value)
    _line("tools_ready", readiness.tools_ready)
    _line("guest_ip", readiness.guest_ip)
    if readiness.status is not ReadinessStatus.READY:
        _line("detail", readiness.detail)
        print("result: NOT RUN (environment not ready)")
        return 3
    if readiness.guest_ip != GUEST_IP:
        print("result: NOT RUN (guest IP mismatch)")
        return 3

    # --- 2) session (real emergency-stop + session isolation) --------------
    path = f"/tmp/nova-probe-{uuid.uuid4().hex[:8]}.db"
    conn = db.connect(path)
    sid = f"probe-{uuid.uuid4().hex[:8]}"
    settings = Settings(db_path=path, control_dir=f"/tmp/nova-probe-ctl-{sid}")
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    policy = ProgramPolicy(program="lab:local-kali", policy_version="p1",
                           scope_version="s1", authorization_source="lab:local-kali",
                           rules=(ScopeRule(ScopeRuleKind.DOMAIN, GUEST_IP, True),))
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="6.19D")
    machine.start()
    _line("emergency_stop_active", machine.kill_switch_engaged())

    # --- 3) real backend, single-shot recorder -----------------------------
    class OnceRecorder(VmrunSubprocessRunner):
        """Exactly one invocation. Records the exit code and a bounded, redacted
        message only -- never the argv (which carries the credential)."""
        _SNIPPET = 300

        def __init__(self) -> None:
            self._inner = RealVmrunSubprocessRunner()
            self.calls = 0
            self.exit_code: int | None = None
            self.timed_out = False
            self.message = ""
            self.stdout_len = 0

        def run(self, argv, *, timeout_s) -> RawRunOutcome:
            from ..core.redaction import redact
            if self.calls:
                raise RuntimeError("refusing a second vmrun invocation")
            self.calls += 1
            outcome = self._inner.run(argv, timeout_s=timeout_s)
            self.exit_code = outcome.exit_code
            self.timed_out = outcome.timed_out
            self.stdout_len = len(outcome.stdout or "")
            raw = (outcome.stdout or "") + (outcome.stderr or "")
            self.message = redact({"m": raw.strip()[: self._SNIPPET]})["m"]
            return outcome

    recorder = OnceRecorder()
    provider = MacOSKeychainCredentialProvider(
        adapter=SecurityCommandKeychainAdapter(), item=keychain_item())
    executor = KaliControlledExecutor(
        spec=spec, session_id=sid, enabled=True,
        preparer=GuestExecutionPreparer(VmrunCredentialBoundary(provider)),
        program_adapter=VmrunProgramAdapter(config=vm_config, runner=recorder),
        machine=machine)

    spec_program = resolve_program(GuestOperationKind.OBSERVE_GUEST_IDENTITY)
    _line("executable", spec_program.executable)
    _line("arguments", [])
    _line("kali_execution_enabled", executor.real_execution_enabled)

    # --- 4) EXACTLY ONE execution, no retry --------------------------------
    operation = GuestIdentityOperation(session_id=sid, experiment_id=f"probe-{uuid.uuid4().hex[:8]}")
    observation = None
    failure = None
    try:
        observation = executor.observe_identity(operation)
    except Exception as exc:  # noqa: BLE001 - bounded, redacted reporting only
        failure = f"{type(exc).__name__}: {exc}"

    _line("vmrun invocations", recorder.calls)
    _line("exit_code", recorder.exit_code)
    _line("stdout_bytes_returned", recorder.stdout_len)
    if observation is not None:
        _line("username", observation.username)
        _line("observation kind", observation.kind.value)
    else:
        _line("failure", failure)
        if recorder.message:
            _line("vmrun message (redacted)", recorder.message)

    # --- 5) post-execution assertions --------------------------------------
    _line("research observations", len(rs.observations().all()))
    _line("evidence created", len(rs.evidence().all()))
    _line("findings created", len(rs.findings().all()))
    conn.close()

    ok = (observation is not None and observation.username
          and recorder.calls == 1 and recorder.exit_code == 0)
    print("result: " + ("SUCCESS" if ok else "FAILED"))
    return 0 if ok else 1


def main() -> int:
    try:
        return run_probe()
    except Exception as exc:  # noqa: BLE001 - class only, never secrets
        print(f"result: FAILED ({type(exc).__name__})")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
