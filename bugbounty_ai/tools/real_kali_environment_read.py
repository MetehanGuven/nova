"""Manual REAL guest environment read (Phase 6.19I) -- exactly one guest read.

    python3 -m bugbounty_ai.tools.real_kali_environment_read

Read-only readiness pre-flight, then ONE call to the PRODUCTION boundary:

    GuestEnvironmentReader.read(GuestEnvironmentRead(variable=USER))
      -> MacOSKeychainCredentialProvider -> GuestCredential
      -> VmrunCredentialBoundary -> vmrun readVariable <vmx> guestEnv USER
      -> typed GuestEnvironmentValue

This harness never calls subprocess or vmrun directly and never extracts a
credential: the point is to exercise the production boundary itself. The value
that comes back is environment metadata and is NEVER printed -- only safe
metadata (presence, length, validation, binding) is reported.

Defines no test_* functions, so pytest never collects it.
"""
from __future__ import annotations

import uuid

from .lab_environment import GUEST_IP, VMRUN_PATH as VMRUN, VMX_PATH as VMX


def _line(k: str, v: object) -> None:
    print(f"{k}: {v}")


def run_environment_read() -> int:
    from ..config.settings import Settings
    from ..control.state_machine import SessionMachine
    from ..persistence import db
    from ..research.execution_semantics import ExecutionSemantics, classify_observation
    from ..research.session import ResearchSession
    from ..scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
    from .guest_environment_read import (
        GuestEnvironmentRead, GuestEnvironmentReader, GuestEnvironmentScope,
        GuestEnvironmentVariable)
    from .kali_executor import (
        Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliNetworkMode)
    from .kali_readiness import KaliReadinessChecker, ReadinessStatus
    from .keychain_credential_provider import (
        MacOSKeychainCredentialProvider, SecurityCommandKeychainAdapter)
    from .lab_environment import keychain_item
    from .vmrun_credential_boundary import VmrunCredentialBoundary
    from .vmrun_program_adapter import (
        RawRunOutcome, RealVmrunSubprocessRunner, VmrunSubprocessRunner)
    from .vmware_kali_channel import (
        SubprocessVmrunAdapter, VMwareChannelConfig, VMwareKaliChannel)

    print("REAL GUEST ENVIRONMENT READ")
    print("---------------------------")

    vm_config = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                                    vmrun_path=VMRUN, expected_guest_ip=GUEST_IP)
    spec = KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier=VMX, guest_address=GUEST_IP)

    # --- preflight: existing read-only readiness (credential-free) ---------
    channel = VMwareKaliChannel(config=vm_config, session_id="envread",
                                adapter=SubprocessVmrunAdapter(VMRUN))
    readiness = KaliReadinessChecker(channel=channel, spec=spec).check()
    _line("readiness", readiness.status.value)
    _line("tools_ready", readiness.tools_ready)
    _line("guest_ip_matches_expected", readiness.guest_ip == GUEST_IP)
    if readiness.status is not ReadinessStatus.READY:
        _line("detail", readiness.detail)
        print("result: NOT RUN (environment not ready)")
        return 3

    path = f"/tmp/nova-envread-{uuid.uuid4().hex[:8]}.db"
    conn = db.connect(path)
    sid = f"envread-{uuid.uuid4().hex[:8]}"
    settings = Settings(db_path=path, control_dir=f"/tmp/nova-envread-ctl-{sid}")
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-kali")
    policy = ProgramPolicy(program="lab:local-kali", policy_version="p1",
                           scope_version="s1", authorization_source="lab:local-kali",
                           rules=(ScopeRule(ScopeRuleKind.DOMAIN, GUEST_IP, True),))
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="6.19I")
    machine.start()
    emergency = machine.kill_switch_engaged()
    _line("emergency_stop_active", emergency)
    if emergency:
        conn.close()
        print("result: NOT RUN (emergency stop engaged)")
        return 3

    # --- single-shot guard around the production runner --------------------
    class OnceRunner(VmrunSubprocessRunner):
        """Counts invocations and refuses a second one. Stores no argv."""
        def __init__(self) -> None:
            self._inner = RealVmrunSubprocessRunner()
            self.calls = 0
            self.exit_code: int | None = None

        def run(self, argv, *, timeout_s) -> RawRunOutcome:
            if self.calls:
                raise RuntimeError("refusing a second guest-read invocation")
            self.calls += 1
            outcome = self._inner.run(argv, timeout_s=timeout_s)
            self.exit_code = outcome.exit_code
            return outcome

    runner = OnceRunner()
    reader = GuestEnvironmentReader(
        config=vm_config,
        credential_boundary=VmrunCredentialBoundary(
            MacOSKeychainCredentialProvider(
                adapter=SecurityCommandKeychainAdapter(), item=keychain_item())),
        runner=runner)

    operation = GuestEnvironmentRead(
        session_id=sid, experiment_id=f"envread-{uuid.uuid4().hex[:8]}",
        variable=GuestEnvironmentVariable.USER)
    _line("variable", operation.variable.value)
    _line("scope", operation.scope.value)
    _line("production_boundary", type(reader).__name__)

    value = None
    failure = None
    try:
        value = reader.read(operation)                     # ONE real guest read
    except Exception as exc:  # noqa: BLE001 - class + message only, never secrets
        failure = f"{type(exc).__name__}: {exc}"

    _line("guest_read_invocations", runner.calls)
    _line("exit_code", runner.exit_code)
    if value is not None:
        # The value itself is NEVER printed -- only safe metadata about it.
        _line("validation_success", True)
        _line("value_present", bool(value.value))
        _line("value_length", len(value.value))
        _line("session_binding_ok", value.session_id == operation.session_id)
        _line("experiment_binding_ok", value.experiment_id == operation.experiment_id)
        _line("variable_binding_ok", value.variable is operation.variable)
        _line("is_research_observation",
              classify_observation(value) is not ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION)
    else:
        _line("validation_success", False)
        _line("failure", failure)

    _line("research observations", len(rs.observations().all()))
    _line("evidence created", len(rs.evidence().all()))
    _line("findings created", len(rs.findings().all()))
    conn.close()

    ok = value is not None and runner.calls == 1 and runner.exit_code == 0
    print("result: " + ("SUCCESS" if ok else "FAILED"))
    return 0 if ok else 1


def main() -> int:
    try:
        return run_environment_read()
    except Exception as exc:  # noqa: BLE001 - class only, never secrets
        print(f"result: FAILED ({type(exc).__name__})")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
