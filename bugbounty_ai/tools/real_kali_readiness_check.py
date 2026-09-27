"""Manual REAL VMware/Kali readiness check (Phase 6.17) -- read-only, no execution.

Run by hand:

    python3 -m bugbounty_ai.tools.real_kali_readiness_check
    python3 -m bugbounty_ai.tools.real_kali_readiness_check --with-credential

It performs ONLY the existing read-only VMware queries (checkToolsState,
getGuestIPAddress) through the typed channel. It does NOT execute /bin/true, does
NOT call runProgramInGuest, opens no shell, runs no arbitrary command, and
modifies neither the host, the VM nor the guest.

The Keychain is NOT touched unless `--with-credential` is passed; that flag only
verifies that the credential boundary can produce a well-shaped fragment, and
prints no username and no secret. It still executes nothing in the guest.

Defines no test_* functions, so pytest never collects it.
"""
from __future__ import annotations

import sys

from .lab_environment import (  # noqa: E402
    GUEST_IP, KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE,
    VMRUN_PATH as VMRUN, VMX_PATH as VMX)


def _line(k: str, v: object) -> None:
    print(f"  {k:<24} {v}")


def run_check(with_credential: bool = False, check_burp: bool = False) -> int:
    from .kali_executor import (
        Hypervisor, KaliAccessMethod, KaliConnectionSpec, KaliNetworkMode)
    from .kali_readiness import (
        CredentialBoundaryStatus, KaliReadinessChecker, ReadinessStatus,
        verify_credential_boundary)
    from .vmware_kali_channel import (
        SubprocessVmrunAdapter, VMwareChannelConfig, VMwareKaliChannel)

    config = VMwareChannelConfig(hypervisor=Hypervisor.VMWARE_FUSION, vmx_path=VMX,
                                 vmrun_path=VMRUN, expected_guest_ip=GUEST_IP)
    spec = KaliConnectionSpec(hypervisor=Hypervisor.VMWARE_FUSION,
                              access_method=KaliAccessMethod.UNCONFIGURED,
                              network_mode=KaliNetworkMode.HOST_ONLY,
                              guest_identifier=VMX, guest_address=GUEST_IP)
    channel = VMwareKaliChannel(config=config, session_id="readiness",
                                adapter=SubprocessVmrunAdapter(VMRUN))

    print("== VMware/Kali readiness (read-only) ==")
    checker = KaliReadinessChecker(channel=channel, spec=spec, strict=True)
    report = checker.check()
    _line("status", report.status.value)
    _line("detail", report.detail)
    _line("tools_ready", report.tools_ready)
    _line("guest_ip", report.guest_ip)
    _line("expected_guest_ip", GUEST_IP)

    cred_ok = True
    supervisor_client = None
    burp_checker = None
    if with_credential:
        from .guest_credentials import GuestCredentialRequest  # noqa: F401
        from .keychain_credential_provider import (
            KeychainItemSpec, MacOSKeychainCredentialProvider,
            SecurityCommandKeychainAdapter)
        from .vmrun_credential_boundary import VmrunCredentialBoundary

        print("\n== Credential boundary ==")
        provider = MacOSKeychainCredentialProvider(
            adapter=SecurityCommandKeychainAdapter(),
            item=KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT))
        boundary = VmrunCredentialBoundary(provider)
        cred = verify_credential_boundary(boundary, session_id="readiness")
        _line("credential status", cred.status.value)
        _line("detail", cred.detail)
        _line("fragment shape ok", cred.fragment_len == 4)
        _line("username present", cred.username_present)
        _line("secret present", cred.secret_present)  # boolean only, never the value
        cred_ok = cred.status is CredentialBoundaryStatus.OK

        if check_burp and cred_ok:
            from .guest_supervisor_client import KaliGuestSupervisorClient
            from .kali_burp_readiness import KaliBurpReadinessChecker
            supervisor_client = KaliGuestSupervisorClient(vm_config=config, cred_boundary=boundary)
            burp_checker = KaliBurpReadinessChecker(
                kali_checker=checker, supervisor_client=supervisor_client
            )
    else:
        print("\n(Keychain not touched; pass --with-credential to verify it.)")

    from .capability_provider import CapabilityProvider
    caps = CapabilityProvider(checker, burp_checker=burp_checker).get_capabilities()

    print("\n== Step 34C/35A-R Integration & Capability Status ==")
    _line("Managed Browser", f"{caps.managed_browser.verification.value} ({caps.managed_browser.availability.value})")
    _line("In-Flight Remote Term", f"{caps.remote_termination.verification.value} ({caps.remote_termination.availability.value})")
    _line("Process Reconciliation", f"{caps.process_reconciliation.verification.value} ({caps.process_reconciliation.availability.value})")
    _line("Live Kali Desktop View", f"{caps.live_kali_desktop.verification.value} ({caps.live_kali_desktop.availability.value})")
    if caps.burp_kali_installation:
        _line("Kali Burp Install", f"{caps.burp_kali_installation.verification.value} ({caps.burp_kali_installation.availability.value})")
    if caps.burp_kali_contract:
        _line("Kali Burp Contract", f"{caps.burp_kali_contract.verification.value} ({caps.burp_kali_contract.availability.value})")
    if caps.burp_kali_mock_transport:
        _line("Kali Burp Mock", f"{caps.burp_kali_mock_transport.verification.value} ({caps.burp_kali_mock_transport.availability.value})")
    if caps.burp_kali_real_listener:
        _line("Kali Burp Listener", f"{caps.burp_kali_real_listener.verification.value} ({caps.burp_kali_real_listener.availability.value})")
    if caps.burp_kali_real_data_plane:
        _line("Kali Burp Data Plane", f"{caps.burp_kali_real_data_plane.verification.value} ({caps.burp_kali_real_data_plane.availability.value})")
    _line("Burp Real Integration", f"{caps.burp_real_integration.verification.value} ({caps.burp_real_integration.availability.value})")

    print()
    if report.status is ReadinessStatus.READY and cred_ok:
        _line("Real Kali Execution", f"{caps.real_kali_execution.verification.value} ({caps.real_kali_execution.availability.value})")
        print("READY FOR CONTROLLED KALI EXECUTION (Step 34C)")
        print("(Readiness only -- no guest program was executed.)")
        return 0
    _line("Real Kali Execution", f"{caps.real_kali_execution.verification.value} ({caps.real_kali_execution.availability.value})")
    print(f"NOT READY: {report.status.value}")
    return 1


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    with_credential = "--with-credential" in args or "--check-burp" in args
    check_burp = "--check-burp" in args
    try:
        return run_check(with_credential=with_credential, check_burp=check_burp)
    except Exception as exc:  # noqa: BLE001 - class only, never secrets
        print(f"READINESS CHECK FAILED ({type(exc).__name__})")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
