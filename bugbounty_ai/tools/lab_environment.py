"""Local lab environment identity (Phase 6.18B) -- constants only, no secrets.

The single source of truth for *this machine's* authorized local lab, so the
guest identity is never hardcoded in more than one place. It holds identifiers
only: paths, an IP, and the Keychain coordinates of the credential item.

There is deliberately NO password, token or secret here, and no code that reads
one. The secret itself lives only in the macOS Keychain and is resolved at call
time by MacOSKeychainCredentialProvider, scoped to a single consumer call.

Guest identity note: the credential provider returns `(item.account, secret)`,
so the Keychain ACCOUNT *is* the guest username handed to vmrun as `-gu`. Setting
GUEST_USERNAME therefore fixes both the Keychain lookup and the vmrun identity
together -- they cannot drift apart.
"""
from __future__ import annotations

from pathlib import Path

VMRUN_PATH = "/Applications/VMware Fusion.app/Contents/Library/vmrun"
VMX_PATH = str(Path.home() / "Virtual Machines.localized/Kali Linux.vmwarevm/Kali Linux.vmx")
# Updated to 172.16.204.134 per user verification of active VMware DHCP/NAT lease.
GUEST_IP = "172.16.204.134"

# The real Kali guest's login name (verified in-guest with `whoami`).
GUEST_USERNAME = "metehan"

# Keychain coordinates. The account MUST equal GUEST_USERNAME: the provider
# derives the vmrun `-gu` value from it.
KEYCHAIN_SERVICE = "nova-lab-kali"
KEYCHAIN_ACCOUNT = GUEST_USERNAME

# The only real guest program currently allowlisted (Phase 6.16).
SAFE_PROGRAM = "/bin/true"


def keychain_item():
    """The typed Keychain item spec for this lab. Imported lazily so this module
    stays a pure constants module."""
    from .keychain_credential_provider import KeychainItemSpec
    return KeychainItemSpec(service=KEYCHAIN_SERVICE, account=KEYCHAIN_ACCOUNT)
