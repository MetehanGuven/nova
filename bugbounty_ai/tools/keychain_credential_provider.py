"""macOS Keychain guest credential provider (Phase 6.12).

A real GuestCredentialProvider that reads a guest credential from the macOS
Keychain and hands it to a scoped consumer -- and nothing else. It opens no
vmrun path, runs no guest program, and its mere existence does not enable
execution: it only resolves a secret when `use()` is explicitly called.

Separation (rule 16):

    KeychainItemSpec (typed, static, validated)
      -> KeychainLookupAdapter (OS-specific; the only thing that does I/O)
      -> MacOSKeychainCredentialProvider (uses the typed adapter only)
      -> GuestCredential handed to the scoped consumer, then dropped

Safety:

* Lookup identifiers are typed and strictly validated, so `service`/`account`
  can never become a `security` flag or shell syntax (option injection blocked).
* The real adapter runs `/usr/bin/security` with a FIXED absolute path, a FIXED
  subcommand and a FIXED argv structure, shell=False. No caller/model supplies a
  command, executable or argv.
* The secret never travels up as a return value, never enters repr/str/format,
  and is never cached, logged, written to env, a file, SQLite or a checkpoint.
  It lives only inside the consumer call, in a leak-resistant GuestCredential.
* Non-macOS / missing `security` -> fail closed. Item not found -> fail closed.
* Construction performs no lookup.
"""
from __future__ import annotations

import abc
import os
import re
import subprocess
import sys
from dataclasses import dataclass

from .guest_credentials import (
    CredentialError,
    CredentialUnavailableError,
    GuestCredential,
    GuestCredentialProvider,
    GuestCredentialRequest,
)

# Fixed, non-overridable executable. There is no parameter to supply another.
_SECURITY_PATH = "/usr/bin/security"
_DEFAULT_TIMEOUT_S = 5
_NOT_FOUND_RC = 44  # `security` exit code for a missing item

# Strict identifier allowlist: must start alphanumeric (blocks leading '-'
# option injection and empties), then a small safe set -- no whitespace, shell
# metacharacters, separators or control characters.
# \A/\Z so a trailing newline cannot slip into a `security` argv element.
_SAFE_IDENTIFIER = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:@-]*\Z")
_MAX_IDENTIFIER_LEN = 256


class KeychainError(CredentialError):
    """Base for Keychain provider failures."""


class KeychainItemSpecError(KeychainError):
    """The Keychain item identifiers did not validate."""


class KeychainCredentialNotFound(CredentialUnavailableError):
    """The Keychain has no matching item. Fail closed, like the null provider."""


class KeychainUnavailableError(CredentialUnavailableError):
    """Keychain lookup is not available here (non-macOS, or `security` missing).
    Fail closed."""


class KeychainLookupError(KeychainError):
    """The lookup command failed for a reason other than 'not found'. Its message
    never contains the command output, so no secret can leak through it."""


@dataclass(frozen=True)
class KeychainItemSpec:
    """Typed, static identity of the Keychain item to read. Validated so it can
    never be turned into a `security` flag or arbitrary argument."""
    service: str
    account: str

    def __post_init__(self) -> None:
        for name, value in (("service", self.service), ("account", self.account)):
            if not isinstance(value, str) or not value:
                raise KeychainItemSpecError(f"{name} is required and non-empty")
            if len(value) > _MAX_IDENTIFIER_LEN:
                raise KeychainItemSpecError(f"{name} exceeds the length limit")
            if not _SAFE_IDENTIFIER.match(value):
                raise KeychainItemSpecError(f"{name} contains disallowed characters")


class KeychainLookupAdapter(abc.ABC):
    """OS-specific lookup surface. One typed operation; no generic command."""

    @abc.abstractmethod
    def lookup(self, item: KeychainItemSpec) -> tuple[str, str]:
        """Return (username, secret) for the item, or raise a fail-closed error.
        Must never return, log or embed the secret anywhere but the return."""
        ...


class SecurityCommandKeychainAdapter(KeychainLookupAdapter):
    """Real macOS adapter using `/usr/bin/security`. Fixed argv, shell=False."""

    def __init__(self, *, timeout_s: int = _DEFAULT_TIMEOUT_S,
                 platform: str = sys.platform) -> None:
        self._timeout_s = int(timeout_s)
        self._platform = platform

    def lookup(self, item: KeychainItemSpec) -> tuple[str, str]:
        if not isinstance(item, KeychainItemSpec):
            raise KeychainItemSpecError("lookup requires a KeychainItemSpec")
        if self._platform != "darwin":
            raise KeychainUnavailableError(
                "Keychain lookup is only available on macOS")
        if not os.path.exists(_SECURITY_PATH):
            raise KeychainUnavailableError("the macOS security tool is not present")
        # FIXED structure. Only the validated service/account values vary, and
        # they are separate argv elements -- never concatenated into a string.
        argv = [_SECURITY_PATH, "find-generic-password",
                "-s", item.service, "-a", item.account, "-w"]
        try:
            proc = subprocess.run(  # shell=False (default); no shell syntax
                argv, capture_output=True, text=True,
                timeout=self._timeout_s, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            # Do not include exc detail; keep any output well away from logs.
            raise KeychainLookupError("Keychain lookup could not run") from None
        if proc.returncode == _NOT_FOUND_RC:
            raise KeychainCredentialNotFound("no matching Keychain item")
        if proc.returncode != 0:
            # Never echo stdout/stderr: they could carry sensitive material.
            raise KeychainLookupError(
                f"Keychain lookup failed (exit {proc.returncode})")
        secret = proc.stdout.rstrip("\n")
        if secret == "":
            raise KeychainCredentialNotFound("Keychain item has an empty secret")
        return (item.account, secret)


class MacOSKeychainCredentialProvider(GuestCredentialProvider):
    """GuestCredentialProvider backed by the macOS Keychain via a typed adapter.

    Construction performs no lookup and caches no secret. The credential is
    resolved only inside `use()`, handed to the consumer, and then dropped.
    """

    def __init__(self, *, adapter: KeychainLookupAdapter, item: KeychainItemSpec) -> None:
        if not isinstance(adapter, KeychainLookupAdapter):
            raise KeychainError("adapter must be a KeychainLookupAdapter")
        if not isinstance(item, KeychainItemSpec):
            raise KeychainItemSpecError("item must be a KeychainItemSpec")
        self._adapter = adapter
        self._item = item
        # Deliberately no secret/credential attribute exists to cache into.

    def use(self, request, consumer):
        if not isinstance(request, GuestCredentialRequest):
            raise CredentialError(
                f"use requires a GuestCredentialRequest; got {type(request).__name__}")
        if not callable(consumer):
            raise CredentialError("consumer must be callable")

        username, secret = self._adapter.lookup(self._item)
        credential = GuestCredential(username=username, secret=secret)
        # Drop the plaintext local reference immediately; the leak-resistant
        # GuestCredential now holds it only for the scoped consumer call.
        del secret
        try:
            return consumer(credential)
        finally:
            del credential  # no reference is kept on the provider


def default_macos_keychain_provider(*, service: str, account: str
                                    ) -> MacOSKeychainCredentialProvider:
    """Factory wiring the real `security`-backed adapter. Not used by tests."""
    return MacOSKeychainCredentialProvider(
        adapter=SecurityCommandKeychainAdapter(),
        item=KeychainItemSpec(service=service, account=account))
