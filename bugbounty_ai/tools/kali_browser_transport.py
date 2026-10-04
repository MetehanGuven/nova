"""Explicit Kali delivery primitive; not registered for account campaigns yet.

Reuse only supervisor/bootstrap/receipt lifecycle from the existing transport.
It never contacts Burp and never falls back to a host browser.
"""
from .burp_executor import KaliGuestBurpTransport
from ..guest.browser_client import validate_request


class KaliBrowserTransport(KaliGuestBurpTransport):
    def _guest_command(self, root, output):
        return 'nova-browser-client', ['--request', root + '.envelope.json', '--out', output,
                                       '--authority-config', root + '.authority.json']

    def _dispatch_leg(self, envelope):
        validate_request(envelope)
        if not self._supervisor_client or getattr(self._supervisor_client, '_local_supervisor', None):
            raise ValueError('Kali Browser requires real guest; host fallback forbidden')
        return self._execute_via_vmware(envelope)
