"""Production bounded Kali-loopback observations; no fixture ownership dependency."""
import os
import re
from urllib.parse import urlsplit

from ..scope.rules_acquisition import RulesAcquisitionClient, SSRFGuard


def validate_local_target(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or not parsed.port or parsed.port < 1024 or parsed.port == 8080):
        raise ValueError("Only an explicit HTTP 127.0.0.1:port target in Kali is supported; 8080 is the proxy, not a target.")
    return url


def local_source_client(url):
    """Only the selected local document origin for bounded read-only rule pages."""
    validate_local_target(url)
    selected = urlsplit(url)
    class SelectedDocumentGuard(SSRFGuard):
        def validate_url(self, candidate):
            parsed = urlsplit(candidate)
            if (parsed.scheme, parsed.hostname, parsed.port) != (selected.scheme, selected.hostname, selected.port):
                return False, "Only linked documents on the selected local program origin are permitted."
            return super().validate_url(candidate)
    return RulesAcquisitionClient(SelectedDocumentGuard(allow_local_test=True))


def campaign_client(policy):
    from ..tools.terminal_task_runner import TerminalTaskRunner
    from ..tools.guest_supervisor_client import KaliGuestSupervisorClient
    root = (policy.metadata or {}).get("guest_job_root", "")
    if not re.fullmatch(r"/tmp/nova-campaign-[0-9a-f]{32}", root):
        raise ValueError("Persisted campaign job namespace unavailable; no fallback")
    base = TerminalTaskRunner._build_default_supervisor_client()
    return KaliGuestSupervisorClient(vm_config=base._vm_config, cred_boundary=base._cred_boundary,
        guest_root=root, authority_bind_host=os.environ.get("NOVA_AUTHORITY_BIND_HOST", "172.16.204.1"))
