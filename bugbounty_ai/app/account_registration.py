"""Project-bound private account imports. Import is not identity verification.

No credential crosses the UI bridge. The existing private-file contract is
copied into the private control area only after source validation. A durable
registration event prevents deletion from falling back to a legacy account.
"""
import json
from dataclasses import replace
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

from .account_contract import digest, load_contract, read_contract
from ..core.actors import Actor
from ..persistence.audit import AuditLog


def _binding(project_id):
    if not isinstance(project_id, str) or not project_id or len(project_id) > 128:
        raise ValueError('An existing project is required')
    return digest({'project_id': project_id})


def _registered(conn, project_id):
    return conn.execute("SELECT 1 FROM audit_events WHERE action='account.profile_registered' "
        "AND json_extract(details,'$.project_binding')=? LIMIT 1", (_binding(project_id),)).fetchone() is not None


def load_project_contract(conn, control_dir, source_url, project_id):
    if project_id and _registered(conn, project_id):
        # Missing/revoked/wrong-source registration remains closed. It never
        # silently uses the old profile-wide file or another project's account.
        contract = read_contract(Path(control_dir) / ('accounts-' + _binding(project_id) + '.json'), source_url)
        return replace(contract, project_id=project_id) if contract else None
    return load_contract(control_dir, source_url)


def register(conn, control_dir, project_id, candidate, private_file):
    if not conn.execute('SELECT 1 FROM chat_projects WHERE project_id=?', (project_id,)).fetchone():
        raise ValueError('An existing project is required')
    if not isinstance(private_file, str) or len(private_file) > 4096 or not Path(private_file).is_absolute():
        raise ValueError('Select an absolute path to your private account file; never paste its contents')
    try:
        contract = read_contract(private_file, candidate.source_url)
        if contract is None or contract.public.get('environment') != 'KALI':
            raise ValueError('Unsupported account environment')
        contract.validate_source(candidate)
    except (ValueError, OSError, TypeError, KeyError):
        # Do not echo the path, malformed document, or provider exception.
        raise ValueError('Private account file must be owned, mode 0600, v2 or v3/KALI and bound to this reviewed source') from None
    root = Path(control_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = root / ('accounts-' + _binding(project_id) + '.json')
    fd, temporary = tempfile.mkstemp(prefix='.account-import-', dir=root)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({'contract': contract.public, 'credentials': contract.credentials}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        # Persist fail-closed binding before publishing secret material. A crash
        # here yields an unavailable registration, never legacy fallback.
        AuditLog(conn).record(Actor.HUMAN, 'account.profile_registered', None, {
            'project_binding': _binding(project_id), 'contract_sha256': contract.sha256,
            'authentication': 'BEARER', 'verification': 'PENDING_LIVE_IDENTITY'})
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return safe_status(contract)


def safe_status(contract):
    origin = urlsplit(contract.public['identity_url'])
    return {'authentication': 'BEARER', 'accounts': ['Sahip hesabı', 'İkinci test hesabı'],
        'origin': f'{origin.scheme}://{origin.netloc}', 'status': 'PENDING_LIVE_IDENTITY',
        'evidence_mode': 'RESPONSE_RELATION_V3' if contract.public.get('version') == 3 else 'OPERATOR_DIGEST_V2',
        'notice': ('Kimlik ve kayıt hashleri önceden verilmez. Onaylı alan eşlemeleri gerçek kimlik, sahiplik ve özel erişim yanıtlarıyla doğrulanacaktır. ' if contract.public.get('version') == 3 else '') + 'İçe aktarma kimlik doğrulaması değildir. Oturumlar onaylı araştırmada ayrı gerçek yanıtlarla doğrulanır. Süre/geçerlilik henüz doğrulanmadı.'}
