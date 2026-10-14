"""Operator-owned local account contract. Credentials remain in memory only.

The source must name the public contract digest; a document cannot supply
credentials or silently enable authenticated requests. The operator provisions
control/account-boundary.json (0600) before requesting the source in chat.
"""
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


from ..guest.account_evidence import digest, select_json, summarize_body, evidence_digest, assess


@dataclass(frozen=True)
class AccountContract:
    public: dict
    credentials: dict = field(repr=False, compare=False)
    project_id: str | None = field(default=None, repr=False, compare=False)

    input_revision: str | None = field(default=None, repr=False, compare=False)

    @property
    def sha256(self):
        return digest(self.public)

    def validate_source(self, candidate):
        rules = [r for r in candidate.testing_rules if r.category == 'account_boundary_contract']
        if candidate.source_url != self.public['source_url'] or len(rules) != 1 or rules[0].action_or_condition != self.sha256:
            raise ValueError('Account contract is not bound to the reviewed source')
        urls = {a.normalized_value for a in candidate.candidate_assets if a.in_scope and a.status.value == 'EXPLICIT'}
        if not {self.public[k] for k in ('identity_url', 'object_url', 'public_url')} <= urls:
            raise ValueError('Every account comparison URL must be explicit in the source')


def load_contract(control_dir, source_url):
    return read_contract(Path(control_dir) / 'account-boundary.json', source_url)


def read_contract(path, source_url):
    path = Path(path)
    if not path.exists():
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 16384:
            raise ValueError('Account contract must be an operator-owned private regular file')
        with os.fdopen(fd, 'r') as stream:
            fd = None
            content = stream.read(16385)
            if len(content) > 16384:
                raise ValueError('Account contract exceeds private input limit')
            raw = json.loads(content)
    finally:
        if fd is not None:
            os.close(fd)
    if not isinstance(raw, dict) or not isinstance(raw.get('contract'), dict):
        raise ValueError('Invalid account contract document')
    public = raw['contract']
    if public.get('source_url') != source_url:
        return None
    required = {'version', 'source_url', 'identity_url', 'object_url', 'public_url', 'identity_pointer',
                'record_pointer', 'owner_subject_sha256', 'other_subject_sha256', 'record_sha256', 'access'}
    if public.get('version') in (2, 3):
        required.add('environment')
        if public.get('environment') != 'KALI':
            raise ValueError('Version two requires explicit Kali environment')
    if public.get('version') == 3:
        required -= {'owner_subject_sha256', 'other_subject_sha256', 'record_sha256', 'access'}
        required |= {'authenticated_pointer', 'record_owner_pointer', 'record_private_pointer'}
    if (set(public) != required or public['version'] not in (1, 2, 3) or
            any(not isinstance(public[k], str) for k in required - {'version'}) or
            (public.get('version') != 3 and public['access'] not in ('owner_only', 'shared'))):
        raise ValueError('Unsupported account contract')
    urls = [urlsplit(public[k]) for k in ('identity_url', 'object_url', 'public_url')]
    if len({(p.scheme, p.hostname, p.port) for p in urls}) != 1 or any(
            p.scheme != 'http' or p.hostname != '127.0.0.1' or not p.port or p.port < 1024 or p.port == 8080 or
            p.username or p.password or p.query or p.fragment for p in urls):
        raise ValueError('Account comparison is restricted to one owned loopback origin')
    if len({public[k] for k in ('identity_url', 'object_url', 'public_url')}) != 3:
        raise ValueError('Account comparison requires three distinct URLs')
    pointer_keys = ['identity_pointer', 'record_pointer']
    if public['version'] == 3:
        pointer_keys += ['authenticated_pointer', 'record_owner_pointer', 'record_private_pointer']
    for key in pointer_keys:
        if not isinstance(public[key], str) or not re.fullmatch(r'(?:/[A-Za-z0-9_~-]+)*', public[key]):
            raise ValueError('Invalid JSON pointer')
    if public['version'] == 3:
        if any(not public[k] for k in pointer_keys) or len({public[k] for k in pointer_keys}) != len(pointer_keys):
            raise ValueError('Learned account fields require distinct non-root mappings')
        if any(not public[k].startswith(public['record_pointer'] + '/') for k in ('record_owner_pointer', 'record_private_pointer')):
            raise ValueError('Ownership and privacy fields must belong to the selected record')
    for key in (() if public['version'] == 3 else ('owner_subject_sha256', 'other_subject_sha256', 'record_sha256')):
        if not re.fullmatch('[0-9a-f]{64}', public[key]):
            raise ValueError('Invalid account proof digest')
    if public['version'] != 3 and public['owner_subject_sha256'] == public['other_subject_sha256']:
        raise ValueError('Two distinct account subjects are required')
    credentials = raw.get('credentials', {})
    if (not isinstance(credentials, dict) or set(credentials) != {'owner', 'other'} or any(
        not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', v) for v in credentials.values()) or
        len(set(credentials.values())) != 2):
        raise ValueError('Two distinct bounded test credentials are required')
    return AccountContract(public, credentials, input_revision=digest([info.st_ino, info.st_mtime_ns, info.st_size]))
