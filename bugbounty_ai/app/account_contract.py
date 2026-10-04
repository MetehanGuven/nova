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


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def select_json(body, pointer):
    value = json.loads(body)
    if pointer:
        for part in pointer.split('/')[1:]:
            key = part.replace('~1', '/').replace('~0', '~')
            value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def summarize_body(body, public):
    """Only the two proof digests leave the ephemeral Browser boundary."""
    result = {"schema": "account-digests-v1", "identity_sha256": None, "record_sha256": None}
    for name, pointer in (("identity_sha256", public['identity_pointer']), ("record_sha256", public['record_pointer'])):
        try:
            result[name] = digest(select_json(body, pointer))
        except (ValueError, KeyError, TypeError, IndexError):
            pass
    return json.dumps(result, sort_keys=True)


def evidence_digest(body, key):
    value = json.loads(body)
    if value.get('schema') != 'account-digests-v1':
        raise ValueError('Unredacted account evidence is not accepted')
    return value[key]


@dataclass(frozen=True)
class AccountContract:
    public: dict
    credentials: dict = field(repr=False, compare=False)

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
    path = Path(control_dir) / 'account-boundary.json'
    if not path.exists():
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 16384:
            raise ValueError('Account contract must be an operator-owned private regular file')
        with os.fdopen(fd, 'r') as stream:
            fd = None
            raw = json.load(stream)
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
    if (set(public) != required or public['version'] != 1 or
            any(not isinstance(public[k], str) for k in required - {'version'}) or
            public['access'] not in ('owner_only', 'shared')):
        raise ValueError('Unsupported account contract')
    urls = [urlsplit(public[k]) for k in ('identity_url', 'object_url', 'public_url')]
    if len({(p.scheme, p.hostname, p.port) for p in urls}) != 1 or any(
            p.scheme != 'http' or p.hostname != '127.0.0.1' or not p.port or p.port < 1024 or p.port == 8080 or
            p.username or p.password or p.query or p.fragment for p in urls):
        raise ValueError('Account comparison is restricted to one owned loopback origin')
    if len({public[k] for k in ('identity_url', 'object_url', 'public_url')}) != 3:
        raise ValueError('Account comparison requires three distinct URLs')
    for key in ('identity_pointer', 'record_pointer'):
        if not isinstance(public[key], str) or not re.fullmatch(r'(?:/[A-Za-z0-9_~-]+)*', public[key]):
            raise ValueError('Invalid JSON pointer')
    for key in ('owner_subject_sha256', 'other_subject_sha256', 'record_sha256'):
        if not re.fullmatch('[0-9a-f]{64}', public[key]):
            raise ValueError('Invalid account proof digest')
    if public['owner_subject_sha256'] == public['other_subject_sha256']:
        raise ValueError('Two distinct account subjects are required')
    credentials = raw.get('credentials', {})
    if (not isinstance(credentials, dict) or set(credentials) != {'owner', 'other'} or any(
        not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', v) for v in credentials.values()) or
        len(set(credentials.values())) != 2):
        raise ValueError('Two distinct bounded test credentials are required')
    return AccountContract(public, credentials)


def assess(public, observations):
    """Pure evidence contract; no URL names, fixture markers or body phrases."""
    roles = ('owner_identity', 'owner_object', 'anonymous_object', 'public_control',
             'other_identity', 'other_object', 'repeat_identity', 'repeat_object')
    if set(observations) != set(roles):
        return 'INCONCLUSIVE', 'comparison_incomplete'
    expected_url = {r: public['identity_url' if 'identity' in r else 'public_url' if r == 'public_control' else 'object_url'] for r in roles}
    for role, item in observations.items():
        if item.truncated or item.final_url != expected_url[role] or item.source_url != expected_url[role]:
            return 'INCONCLUSIVE', 'redirect_or_incomplete_response'
    def matches(role, key, expected):
        try:
            return observations[role].status == 200 and evidence_digest(observations[role].body, key) == expected
        except (ValueError, KeyError, TypeError, IndexError):
            return False
    identities = all(matches(role, 'identity_sha256', public[key]) for role, key in (
        ('owner_identity', 'owner_subject_sha256'), ('other_identity', 'other_subject_sha256'),
        ('repeat_identity', 'other_subject_sha256')))
    if not identities:
        return 'INCONCLUSIVE', 'invalid_or_mixed_identity'
    if not matches('owner_object', 'record_sha256', public['record_sha256']):
        return 'INCONCLUSIVE', 'owner_record_not_proven'
    if public['access'] != 'owner_only':
        return 'INCONCLUSIVE', 'shared_resource_not_private'
    if observations['anonymous_object'].status not in (401, 403) or observations['public_control'].status != 200:
        return 'INCONCLUSIVE', 'anonymous_or_public_control_failed'
    for role in ('anonymous_object', 'public_control'):
        try:
            if evidence_digest(observations[role].body, 'record_sha256') == public['record_sha256']:
                return 'INCONCLUSIVE', 'record_public_or_denial_leaks_data'
        except (ValueError, KeyError, TypeError, IndexError):
            pass
    if all(matches(r, 'record_sha256', public['record_sha256']) for r in ('other_object', 'repeat_object')):
        return 'REPRODUCED', 'private_owner_record_read_by_distinct_authenticated_subject'
    if all(observations[r].status in (401, 403) for r in ('other_object', 'repeat_object')):
        # A denial code carrying the private object is not a negative control.
        for role in ('other_object', 'repeat_object'):
            try:
                if evidence_digest(observations[role].body, 'record_sha256') == public['record_sha256']:
                    return 'INCONCLUSIVE', 'denial_contains_private_record'
            except (ValueError, KeyError, TypeError, IndexError):
                pass
        return 'NO_FINDING', 'distinct_subject_repeatedly_denied'
    return 'INCONCLUSIVE', 'inconsistent_or_unproven_object_access'
