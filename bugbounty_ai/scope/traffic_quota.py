"""Conservative source-origin quota across persisted policies and sessions.

Source origins are deliberately broader than program URLs; approved target
origin intersections also join quotas. Changing path, query, project, account
or session cannot reset usage. This is not a universal identity resolver for
program aliases hosted on unrelated origins. No automatic replenishment.
The existing permit ledger is the durable counter; caller owns the transaction.
"""
import hashlib
import json
from urllib.parse import urlsplit

from .request_constraints import validate_limits


def quota_identity(source_url):
    url = urlsplit(source_url)
    if url.scheme not in ('http', 'https') or not url.hostname or url.username or url.password:
        raise ValueError('Invalid quota source identity')
    host = url.hostname.lower().rstrip('.')
    port = url.port or (443 if url.scheme == 'https' else 80)
    origin = f'{url.scheme}://{host}:{port}'
    return {'version': 1, 'scope': 'source_origin',
            'key': hashlib.sha256(origin.encode()).hexdigest()}


def shared_snapshot(conn, policy, experiment_id=None):
    metadata = policy.metadata or {}
    constraints = metadata.get('execution_constraints') or {}
    binding = constraints.get('traffic_quota')
    if binding is None:
        if metadata.get('account_environment') != 'KALI' or not metadata.get('source_url'):
            return None
        # Conservatively tighten older approved Kali policies too. This never
        # grants authority; it prevents an old session bypassing newer limits.
        binding = quota_identity(metadata['source_url'])
    if binding != quota_identity(metadata.get('source_url', '')):
        raise ValueError('Quota source binding mismatch')
    limits = constraints.get('http')
    if limits is not None:
        validate_limits(limits)
        limits = dict(limits)
    sessions = set()
    def identities(source, rules, *, historical=False):
        try:
            keys = {'source:' + quota_identity(source)['key']}
        except ValueError:
            if not historical:
                raise
            # Manual/legacy unrelated policies need not have an HTTP source.
            # Their approved target origins still participate when they overlap.
            keys = set()
        for rule in rules:
            if rule['kind'] == 'URL_PREFIX' and rule['in_scope']:
                keys.add('target:' + quota_identity(rule['value'])['key'])
        return keys
    current_rules = [{'kind':r.kind.value, 'value':r.value, 'in_scope':r.in_scope}
                     for r in getattr(policy, 'rules', ())]
    connected = identities(metadata['source_url'], current_rules)
    pending = []
    # Both source and approved target origins bind identity. A new source URL
    # serving the same approved target cannot create a fresh quota namespace.
    # Transitive overlaps conservatively merge; they never enlarge authority.
    for row in conn.execute('SELECT program,policy_version,raw_policy FROM program_policies'):
        raw = json.loads(row[2])
        prior = raw.get('metadata') or {}
        keys = identities(prior.get('source_url', ''), raw.get('rules', []), historical=True)
        pending.append((row, prior, keys))
    matched = []
    while True:
        added = [item for item in pending if item[2] & connected]
        if not added:
            break
        for item in added:
            pending.remove(item)
            matched.append(item)
            connected.update(item[2])
    for row, prior, _ in matched:
        prior_limits = (prior.get('execution_constraints') or {}).get('http')
        if prior_limits is not None:
            validate_limits(prior_limits)
            if limits is None:
                limits = dict(prior_limits)
            else:
                limits = {'methods': [m for m in limits['methods'] if m in prior_limits['methods']],
                    'min_interval_ms': max(limits['min_interval_ms'], prior_limits['min_interval_ms']),
                    'max_concurrent': min(limits['max_concurrent'], prior_limits['max_concurrent']),
                    'max_requests': min(limits['max_requests'], prior_limits['max_requests'])}
        sessions.update(r[0] for r in conn.execute(
            'SELECT session_id FROM research_sessions WHERE program=? AND policy_version=?', (row[0], row[1])))
    rows = []
    for sid in sessions:
        rows.extend(conn.execute("SELECT consumed_at,result_state FROM network_send_permits WHERE session_id=? AND state='CONSUMED' AND (? IS NULL OR experiment_id!=?)",
                                 (sid, experiment_id, experiment_id)).fetchall())
    return limits, rows
