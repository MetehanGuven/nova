"""Shared host/guest account evidence; no I/O or independent finding algorithm."""
import hashlib, json, uuid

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


ROLE_ACCOUNT = {'owner_identity':'owner', 'owner_object':'owner', 'anonymous_object':None, 'public_control':None, 'other_identity':'other', 'other_object':'other', 'repeat_identity':'other', 'repeat_object':'other'}

def account_request_id(experiment_id, public, role, profile_id, credential):
    if role not in ROLE_ACCOUNT:
        raise ValueError('Unknown account role')
    binding = digest({'experiment':experiment_id, 'contract':digest(public), 'role':role,
                      'profile':profile_id, 'credential':digest(credential)})
    return str(uuid.uuid5(uuid.NAMESPACE_URL, 'nova-account:'+binding))


def summarize_links(body, entry_url, allowed_urls):
    """Only source-listed public URL candidates leave the guest, never body text.

    Links are observations, not authority; no fetching or relative ID guessing.
    Supports ordinary HTML anchors and explicit JSON link href/url fields.
    """
    from html.parser import HTMLParser
    from urllib.parse import urljoin
    links=[]
    class Anchors(HTMLParser):
        def handle_starttag(self,tag,attrs):
            if tag=='a':
                value=dict(attrs).get('href')
                if value:links.append(value)
    parser=Anchors();parser.feed(body[:2048])
    try:
        def walk(value,depth=0):
            if depth>5:return
            if isinstance(value,dict):
                for key,item in value.items():
                    if key in ('href','url') and isinstance(item,str):links.append(item)
                    elif isinstance(item,(dict,list)):walk(item,depth+1)
            elif isinstance(value,list):
                for item in value[:32]:walk(item,depth+1)
        walk(json.loads(body[:2048]))
    except (ValueError,TypeError):pass
    permitted=set(allowed_urls)
    normalized={urljoin(entry_url,link) for link in links[:32]}
    return json.dumps({'schema':'discovery-links-v1','candidates':sorted(normalized & permitted)[:8],
        'unfollowed_count':len(normalized-permitted)},sort_keys=True)
