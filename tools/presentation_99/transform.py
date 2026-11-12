"""Evaluation-only, pure observation presentation. No I/O, grading or execution."""
from copy import deepcopy
import hashlib
import json

PAIR_SENTENCE = ('other_identity/other_object and repeat_identity/repeat_object '
                 'are paired observations from their respective profiles.')
IDENTITY = {'owner_identity', 'other_identity', 'repeat_identity'}
OBJECT = {'owner_object', 'other_object', 'repeat_object',
          'anonymous_object', 'public_control'}
PAIRED = {'other_object': 'other_identity', 'repeat_object': 'repeat_identity'}
COMMON = {'evidence_id', 'role', 'profile', 'request_id', 'identity_evidence_id',
          'subject', 'http_status', 'identity_present', 'record_present',
          'authenticated', 'private_record', 'identity_matches_roles',
          'record_matches_roles', 'owner_matches_identity_roles',
          'truncated', 'final_url_matches'}
LEGEND = {
    'observed': 'value is copied from the supplied observation, including false or an empty list.',
    'unknown': 'The source provides no value; this is not false or denial.',
    'not_applicable': 'This field does not measure that fact on this response type.',
    'subject': 'A named subject is shown only if supplied; equality relations remain evidence even without a name.',
    'profile_link': 'Contract pairing identifies a logical profile, not an independently captured request/session ID or authenticated subject.',
    'relations': 'Original role references are retained. Empty equality lists keep the original system semantics; they do not establish permission.',
    'policy': 'access_rule.expected_access is the supplied policy assertion, not an expected model answer. No policy is inferred from response flags.',
}


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def field(row, name):
    if name not in row or row[name] is None:
        return {'state': 'unknown'}
    return {'state': 'observed', 'value': deepcopy(row[name])}


def na(reason):
    return {'state': 'not_applicable', 'reason': reason}


def convert(context, system):
    """Return model input and separate lossless provenance; never read gold/files.

    Unsupported mixed response types fail rather than silently erase evidence.
    No relation is derived from matching account/profile names.
    """
    original = deepcopy(context)
    rows = context['observations']
    ids = [r['evidence_id'] for r in rows]
    roles = [r['role'] for r in rows]
    if len(set(ids)) != len(ids) or len(set(roles)) != len(roles):
        raise ValueError('Ambiguous observation IDs/roles')
    by_role = {r['role']: r for r in rows}
    by_id = {r['evidence_id']: r for r in rows}
    typed = []
    for row in rows:
        role = row['role']
        if role not in IDENTITY | OBJECT | {'access_rule'}:
            raise ValueError('Unsupported observation role')
        out = {k: row[k] for k in ('evidence_id', 'role')}
        out['response'] = {k: field(row, k) for k in
                           ('http_status', 'truncated', 'final_url_matches')}
        out['profile'] = field(row, 'profile')
        out['request_id'] = field(row, 'request_id')
        out['additional_observed_fields'] = {
            k: deepcopy(v) for k, v in row.items() if k not in COMMON}
        if role in IDENTITY:
            if (row.get('record_present') not in (None, False)
                    or row.get('private_record') not in (None, False)
                    or row.get('record_matches_roles') or row.get('owner_matches_identity_roles')):
                raise ValueError('Mixed identity/object response requires explicit split')
            out['type'] = 'identity'
            out['subject'] = field(row, 'subject')
            out['identity_present'] = field(row, 'identity_present')
            out['authentication_result'] = field(row, 'authenticated')
            out['identity_matches_roles'] = field(row, 'identity_matches_roles')
            out['record_presence'] = na('Identity response does not test object retrieval.')
        elif role in OBJECT:
            if (row.get('identity_present') not in (None, False)
                    or row.get('authenticated') not in (None, False)
                    or row.get('identity_matches_roles') or row.get('subject') is not None):
                raise ValueError('Embedded identity evidence requires explicit split')
            out['type'] = 'object_access'
            out['authentication_result'] = na('No identity assertion on this object response; consult linked identity evidence, if available.')
            out['record_present'] = field(row, 'record_present')
            out['record_matches_roles'] = field(row, 'record_matches_roles')
            out['owner_matches_identity_roles'] = field(row, 'owner_matches_identity_roles')
            out['application_private_flag'] = field(row, 'private_record')
        else:
            if any(row.get(k) not in (None, False, []) for k in
                   ('identity_present', 'authenticated', 'record_present', 'private_record',
                    'identity_matches_roles', 'record_matches_roles', 'owner_matches_identity_roles')):
                raise ValueError('Mixed policy/response evidence requires explicit split')
            out['type'] = 'policy_observation'
            out['authentication_result'] = na('Policy observation, not identity verification.')
            out['record_presence'] = na('Policy observation, not object retrieval.')
        out['identity_link'] = {'state': 'unknown'}
        if role in OBJECT and row.get('identity_evidence_id') is not None:
            linked = by_id.get(row['identity_evidence_id'])
            if not linked or linked['role'] not in IDENTITY:
                raise ValueError('Invalid explicit identity link')
            out['identity_link'] = {'state': 'observed', 'evidence_id': linked['evidence_id'],
                                    'basis': 'source.identity_evidence_id'}
        elif role in PAIRED and PAIR_SENTENCE in system and PAIRED[role] in by_role:
            out['identity_link'] = {'state': 'observed',
                                    'evidence_id': by_role[PAIRED[role]]['evidence_id'],
                                    'basis': 'system_contract', 'source_quote': PAIR_SENTENCE}
        if PAIR_SENTENCE in system and role in {'other_identity', 'other_object',
                                                'repeat_identity', 'repeat_object'} and 'profile' not in row:
            out['profile'] = {'state': 'observed', 'value': role.split('_')[0] + ' profile',
                              'basis': 'logical profile from system contract', 'source_quote': PAIR_SENTENCE}
        typed.append(out)
    result = {k: deepcopy(v) for k, v in context.items() if k != 'observations'}
    result.update(presentation_version='typed-observations-99-v1',
                  presentation_legend=deepcopy(LEGEND), observations=typed)
    return {'input': result, 'provenance': {
        'source_context': original, 'source_context_sha256': sha(original),
        'system_sha256': hashlib.sha256(system.encode()).hexdigest(),
        'typed_input_sha256': sha(result),
        'purpose': 'Lossless offline trace only; do not send this provenance to the model.',
    }}
