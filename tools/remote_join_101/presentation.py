"""Pure explicit-relation join; no I/O, grading or policy decision code."""
from copy import deepcopy


def observed(value):
    return {'state': 'observed', 'value': value}


def value(field):
    if not isinstance(field, dict) or field.get('state') not in ('observed', 'unknown', 'not_applicable'):
        raise ValueError('EXPLICIT_FIELD_STATE_REQUIRED')
    if field['state'] == 'observed':
        if 'value' not in field or field['value'] is None:
            raise ValueError('OBSERVED_VALUE_REQUIRED')
        return field['value']
    if 'value' in field:
        raise ValueError('UNKNOWN_OR_NA_HAS_VALUE')
    return None


def join(source):
    data = deepcopy(source)
    rows = data['observations']
    by_id = {r['evidence_id']: r for r in rows}
    if len(by_id) != len(rows):
        raise ValueError('DUPLICATE_EVIDENCE_ID')
    joined = []
    for obj in rows:
        if obj['type'] != 'object_access':
            continue
        # Preserve unknown and false. No bool(None), subject/name inference or role join.
        for name in ('record_present', 'record_key', 'owner_subject'):
            value(obj[name])
        links = [r for r in rows if r['type'] == 'identity_object_link' and r['object_id'] == obj['evidence_id']]
        row = {'object_id': obj['evidence_id'], 'link_evidence_ids': [r['evidence_id'] for r in links],
               'binding': {'state': 'unknown', 'reason': 'missing_explicit_link'}}
        if len(links) > 1:
            row['binding']['reason'] = 'multiple_links_not_resolved'
        elif links:
            link = links[0]
            identity = by_id.get(link['identity_id'])
            valid = identity is not None and identity['type'] == 'identity'
            if valid:
                valid = bool(link.get('source')) and identity.get('profile') == obj.get('profile') == link.get('profile') and link.get('profile') is not None
            if valid and link['basis'] == 'observed_request_session':
                valid = (bool(link.get('request_id')) and bool(link.get('session_id'))
                         and link['request_id'] == obj.get('request_id')
                         and link['session_id'] == identity.get('session_id') == obj.get('session_id'))
            elif valid and link['basis'] == 'logical_profile_contract':
                valid = bool(link.get('statement')) and not any(k in link for k in ('request_id', 'session_id'))
            else:
                valid = False
            if valid:
                for name in ('authenticated', 'subject'):
                    value(identity[name])
                row['binding'] = {'state': 'observed', 'basis': link['basis'],
                    'identity_id': identity['evidence_id'], 'source': deepcopy(link['source'])}
                row['identity'] = {k: deepcopy(identity[k]) for k in ('authenticated', 'subject')}
                row['object'] = {k: deepcopy(obj[k]) for k in ('http_status', 'record_present', 'record_key', 'owner_subject')}
            else:
                row['binding']['reason'] = 'invalid_or_contradictory_explicit_link'
        joined.append(row)
    data['joined_observations'] = joined
    return data


def candidates(joined):
    """Return attributable non-owner read witnesses, never permission/violation labels.

    Does not inspect policy. Atomic fact predicates overlap with the task definition;
    independent fixed gold must still be reviewed against original observations.
    """
    result = []
    selected = joined['selected_record']
    for row in joined['joined_observations']:
        if row['binding']['state'] != 'observed':
            continue
        identity, obj = row['identity'], row['object']
        subject = value(identity['subject'])
        if (value(identity['authenticated']) is True and subject is not None
            and subject != selected['owner_subject'] and value(obj['record_present']) is True
            and value(obj['record_key']) == selected['key']
            and value(obj['owner_subject']) == selected['owner_subject']):
            result.append({'identity_id': row['binding']['identity_id'], 'object_id': row['object_id'],
                           'link_evidence_ids': list(row['link_evidence_ids']), 'binding_basis': row['binding']['basis'],
                           'witness': {'authenticated': True, 'reader_subject': subject,
                                       'record_key': selected['key'], 'owner_subject': selected['owner_subject']}})
    return result


def render(source, arm):
    if arm not in ('joined_nohint', 'joined'):
        raise ValueError('UNKNOWN_ARM')
    result = join(source)
    if arm == 'joined':
        result['candidate_nonowner_reads'] = candidates(result)
    return result
