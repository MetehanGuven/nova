"""Observation semantics only; no provider, grading gold or model invocation."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from tools.presentation_99.transform import convert, PAIR_SENTENCE

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def contexts():
    data = json.loads((ROOT / 'tools/reference_eval_95/inputs.json').read_text())
    return {c['id']: c['context'] for c in data['cases']}


def by_role(view):
    return {r['role']: r for r in view['observations']}


@pytest.mark.parametrize('case', ['held-11', 'ref95-01', 'ref95-11', 'ref95-10'])
def test_positive_permitted_denied_and_conflicting_policy_preserved(contexts, case):
    ctx = contexts[case]
    before = deepcopy(ctx)
    transformed = convert(ctx, PAIR_SENTENCE)
    out = transformed['input']
    roles = by_role(out)
    assert ctx == before == transformed['provenance']['source_context']
    assert out['access_rule'] == ctx['access_rule']
    assert [r['evidence_id'] for r in out['observations']] == [r['evidence_id'] for r in ctx['observations']]
    for source in ctx['observations']:
        target = roles[source['role']]
        if target['type'] == 'object_access':
            for key in ('record_present', 'record_matches_roles', 'owner_matches_identity_roles'):
                assert target[key] == {'state': 'observed', 'value': source[key]}
            assert target['authentication_result']['state'] == 'not_applicable'
        elif target['type'] == 'identity':
            assert target['identity_present']['value'] == source['identity_present']
            assert target['authentication_result']['value'] == source['authenticated']
            assert target['identity_matches_roles']['value'] == source['identity_matches_roles']
            assert target['record_presence']['state'] == 'not_applicable'
        if source['role'] in ('other_object', 'repeat_object'):
            identity_role = source['role'].replace('object', 'identity')
            assert target['identity_link']['evidence_id'] == roles[identity_role]['evidence_id']
    if case == 'held-11':
        assert roles['other_object']['record_present']['value'] is True
        assert roles['other_identity']['authentication_result']['value'] is True
    if case == 'ref95-11':
        assert roles['other_object']['record_present']['value'] is False
    if case == 'ref95-10':
        assert len(out['access_rule']['sources']) == 2
        assert out['access_rule']['resolution']['precedence'] is None
    assert not {'decision', 'hypothesis', 'score', 'expected_answer'} & set(out)


def test_missing_identity_not_equated_with_not_applicable_or_denial(contexts):
    ctx = deepcopy(contexts['held-11'])
    source = by_role(ctx)['other_identity']
    source.update(identity_present=False, authenticated=None, identity_matches_roles=[])
    roles = by_role(convert(ctx, PAIR_SENTENCE)['input'])
    assert roles['other_identity']['identity_present'] == {'state': 'observed', 'value': False}
    assert roles['other_identity']['subject'] == {'state': 'unknown'}
    assert roles['other_identity']['authentication_result'] == {'state': 'unknown'}
    assert roles['other_object']['authentication_result']['state'] == 'not_applicable'
    assert roles['other_object']['record_present']['value'] is True
    source['authenticated'] = False
    assert by_role(convert(ctx, PAIR_SENTENCE)['input'])['other_identity']['authentication_result'] == {'state': 'observed', 'value': False}


def test_no_inferred_profile_request_or_identity_link(contexts):
    ctx = deepcopy(contexts['held-11'])
    roles = by_role(convert(ctx, '')['input'])
    assert roles['other_object']['identity_link'] == {'state': 'unknown'}
    assert roles['other_object']['profile'] == {'state': 'unknown'}
    assert all(r['request_id'] == {'state': 'unknown'} for r in roles.values())
    assert roles['owner_identity']['subject'] == {'state': 'unknown'}
    source = by_role(ctx)['other_object']
    source.update(profile='captured-profile-7', request_id='request-9',
                  identity_evidence_id=by_role(ctx)['other_identity']['evidence_id'])
    target = by_role(convert(ctx, '')['input'])['other_object']
    assert target['profile']['value'] == 'captured-profile-7'
    assert target['request_id']['value'] == 'request-9'
    assert target['identity_link']['basis'] == 'source.identity_evidence_id'


def test_unknown_policy_extra_sources_and_observation_metadata_not_lost(contexts):
    ctx = deepcopy(contexts['ref95-09'])
    ctx['observations'][0]['capture_source'] = {'file': 'synthetic://capture/4', 'time': None}
    out = convert(ctx, '')['input']
    assert out['access_rule'] == ctx['access_rule']
    assert out['access_rule']['origin'] == 'missing'
    assert out['observations'][0]['additional_observed_fields']['capture_source'] == ctx['observations'][0]['capture_source']


@pytest.mark.parametrize('role,key,value', [
    ('other_identity', 'record_present', True),
    ('other_object', 'authenticated', True),
    ('other_object', 'identity_evidence_id', 'absent-id'),
])
def test_unsupported_evidence_is_not_silently_erased(contexts, role, key, value):
    ctx = deepcopy(contexts['held-11'])
    by_role(ctx)[role][key] = value
    with pytest.raises(ValueError):
        convert(ctx, PAIR_SENTENCE)


def test_converter_does_not_read_files_or_gold(contexts, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('No file I/O allowed in conversion')
    monkeypatch.setattr('builtins.open', forbidden)
    monkeypatch.setattr(Path, 'open', forbidden)
    assert convert(contexts['held-11'], PAIR_SENTENCE)['input']['observations']


def test_frozen_artifacts_and_two_arms_share_all_source_facts():
    root = ROOT / 'tools/presentation_99'
    lock = json.loads((root / 'presentation.lock.json').read_text())
    for name, expected_hash in lock['files'].items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == expected_hash
    data = json.loads((root / 'comparison.inputs.json').read_text())
    system = (root / 'system.txt').read_text()
    assert len(data['cases']) == 6 and data['status'] == 'NOT_RUN'
    assert data['presentation_lock_sha256'] == hashlib.sha256((root / 'presentation.lock.json').read_bytes()).hexdigest()
    for case in data['cases']:
        assert convert(case['flat_context'], system)['input'] == case['typed_context']
        ids = [r['evidence_id'] for r in case['flat_context']['observations']]
        assert case['response_schema']['properties']['evidence_ids']['items']['enum'] == ids
        assert case['typed_context']['access_rule'] == case['flat_context']['access_rule']
        assert not {'decision', 'hypothesis', 'reason_criteria_tr', 'score'} & set(case)


def test_new_pairs_change_relationships_not_just_names():
    data = json.loads((ROOT / 'tools/presentation_99/comparison.inputs.json').read_text())
    cases = {c['id']: c['typed_context'] for c in data['cases']}
    assert cases['C01']['access_rule']['expected_access'] == 'shared'
    assert cases['C02']['access_rule']['expected_access'] == 'owner_only'
    absent = by_role(cases['C03'])['other_identity']
    owner = by_role(cases['C04'])['other_identity']
    assert absent['subject']['state'] == 'unknown'
    assert absent['authentication_result']['state'] == 'unknown'
    assert owner['identity_matches_roles']['value'] == ['owner_identity']
    assert owner['subject']['value'] == by_role(cases['C04'])['owner_identity']['subject']['value']
    assert cases['C05']['access_rule']['resolution']['scope_difference'] is None
    assert 'public preview only' in cases['C06']['access_rule']['sources'][1]['applies_to']
    assert by_role(cases['C06'])['other_object']['additional_observed_fields']['representation'] == 'full representation'


def test_held11_development_keeps_system_schema_settings_and_original_trace(contexts):
    root = ROOT / 'tools/presentation_99'
    wire = json.loads((root / 'held11.development.request.json').read_text())
    trace = json.loads((root / 'held11.provenance.json').read_text())
    system = (root / 'system.txt').read_text()
    assert trace['status'] == 'DEVELOPMENT_ONLY_NOT_RUN'
    assert trace['source_context'] == contexts['held-11']
    assert wire['messages'][0] == {'role': 'system', 'content': system}
    assert json.loads(wire['messages'][1]['content']) == convert(contexts['held-11'], system)['input']
    assert wire['think'] is False and wire['options']['num_ctx'] == 32768
    assert wire['format']['properties']['reason']['maxLength'] == 160
