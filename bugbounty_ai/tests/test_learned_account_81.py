"""Learn expectations from redacted response evidence, never fixture DB/oracle."""
import json
from types import SimpleNamespace

import pytest
from bugbounty_ai.guest.account_evidence import summarize_body, assess, learned_identity_valid
from bugbounty_ai.app.account_contract import read_contract
from bugbounty_ai.tests.test_account_registration_80 import setup


def learned(public):
    public = dict(public, version=3, authenticated_pointer='/authenticated',
        record_owner_pointer='/record/owner', record_private_pointer='/record/private')
    for key in ('owner_subject_sha256', 'other_subject_sha256', 'record_sha256', 'access'):
        public.pop(key)
    return public


def evidence(public, *, case='vulnerable'):
    record = {'owner':'owned-subject-a', 'private':True, 'content':'synthetic test content'}
    if case=='shared':record['private']=False
    if case=='ownership':record['owner']='unrelated-subject'
    result={}
    for role in ('owner_identity','owner_object','anonymous_object','public_control',
                 'other_identity','other_object','repeat_identity','repeat_object'):
        status=200
        if 'identity' in role:
            subject='owned-subject-a' if role=='owner_identity' or case=='same' else 'owned-subject-b'
            if case=='changed' and role=='repeat_identity':subject='changed-subject'
            body={'subject':subject,'authenticated':True}
            if case=='expired' and role=='other_identity':body={'error':'expired'}
            key='identity_url'
        elif role=='public_control':body={'help':'public'};key='public_url'
        else:
            key='object_url';body={'record':record}
            if role=='anonymous_object' or case=='fixed' and role in ('other_object','repeat_object'):
                status=403;body={'error':'denied'}
            if case=='public' and role=='anonymous_object':status=200;body={'record':record}
            if case=='error200' and role in ('other_object','repeat_object'):body={'error':'no access'}
        result[role]=SimpleNamespace(status=status,source_url=public[key],final_url=public[key],
            truncated=False,body=summarize_body(json.dumps(body),public))
    return result


@pytest.mark.parametrize('case,expected', [('vulnerable','REPRODUCED'),('fixed','NO_FINDING'),
    ('shared','INCONCLUSIVE'),('ownership','INCONCLUSIVE'),('same','INCONCLUSIVE'),
    ('changed','INCONCLUSIVE'),('expired','INCONCLUSIVE'),('public','INCONCLUSIVE'),('error200','INCONCLUSIVE')])
def test_learned_contract_uses_actual_relation_and_independent_identity(tmp_path,case,expected):
    conn,path,raw,_=setup(tmp_path)
    try:
        public=learned(raw['contract']);raw['contract']=public;path.write_text(json.dumps(raw))
        contract=read_contract(path,public['source_url'])
        observations=evidence(contract.public,case=case)
        assert assess(contract.public,observations)[0]==expected
        assert not any(k in contract.public for k in ('record_sha256','owner_subject_sha256','other_subject_sha256'))
        serialized=json.dumps({k:v.body for k,v in observations.items()})
        assert 'owned-subject' not in serialized and 'synthetic test content' not in serialized
        if case in ('same','expired'):
            assert not learned_identity_valid('other_identity',observations['other_identity'],observations)
    finally:conn.close()


@pytest.mark.parametrize('field,value', [('record_owner_pointer','/outside'),('record_private_pointer','/record'),
    ('authenticated_pointer',''),('identity_pointer','/authenticated')])
def test_invalid_learning_mapping_rejected(tmp_path,field,value):
    conn,path,raw,_=setup(tmp_path)
    try:
        raw['contract']=learned(raw['contract']);raw['contract'][field]=value;path.write_text(json.dumps(raw))
        with pytest.raises(ValueError):read_contract(path,raw['contract']['source_url'])
    finally:conn.close()


@pytest.mark.skipif(__import__('os').environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1', reason='owned real Kali learning opt-in')
@pytest.mark.parametrize('variant,shape,expected', [('vulnerable','receipts','CONFIRMED'),
    ('fixed','notebook','NO_FINDING'),('shared','notebook','INCONCLUSIVE'),('approval','receipts','BLOCKED'),
    ('stop','receipts','BLOCKED'),('emergency','receipts','BLOCKED'),('source','receipts','BLOCKED')])
def test_real_kali_learned_account_api(tmp_path,monkeypatch,variant,shape,expected):
    from bugbounty_ai.tests.test_kali_account_75 import test_real_kali_account_api
    test_real_kali_account_api(tmp_path,monkeypatch,variant,shape,expected,learning=True)
