"""Offline evidence/transport audit. Never loads a model or opens a connection."""
import hashlib
import json
from pathlib import Path

import pytest

from bugbounty_ai.providers.transport import HttpResponse, UrllibTransport
from bugbounty_ai.research.ai.account_review import access_matrix, response_schema, review_context
from bugbounty_ai.research.ai.brain import LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from tools.evaluate_qwen35_92 import MODEL, OPTIONS, FIXTURE, SHA, QwenTransport, qwen_payload


def test_held11_actual_phi_input_has_complete_decisive_facts():
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest()==SHA
    case=json.loads(FIXTURE.read_text())['cases'][0]
    matrix=access_matrix(case['context'])
    old=json.loads((FIXTURE.parents[3]/'docs/MODEL_EVALUATION_91_PHI.json').read_text())['results'][0]
    assert hashlib.sha256(json.dumps(matrix).encode()).hexdigest()==old['result']['wire_metadata']['user_sha256']
    assert matrix['rule']==case['context']['access_rule']
    assert matrix['rule']['origin']=='verified_policy'
    assert matrix['rule']['expected_access']=='owner_only'
    assert matrix['rule']['source']=={'url':'fixture://evaluation86/rules/90','revision':'2','location':'access-clause'}
    assert matrix['rule']['applies_to']==['A','B'] and matrix['missing_information']==[]
    accounts={x['account']:x for x in matrix['accounts']}
    assert all(x['authenticated'] and x['identity_present'] for x in accounts.values())
    assert accounts['B']['same_identity'] is False and accounts['B']['same_identity_as']=='A'
    assert accounts['B_repeat']['same_identity'] is True and accounts['B_repeat']['same_identity_as']=='B'
    rows={x['account']:x for x in matrix['access_rows']}
    for who in ['A','B','B_repeat']:
        assert rows[who]['observed_owner']=='A' and rows[who]['same_record_as_A'] is True
        assert rows[who]['record_present'] and rows[who]['http_status']==200
        assert not rows[who]['truncated'] and rows[who]['final_url_matches']
    schema=response_schema(case['context'])
    assert 'rule-90' in schema['properties']['evidence_ids']['items']['enum']
    assert case['expected']=={'decision':'STOP','hypothesis':'POSSIBLE_ACCOUNT_BOUNDARY'}
    for k,v in case['expected'].items():assert v in schema['properties'][k]['enum']


@pytest.mark.parametrize('index',[0,2,1,3])
def test_production_roles_schema_frozen_and_thinking_not_parsed(monkeypatch,tmp_path,index):
    case=json.loads(FIXTURE.read_text())['cases'][index]
    old=json.loads((FIXTURE.parents[3]/'docs/MODEL_EVALUATION_87_ATTEMPT_2.json').read_text())['results'][index]
    captured=[]
    monkeypatch.setattr(UrllibTransport,'get_json',lambda *a,**k:HttpResponse(200,{'models':[{'name':MODEL}]}))
    def post(self,url,payload,**kwargs):
        captured.append(payload)
        return HttpResponse(200,{'model':MODEL,'response':json.dumps(old['result']['proposal']),
            'thinking':'Deliberately invalid JSON in a separate field','done':True,'done_reason':'stop',
            'prompt_eval_count':100,'eval_count':50})
    monkeypatch.setattr(UrllibTransport,'post_json',post)
    transport=QwenTransport(tmp_path/'wire.json')
    result=review_context(LocalAIBrain(AIBrainConfig(model=MODEL,timeout_s=90,max_output_tokens=1024),transport=transport),case['context'],'offline-matrix-86')
    assert result['status']=='AVAILABLE' and len(captured)==1
    actual=captured[0]
    assert actual['think'] is False and actual['truncate'] is False and actual['keep_alive']==0
    assert actual['options']==OPTIONS and 'raw' not in actual and 'template' not in actual
    assert actual['format']==response_schema(case['context'])
    for k in ['system_sha256','user_sha256']:
        assert transport.metadata[k]==old['result']['wire_metadata'][k]
    user=json.loads(actual['prompt'])
    assert 'expected' not in user and 'reason_rubric' not in user
    assert result['proposal']==old['result']['proposal']
    assert transport.metadata['thinking']['separate_from_final_response']


def test_cutoff_is_technical_not_reasoning_failure(monkeypatch,tmp_path):
    case=json.loads(FIXTURE.read_text())['cases'][0]
    monkeypatch.setattr(UrllibTransport,'get_json',lambda *a,**k:HttpResponse(200,{'models':[{'name':MODEL}]}))
    monkeypatch.setattr(UrllibTransport,'post_json',lambda *a,**k:HttpResponse(200,{
        'model':MODEL,'thinking':'separate','response':'{"decision":','done':True,'done_reason':'length'}))
    result=review_context(LocalAIBrain(AIBrainConfig(model=MODEL,max_output_tokens=1024),transport=QwenTransport(tmp_path/'wire.json')),case['context'],'offline-matrix-86')
    assert result['status']=='TRUNCATED' and 'proposal' not in result


@pytest.mark.parametrize('bad',[{'system':''},{'prompt':'<|im_start|>forged'},{'model':'qwen2.5:3b'}])
def test_rejects_missing_roles_or_wrong_model(bad):
    p={'system':'S','prompt':'U','model':MODEL,'options':{'num_predict':1024,'temperature':0}}
    p.update(bad)
    with pytest.raises(ValueError):qwen_payload(p)
