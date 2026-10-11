"""Operator review and bounded discovery; live acceptance is explicit opt-in."""
import json
import os
import time
from types import SimpleNamespace
import pytest
from bugbounty_ai.guest.account_evidence import summarize_links


def test_discovery_summary_retains_only_source_listed_links():
    allowed=['http://127.0.0.1:32100/records/a','http://127.0.0.1:32100/shared']
    for body in ('<a href="/records/a">private record text</a><a href="/shared">shared</a><a href="http://outside.invalid/">outside</a>',
                 json.dumps({'links':[{'href':'/records/a'},{'url':'/shared'},{'href':'http://outside.invalid/'}],'private':'never export'})):
        result=json.loads(summarize_links(body,'http://127.0.0.1:32100/entry',allowed))
        assert result=={'schema':'discovery-links-v1','candidates':allowed,'unfollowed_count':1}
        assert 'private' not in json.dumps(result) and 'outside.invalid' not in json.dumps(result)


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1',reason='owned Kali discovery/research opt-in')
@pytest.mark.parametrize('shape,variant,expected',[('receipts','vulnerable','CONFIRMED'),('notebook','fixed','NO_FINDING')])
def test_real_discovery_then_separate_account_approval(tmp_path,shape,variant,expected):
    from tools.kali_account_acceptance import KaliAccountFixture
    from bugbounty_ai.app.desktop_backend import BackendConfig,build_server
    from bugbounty_ai.tests.test_local_program_flow_41 import history
    from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
    lab=KaliAccountFixture(tmp_path/'fixture',tmp_path/'control',variant,shape,discovery=True)
    server=None
    try:
        lab.start();config=BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control'))
        server=build_server(config);server.start()
        assert _http_call(server,'POST','/api/chat/archive',{'archive':history()})[0]==200
        private=json.loads((tmp_path/'control/account-boundary.json').read_text())
        public=private['contract']
        text=lab.program_url+' programını oku ve Kali Browser ile yerel hedefte araştırma yap'
        discovery_id=None
        results=[]
        for phase in ('discovery','research'):
            code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
            assert code==200 and p['status']=='PROPOSED',p.get('clarification_prompt')
            value=dict(phase=phase,max_requests=12,min_interval_ms=1000,duration_s=600,
                target=public['public_url' if phase=='discovery' else 'object_url'],ownership_confirmed=phase=='research')
            if discovery_id:value['discovery_task_id']=discovery_id
            if phase=='research':
                assert p['discovery_context']['task_id']==discovery_id
                bad={**value,'ownership_confirmed':False}
                assert _http_call(server,'POST','/api/task/operator-scope',{'proposal_id':p['proposal_id'],'conversation_id':'c-local','review':bad})[0]>=400
                assert lab.counts()['total']==1
            code,card=_http_call(server,'POST','/api/task/operator-scope',{'proposal_id':p['proposal_id'],'conversation_id':'c-local','review':value})
            assert code==200,card
            body=dict(task_text=text,proposal_id=p['proposal_id'],capability='program.research_campaign',viewing_mode='HEADLESS_RESEARCH_V1',approval_granted=True,conversation_id='c-local',message_id='m-plan')
            assert _http_call(server,'POST','/api/task/execute',body)[0]>=400
            body['proposal_id']=card['proposal_id']
            code,r=_http_call(server,'POST','/api/task/execute',body);assert code==200,r
            end=time.monotonic()+600
            while r['status']=='RUNNING' and time.monotonic()<end:
                time.sleep(1);r=_http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]
            count=lab.counts();results.append({'phase':phase,'status':r['status'],'counts':count,'assessment':r.get('outcome_assessment')})
            (tmp_path/'safe-discovery-result.json').write_text(json.dumps(results))
            assert r['status']=='COMPLETED',results
            assert count['cookie']==count['excluded']==0
            if phase=='discovery':
                discovery_id=r['task_id'];assert count['total']==1
                assert public['object_url'] in r['discovery']['candidates'] and len(r['discovery']['candidates'])==2
                assert r['discovery']['unfollowed_count']==1
                assert r['outcome_assessment']['verified_finding_count']==0
            else:
                assert count==dict(total=9,owner=2,other=4,anonymous=3,cookie=0,excluded=0)
                assert r['outcome_assessment']['machine_assessment']==expected
            assert not any(v in json.dumps(r) for v in private['credentials'].values())
            assert _http_call(server,'POST','/api/task/execute',body)[0]>=400
        server.stop();server=build_server(config);server.start()
        assert _http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]['report']==r['report']
        assert _http_call(server,'POST','/api/task/execute',body)[0]>=400
        assert lab.counts()==count
    finally:
        if server:server.stop()
        lab.stop()


def review_entry():
    from bugbounty_ai.tests.test_source_limits_77 import acquisition
    from bugbounty_ai.scope.rules_extractor import DeterministicRulesExtractor
    candidate=DeterministicRulesExtractor().extract(acquisition('\n'.join([
        'In scope','http://127.0.0.1:32100/entry','http://127.0.0.1:32100/object',
        'Allowed actions','Read-only HTTP observation is permitted.',
        'HTTP methods: GET','Minimum request interval: 100 ms','Maximum concurrent requests: 1','Total request budget: 12'])),'owned')
    return {'status':'PROPOSED','local_tool':'kali_browser','candidate_policy':candidate,'conversation_id':'conversation',
        'account_contract':SimpleNamespace(public={'public_url':'http://127.0.0.1:32100/entry','object_url':'http://127.0.0.1:32100/object'}),
        'proposal_view':{'proposal_id':'old','candidate_policy':{}},'state':'INTERPRETED'}


@pytest.mark.parametrize('change',[{'max_requests':13},{'min_interval_ms':0},{'duration_s':0},{'target':'http://127.0.0.1:32100/excluded'},{'phase':'unknown'},{'max_requests':True}])
def test_operator_cannot_relax_or_invent_permission(change):
    from bugbounty_ai.app.operator_review import review
    value=dict(phase='discovery',target='http://127.0.0.1:32100/entry',max_requests=12,min_interval_ms=1000,duration_s=600)
    with pytest.raises(ValueError):review(review_entry(),{**value,**change},None)


def test_operator_review_new_identity_and_no_promotion_of_unresolved_rules():
    from bugbounty_ai.app.operator_review import review
    entry=review_entry();value=dict(phase='discovery',target='http://127.0.0.1:32100/entry',max_requests=12,min_interval_ms=1000,duration_s=600)
    key,updated,view=review(entry,value,None)
    assert key!='old' and updated['operator_review']['phase']=='discovery'
    assert view['proposal_id']==key and 'program' not in updated['operator_review']
    entry['status']='CLARIFICATION_REQUIRED'
    with pytest.raises(ValueError):review(entry,value,None)


def test_source_without_numeric_limits_can_be_narrowed_by_operator():
    from dataclasses import replace
    from bugbounty_ai.app.operator_review import review
    from bugbounty_ai.scope.rules_compiler import compile_active_policy
    from bugbounty_ai.scope.rules_model import HumanApprovalRecord,UserAuthorizationAttestation
    from bugbounty_ai.core.actors import utc_now_iso
    entry=review_entry();c=entry['candidate_policy']
    entry['candidate_policy']=replace(c,testing_rules=tuple(r for r in c.testing_rules if r.category!='request_constraint'))
    key,updated,view=review(entry,dict(phase='discovery',target='http://127.0.0.1:32100/entry',max_requests=12,min_interval_ms=1000,duration_s=600),None)
    c=updated['candidate_policy'];now=utc_now_iso()
    p=compile_active_policy(c,HumanApprovalRecord('operator',now,c.policy_hash),user_attestation=UserAuthorizationAttestation(user_id='operator',program=c.program,policy_hash=c.policy_hash,attested_at=now,authorized_actions=('observe.response',),attestation_statement='Owned lab'),
        execution_constraints={'environment':'KALI','operator_review':updated['operator_review']})
    assert p.metadata['execution_constraints']['http']['max_requests']==12
    assert not any(r.category=='request_constraint' for r in c.testing_rules)


def test_discovery_history_preserves_candidates_but_not_execution_authority(tmp_path):
    from bugbounty_ai.persistence import db
    from bugbounty_ai.persistence.chat import ChatStore
    from bugbounty_ai.tests.test_chat_history_40 import archive
    conn=db.connect(str(tmp_path/'history.db'));store=ChatStore(conn)
    conn.execute("INSERT INTO sessions VALUES ('s-test','LIVE','STOPPED','now','now','kali:system','v1')");conn.commit()
    data=archive();message=data['conversations'][0]['taskState']['messages'][-1]
    discovery={'candidates':['http://127.0.0.1:32100/object'],'source_revision':'revision','unfollowed_count':1}
    message['proposal']['operator_review']={'phase':'discovery','max_requests':12}
    message['proposal']['discovery_context']={'task_id':'t-test',**discovery}
    message['result']['discovery']=discovery
    store.save(data)
    store.record_result('c-test','m-nova',message['result'])
    assert store.task_result('t-test')['discovery']==discovery
    restored=store.load()['conversations'][0]['taskState']['messages'][-1]
    assert restored['result']['discovery']==discovery
    assert restored['proposal']['operator_review']['phase']=='discovery'
    assert restored['proposal']['discovery_context']['task_id']=='t-test'
    assert not restored['proposalActionable'] and 'proposal_id' not in restored['proposal']
    conn.close()
