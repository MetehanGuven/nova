"""Shared durable limit tests: real local receiver; not full Gates/guest proof."""
import http.client
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace
import os
import pytest

from bugbounty_ai.scope.traffic_quota import quota_identity, shared_snapshot
from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard, NetworkRequestDenied
from bugbounty_ai.tests.test_network_wire_44 import CounterServer


def setup(path, origin, budget=2, interval=0):
    c=sqlite3.connect(path)
    c.executescript('''CREATE TABLE program_policies(program,policy_version,raw_policy);
    CREATE TABLE research_sessions(session_id,program,policy_version);
    CREATE TABLE network_send_permits(session_id,experiment_id,state,consumed_at,result_state);''')
    policies=[]
    for i in range(3):
        metadata={'source_url':origin+'/program?revision='+str(i),'account_environment':'KALI',
            'execution_constraints':{'traffic_quota':quota_identity(origin), 'http':dict(methods=['GET'],min_interval_ms=interval,max_concurrent=1,max_requests=budget)}}
        c.execute('INSERT INTO program_policies VALUES(?,?,?)',(f'program{i}',str(i),json.dumps({'metadata':metadata})))
        c.execute('INSERT INTO research_sessions VALUES(?,?,?)',(f'session{i}',f'program{i}',str(i)))
        policies.append(SimpleNamespace(metadata=metadata))
    c.commit();c.close()
    return policies


def send(path, policy, sid, target, *, terminal='RESPONSE_RECEIVED'):
    # Same BEGIN IMMEDIATE envelope as production consume; identity/gates are
    # deliberately not simulated as proof here. The local counter is real.
    c=sqlite3.connect(path,timeout=5)
    guard=object.__new__(NetworkRequestGuard);guard.session_id=sid
    try:
        c.execute('BEGIN IMMEDIATE')
        guard.validate_request_limits(c,policy,'GET',sid+'-experiment')
        c.execute("INSERT INTO network_send_permits VALUES(?,?,'CONSUMED',?,?)",(sid,sid+'-experiment',datetime.now(timezone.utc).isoformat(),terminal))
        c.commit()
        client=http.client.HTTPConnection(target.server.server_address[0],target.server.server_port)
        client.request('GET','/');client.getresponse().read();client.close()
        return 'sent'
    except NetworkRequestDenied as exc:
        c.rollback();return str(exc)
    finally:c.close()


def test_shared_total_survives_new_session_restart_and_relaxed_policy(tmp_path):
    target=CounterServer();path=tmp_path/'quota.db'
    try:
        p=setup(path,target.url.rstrip('/'),budget=2)
        assert send(path,p[0],'session0',target)=='sent'
        time.sleep(.52)  # Decision window remains 500ms, not expanded.
        assert send(path,p[1],'session1',target)=='sent'
        # Fresh connection/policy/session cannot reset consumption or raise an
        # earlier quota. Paths/query/project labels are not the identity.
        p[2].metadata['execution_constraints']['http']['max_requests']=100
        # Older approved policy also uses source identity; removing the added
        # binding does not turn a persisted session into a fresh quota.
        del p[2].metadata['execution_constraints']['traffic_quota']
        assert send(path,p[2],'session2',target)=='source_request_budget'
        assert len(target.hits)==2
    finally:target.close()


@pytest.mark.parametrize('scenario,expected',[('budget','source_request_budget'),('interval','source_request_interval'),('unknown','source_concurrency')])
def test_concurrent_campaigns_share_limits_and_receiver_times(tmp_path,scenario,expected):
    times=[]
    def receive(h):
        times.append(time.monotonic());h.send_response(200);h.end_headers()
    target=CounterServer(receive);path=tmp_path/'quota.db'
    p=setup(path,target.url.rstrip('/'),budget=1 if scenario=='budget' else 2,interval=1000 if scenario=='interval' else 0)
    barrier=threading.Barrier(2);results=[]
    def run(i):
        barrier.wait();results.append(send(path,p[i],f'session{i}',target,terminal='UNKNOWN' if scenario=='unknown' else 'RESPONSE_RECEIVED'))
    threads=[threading.Thread(target=run,args=(i,)) for i in range(2)]
    try:
        for t in threads:t.start()
        for t in threads:t.join(10)
        assert sorted(results)==sorted(['sent',expected])
        assert len(target.hits)==len(times)==1
        if scenario=='interval':
            time.sleep(1.55)
            assert send(path,p[2],'session2',target)=='sent'
            assert times[1]-times[0]>=1.0
        elif scenario=='unknown':
            time.sleep(.52)
            assert send(path,p[2],'session2',target)=='source_concurrency'
            assert len(target.hits)==1
    finally:target.close()


def test_quota_binding_not_caller_selected(tmp_path):
    p=setup(tmp_path/'q.db','http://127.0.0.1:32000')[0]
    p.metadata['execution_constraints']['traffic_quota']['key']='caller-selected'
    c=sqlite3.connect(tmp_path/'q.db')
    try:
        with pytest.raises(ValueError,match='binding'):shared_snapshot(c,p)
    finally:c.close()
    assert quota_identity('https://EXAMPLE.org/rules?a=1')==quota_identity('https://example.org:443/other#change')


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1',reason='owned Kali shared quota opt-in')
def test_real_kali_quota_new_campaign_after_restart(tmp_path):
    from tools.kali_account_acceptance import KaliAccountFixture
    from bugbounty_ai.app.desktop_backend import BackendConfig,build_server
    from bugbounty_ai.tests.test_local_program_flow_41 import history
    from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
    lab=KaliAccountFixture(tmp_path/'fixture',tmp_path/'control','fixed','notebook')
    server=None
    results=[]
    try:
        lab.start()
        config=BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control'))
        for iteration in range(2):
            server=build_server(config);server.start()
            if not iteration:assert _http_call(server,'POST','/api/chat/archive',{'archive':history()})[0]==200
            text=lab.program_url+' programını oku ve Kali Browser ile yerel hedefte araştırma yap'
            code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
            assert code==200 and p['status']=='PROPOSED',p.get('clarification_prompt')
            body={'task_text':text,'proposal_id':p['proposal_id'],'capability':'program.research_campaign','viewing_mode':'HEADLESS_RESEARCH_V1','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'}
            code,r=_http_call(server,'POST','/api/task/execute',body);assert code==200
            end=time.monotonic()+600
            while r['status']=='RUNNING' and time.monotonic()<end:
                time.sleep(1);r=_http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]
            counts=lab.counts();results.append({'status':r['status'],'counts':counts,'observations':r.get('outcome_assessment',{}).get('observation_count')})
            (tmp_path/'safe-quota-results.json').write_text(json.dumps(results))
            assert counts==dict(total=8,owner=2,other=4,anonymous=2,cookie=0,excluded=0)
            assert r['status']==('COMPLETED' if not iteration else 'FAILED')
            assert results[-1]['observations']==(8 if not iteration else 0)
            assert _http_call(server,'POST','/api/task/execute',body)[0] in (400,409)
            assert lab.counts()==counts
            server.stop();server=None
        with sqlite3.connect(config.db_path) as c:
            denies=[json.loads(row[0])['control'] for row in c.execute("SELECT details FROM audit_events WHERE action='network.guest_send_denied'")]
            assert denies==['source_request_budget']
    finally:
        if server:server.stop()
        lab.stop()


def test_new_source_origin_same_approved_target_does_not_reset(tmp_path):
    from bugbounty_ai.scope.program import ScopeRule,ScopeRuleKind
    path=tmp_path/'alias.db'
    policies=setup(path,'http://127.0.0.1:32001',budget=1)
    c=sqlite3.connect(path)
    c.execute('INSERT INTO program_policies VALUES(?,?,?)',('manual','v1',json.dumps({'metadata':{'source_url':'manual:operator'}})))
    target_rule={'kind':'URL_PREFIX','value':'http://127.0.0.1:32009/object','in_scope':True}
    old=json.loads(c.execute('SELECT raw_policy FROM program_policies LIMIT 1').fetchone()[0]);old['rules']=[target_rule]
    c.execute('UPDATE program_policies SET raw_policy=? WHERE program=?',(json.dumps(old),'program0'))
    c.execute("INSERT INTO network_send_permits VALUES('session0','old','CONSUMED',?,'UNKNOWN')",(datetime.now(timezone.utc).isoformat(),));c.commit()
    new=SimpleNamespace(metadata={'source_url':'http://127.0.0.1:32002/new','account_environment':'KALI','execution_constraints':{
        'traffic_quota':quota_identity('http://127.0.0.1:32002/new'),'http':dict(methods=['GET'],min_interval_ms=0,max_concurrent=1,max_requests=100)}},
        rules=(ScopeRule(ScopeRuleKind.URL_PREFIX,target_rule['value'],True),))
    try:
        limits,rows=shared_snapshot(c,new)
        assert limits['max_requests']==1 and len(rows)==1
    finally:c.close()
