"""Kali account API acceptance; real VM/Chromium opt-in, no host fallback."""
import os
import time
import pytest
from tools.kali_account_acceptance import KaliAccountFixture
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1',reason='owned real Kali account opt-in')
@pytest.mark.parametrize('variant,shape,expected', [('vulnerable','ledger','CONFIRMED'),('fixed','documents','NO_FINDING'),('shared','documents','INCONCLUSIVE'),('stop','ledger','BLOCKED'),('emergency','ledger','BLOCKED'),('source','ledger','BLOCKED'),('approval','ledger','BLOCKED')])
def test_real_kali_account_api(tmp_path,monkeypatch,variant,shape,expected,learning=False):
    lab=KaliAccountFixture(tmp_path/'fixture',tmp_path/'control',variant if expected!='BLOCKED' else 'vulnerable',shape,learning=learning)
    server=None
    try:
        lab.start()
        server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control')))
        server.start()
        if expected=='BLOCKED':
            from bugbounty_ai.tools.guest_send_authority import GuestSendAuthority
            from bugbounty_ai.persistence import db
            from bugbounty_ai.control.state_machine import SessionMachine
            from bugbounty_ai.approval.gate import ApprovalGate
            from bugbounty_ai.core.actors import Actor
            original=GuestSendAuthority.consume
            calls=[]
            def consume(broker,request):
                calls.append(1)
                if len(calls)==3:
                    conn=db.connect(str(tmp_path/'nova.db'))
                    try:
                        if variant=='source': lab.document += b'\nUnreviewed source revision\n'
                        elif variant=='approval':
                            env=broker._jobs[request['job_id']][1]
                            ApprovalGate(conn,env.session_id).deny(env.experiment_id,Actor.HUMAN)
                        else:
                            machine=SessionMachine.load(conn,broker.guard.settings,broker.guard.session_id)
                            if variant=='stop':machine.stop(actor=Actor.HUMAN)
                            else:machine.emergency_stop(actor=Actor.HUMAN,reason='isolated acceptance')
                    finally:conn.close()
                return original(broker,request)
            monkeypatch.setattr(GuestSendAuthority,'consume',consume)
        assert _http_call(server,'POST','/api/chat/archive',{'archive':history()})[0]==200
        text=lab.program_url+' programını oku ve Kali Browser ile yerel hedefte araştırma yap'
        code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert code==200 and p['status']=='PROPOSED',p.get('clarification_prompt')
        assert p['task_plan']['environment']=='KALI'
        body={'task_text':text,'proposal_id':p['proposal_id'],'capability':'program.research_campaign',
            'viewing_mode':'HEADLESS_RESEARCH_V1','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'}
        code,r=_http_call(server,'POST','/api/task/execute',body)
        assert code==200
        deadline=time.monotonic()+600
        while r['status']=='RUNNING' and time.monotonic()<deadline:
            time.sleep(1)
            r=_http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]
        if learning and expected not in ('BLOCKED','INCONCLUSIVE'):
            assert r['status']=='COMPLETED' and r.get('learning'),r.get('error')
            assert lab.counts()=={'total':3,'owner':2,'other':1,'anonymous':0,'cookie':0,'excluded':0}
            assert _http_call(server,'POST','/api/task/execute',body)[0] in (400,409)
            code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
            assert code==200 and p['account_stage']=='research'
            body={**body,'proposal_id':p['proposal_id']}
            code,r=_http_call(server,'POST','/api/task/execute',body)
            assert code==200,r
            deadline=time.monotonic()+600
            while r['status']=='RUNNING' and time.monotonic()<deadline:
                time.sleep(1)
                r=_http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]
        counts=lab.counts()
        (tmp_path/'safe-result.txt').write_text(str({'status':r['status'],'counts':counts,'assessment':r.get('outcome_assessment'),'error':r.get('error')}))
        if expected=='BLOCKED':
            assert r['status']=='FAILED'
            assert r['outcome_assessment']['verified_finding_count']==0
            assert r['outcome_assessment']['observation_count']==2
            if variant=='approval':
                import sqlite3,json
                with sqlite3.connect(tmp_path/'nova.db') as audit_db:
                    denies=[json.loads(row[0])['control'] for row in audit_db.execute("SELECT details FROM audit_events WHERE action='network.guest_send_denied'")]
                    assert denies==['approval_denied']
                    assert audit_db.execute("SELECT count(*) FROM network_send_permits WHERE state='DENIED' AND result_state='NOT_SENT'").fetchone()[0]==1
                assert 'approval_denied' in r['report']
            assert counts=={'total':2,'owner':2,'other':0,'anonymous':0,'cookie':0,'excluded':0}
        elif learning and expected=='INCONCLUSIVE':
            assert r['status']=='FAILED' and not r.get('learning')
            assert r['outcome_assessment']['verified_finding_count']==0
            assert counts=={'total':3,'owner':2,'other':1,'anonymous':0,'cookie':0,'excluded':0}
        else:
            assert r['status']=='COMPLETED',(r.get('error'),counts)
            assert r['outcome_assessment']['machine_assessment']==expected
            assert counts==({'total':11,'owner':4,'other':5,'anonymous':2,'cookie':0,'excluded':0} if learning else {'total':8,'owner':2,'other':4,'anonymous':2,'cookie':0,'excluded':0})
        assert _http_call(server,'POST','/api/task/execute',body)[0] in (400,409)
        assert lab.counts()==counts
        server.stop()
        server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control')))
        server.start()
        recovered=_http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]
        assert recovered['status']==r['status'] and recovered['report']==r['report']
        assert _http_call(server,'POST','/api/task/execute',body)[0] in (400,409)
        assert lab.counts()==counts
        if expected=='CONFIRMED':
            from bugbounty_ai.persistence import db
            from bugbounty_ai.research.finding import FindingStore
            conn=db.connect(str(tmp_path/'nova.db'));store=FindingStore(conn,r['session_id'])
            fid=conn.execute('SELECT finding_id FROM findings WHERE session_id=?',(r['session_id'],)).fetchone()[0]
            finding=store.get(fid);proof=finding.gate.automated_fixture_proof
            assert store._verify_owned_fixture_proof(finding,proof)
            conn.execute("UPDATE web_artifacts SET body='{}' WHERE artifact_id=?",(proof['artifacts']['repeat_object'],));conn.commit()
            assert not store._verify_owned_fixture_proof(finding,proof)
            conn.close()
    finally:
        if server:server.stop()
        lab.stop()


def test_transport_preserves_typed_boundary():
    from bugbounty_ai.tools.kali_account_transport import KaliAccountTransport
    from bugbounty_ai.tools.browser_executor import BrowserTransport, BrowserExecutionError
    assert issubclass(KaliAccountTransport,BrowserTransport)
    assert not KaliAccountTransport.__abstractmethods__
    transport=object.__new__(KaliAccountTransport)
    for method in ('execute_navigate','execute_form_input','execute_click','execute_screenshot'):
        with pytest.raises(BrowserExecutionError):getattr(transport,method)(target_ref='http://127.0.0.1:30000/')


@pytest.mark.parametrize('field',['role','profile','credential','contract','experiment'])
def test_account_request_binds_every_context(field):
    from bugbounty_ai.guest.account_evidence import account_request_id
    import secrets
    args=['experiment',{'version':2,'environment':'KALI'},'owner_identity','a'*32,secrets.token_urlsafe(32)]
    expected=account_request_id(*args)
    index={'role':2,'profile':3,'credential':4,'contract':1,'experiment':0}[field]
    args[index]={'version':2,'environment':'MACOS'} if field=='contract' else 'other_identity' if field=='role' else 'changed'
    assert account_request_id(*args)!=expected


def test_shared_evaluation_is_the_same_function():
    from bugbounty_ai.app import account_contract as host
    from bugbounty_ai.guest import account_evidence as guest
    for name in ('assess','summarize_body','evidence_digest'):
        assert getattr(host,name) is getattr(guest,name)


@pytest.mark.parametrize('version,environment',[(1,'KALI'),(2,'MACOS')])
def test_account_environment_mismatch_never_executes(tmp_path,version,environment):
    import json
    from tools.owned_account_fixture import OwnedAccountFixture
    lab=OwnedAccountFixture(tmp_path/'fixture',tmp_path/'control').start()
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control')))
    try:
        if version==2:
            lab.public.update(version=2,environment='KALI')
            (tmp_path/'control/account-boundary.json').write_text(json.dumps({'contract':lab.public,'credentials':lab.credentials}))
        server.start()
        _http_call(server,'POST','/api/chat/archive',{'archive':history()})
        text=lab.program_url+' programını '+environment+' Browser ile araştır'
        code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert code==200 and p['status']=='CLARIFICATION_REQUIRED'
        assert lab.hits==[]
    finally:server.stop();lab.stop()


@pytest.mark.skipif(os.environ.get('NOVA_TEST_OWNED_BROWSER')!='1',reason='real host Chrome cleanup boundary opt-in')
@pytest.mark.parametrize('late_decision',[False,True])
def test_shutdown_never_releases_a_paused_request(tmp_path,late_decision):
    from dataclasses import replace
    from bugbounty_ai.tests.test_network_wire_44 import CounterServer,pipeline
    from bugbounty_ai.tests.test_kali_browser_74 import envelope_for, bound
    from bugbounty_ai.guest.browser_client import observe
    from bugbounty_ai.tools.browser_bridge import find_chrome_executable
    target=CounterServer(lambda h: (h.send_response(200),h.end_headers(),h.wfile.write(b'ok')))
    conn,machine,runner,policy,exp=pipeline(tmp_path,target.url)
    policy,exp=bound(conn,machine,policy,exp,target.url)
    class DelayedDecision:
        def __call__(self):
            time.sleep(3)
            if not late_decision:raise ValueError('Controlled denial')
        def is_fresh(self):return late_decision
    try:
        env=replace(envelope_for(exp),timeout_s=1).with_computed_hash()
        result=observe(env,DelayedDecision(),chrome=find_chrome_executable())
        time.sleep(3)  # Allow the deliberately late callback to finish.
        assert len(target.hits)==0
        assert result['delivery_state']=='NOT_SENT'
    finally:target.close();conn.close()


@pytest.mark.parametrize('initial',[None,'GRANTED','CONSUMED'])
def test_deny_updates_only_its_persistent_binding(tmp_path,initial):
    from bugbounty_ai.tests.test_network_wire_44 import pipeline
    from bugbounty_ai.approval.gate import ApprovalGate,ApprovalStatus
    from bugbounty_ai.core.actors import Actor
    conn,machine,*_=pipeline(tmp_path,'http://127.0.0.1:30000/')
    gate=ApprovalGate(conn,machine.session_id)
    try:
        gate.grant('unrelated',Actor.HUMAN)
        if initial:
            before=gate.grant('selected',Actor.HUMAN)
            if initial=='CONSUMED':assert gate.consume_approval('selected')
        denied=gate.deny('selected',Actor.HUMAN)
        if initial:assert denied.approval_id==before.approval_id
        assert gate.status_of('selected') is ApprovalStatus.DENIED
        assert gate.status_of('unrelated') is ApprovalStatus.GRANTED
        assert conn.execute('SELECT count(*) FROM approvals WHERE session_id=? AND experiment_id=?',(machine.session_id,'selected')).fetchone()[0]==1
        from bugbounty_ai.persistence import db
        other=db.connect(machine.settings.db_path)
        try:assert ApprovalGate(other,machine.session_id).status_of('selected') is ApprovalStatus.DENIED
        finally:other.close()
    finally:conn.close()
