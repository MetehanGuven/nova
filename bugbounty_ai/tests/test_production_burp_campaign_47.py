"""Production chat with caller-owned local target; no acceptance lab/marker dependency."""
import os
import time
import uuid
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import pytest
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.app.local_lab import LocalResearchLab
from bugbounty_ai.app.local_burp_campaign import validate_local_target
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from bugbounty_ai.persistence import db


@contextmanager
def owned_program(root):
    """Test-owned target, outside the application; production never constructs it."""
    from bugbounty_ai.config.settings import Settings
    from bugbounty_ai.control.state_machine import SessionMachine
    from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner
    from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    settings=Settings(db_path=str(root/'fixture.db'),control_dir=str(root/'fixture-control'))
    conn=db.connect(settings.db_path)
    base=TerminalTaskRunner._build_default_supervisor_client()
    client=KaliGuestSupervisorClient(vm_config=base._vm_config,cred_boundary=base._cred_boundary,
        guest_root='/tmp/nova-target-47-'+uuid.uuid4().hex)
    jid='job-'+uuid.uuid4().hex;sid='s-target-'+uuid.uuid4().hex[:12]
    doc=LocalResearchLab()
    try:
        client.deploy_artifacts()
        SessionMachine.create(conn,settings,sid,program='lab:owned-target')
        ready=client._guest_jobs+'/ready.json';counts=client._guest_jobs+'/counts.json'
        client.start_job(conn=conn,session_id=sid,experiment_id='owned-target',tool_id='acceptance',
            action_type='fixture.setup',policy_hash='owned-target',program='nova-burp-fixture',job_id=jid,
            args=['--foreground','--ready-file',ready,'--counts-file',counts,'--path','/','--timeout','600','--max-requests','20'])
        deadline=time.monotonic()+30
        while True:
            try: port=client.read_guest_json(ready)['port'];break
            except Exception:
                if time.monotonic()>deadline:raise
                time.sleep(.1)
        doc.start();doc.target_url=f'http://127.0.0.1:{port}/'
        yield doc,lambda:client.read_guest_json(counts)
    finally:
        doc.stop()
        try:client.cancel_job(jid,conn=conn,reason='owned test target finished')
        finally:conn.close()


@pytest.mark.parametrize('url',['https://127.0.0.1:9000/','http://127.0.0.1:8080/','http://localhost:9000/',
    'http://192.168.1.2:9000/','http://example.com:9000/','http://127.0.0.1/','http://127.0.0.1:22/',
    'http://127.0.0.1:9000/?key=value','http://u:p@127.0.0.1:9000/'])
def test_reject_unsupported_target(url):
    with pytest.raises(ValueError):validate_local_target(url)


def test_normal_chat_source_and_scope_without_marker(tmp_path):
    doc=LocalResearchLab().start()
    config=BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control'))
    srv=build_server(config).start()
    try:
        assert _http_call(srv,'POST','/api/chat/archive',{'archive':history()})[0]==200
        text="Kali'de programı incele ve yerel araştırma raporu hazırla: "+doc.program_url
        status,p=_http_call(srv,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert status==200 and p['status']=='PROPOSED',p
        assert p['task_plan']['environment']=='KALI'
        assert 'kendi uygulamanız' in p['explanation']
        _,again=_http_call(srv,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert again['candidate_policy']['policy_version']!=p['candidate_policy']['policy_version']
        assert again['candidate_policy']['source_content_hash']==p['candidate_policy']['source_content_hash']
        assert srv._local_burp_lab is None
        assert not (tmp_path/'.nova-acceptance').exists()
        srv._local_lab=doc
        _,p=_http_call(srv,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert p['status']=='CLARIFICATION_REQUIRED'  # Never silently use Mac for Kali.
        srv._local_lab=None
        doc.target_url='http://127.0.0.1:8080/'
        _,p=_http_call(srv,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert p['status']=='CLARIFICATION_REQUIRED'
        assert not doc.hits
    finally:srv.stop();doc.stop()


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BURP')!='1',reason='Explicit actual Kali/Burp opt-in')
@pytest.mark.parametrize('scenario',['allowed_replay','scope','stop'])
def test_normal_chat_actual_burp_counts(tmp_path,monkeypatch,scenario):
    with owned_program(tmp_path/'owned-target') as (doc,receipt):
        config=BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control'))
        srv=build_server(config).start()
        try:
            _http_call(srv,'POST','/api/chat/archive',{'archive':history()})
            text="Kali'de programı incele ve yerel araştırma raporu hazırla: "+doc.program_url
            _,p=_http_call(srv,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
            assert p['status']=='PROPOSED',p
            from bugbounty_ai.tools.burp_executor import KaliGuestBurpTransport
            original=KaliGuestBurpTransport._dispatch_leg
            def dispatch(self,envelope):
                if scenario=='scope':envelope=replace(envelope,target_url=envelope.target_url+'excluded').with_computed_hash()
                if scenario=='stop':
                    from bugbounty_ai.control.state_machine import SessionMachine
                    c=db.connect(config.db_path)
                    try:
                        machine=SessionMachine.load(c,srv._worker._settings,envelope.session_id)
                        machine.supervisor_client=self._supervisor_client
                        machine.stop()
                    finally:c.close()
                return original(self,envelope)
            monkeypatch.setattr(KaliGuestBurpTransport,'_dispatch_leg',dispatch)
            body={'task_text':text,'proposal_id':p['proposal_id'],'capability':'program.research_campaign',
                  'approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'}
            code,result=_http_call(srv,'POST','/api/task/execute',body);assert code==200,result
            deadline=time.monotonic()+150
            while result['status']=='RUNNING' and time.monotonic()<deadline:
                time.sleep(.5);_,result=_http_call(srv,'POST','/api/task/status',{'task_id':result['task_id']})
            assert result['status']==('COMPLETED' if scenario=='allowed_replay' else 'FAILED'),result
            if scenario=='allowed_replay':
                assert result['outcome_assessment']['criteria']['authenticated_http_response']
                assert _http_call(srv,'POST','/api/task/execute',body)[0]!=200
            actual=receipt();assert actual['request_count']==(1 if scenario=='allowed_replay' else 0),actual
            assert srv._local_burp_lab is None
            conn=db.connect(config.db_path)
            from bugbounty_ai.persistence.audit import AuditLog
            assert AuditLog(conn).verify_chain()[0]
            assert conn.execute("SELECT COUNT(*) FROM remote_execution_jobs WHERE state IN ('STARTING','RUNNING')").fetchone()[0]==0
            conn.close()
            print({'medium':'ACTUAL KALI/BURP, NORMAL CHAT','scenario':scenario,'target_hits':actual['request_count']})
        finally:srv.stop()


def test_explicit_tools_do_not_select_a_nearby_environment():
    from bugbounty_ai.tools.task_plan import plan_request
    for text in ["Mac Burp ile programı araştır: http://127.0.0.1:55000/program",
                 "Kali Browser Burp ile programı araştır: http://127.0.0.1:55000/program"]:
        assert not plan_request(text).supported
    assert plan_request("Kali Burp ile programı araştır: http://127.0.0.1:55000/program").supported
    plan=plan_request("Kali Browser ile programı araştır: http://127.0.0.1:55000/program")
    assert plan.supported and plan.environment == 'KALI' and plan.preferred_tool == 'browser'
    # Runtime additionally requires the source-bound v2/KALI account contract.


def test_campaign_client_uses_only_persisted_namespace(monkeypatch):
    from types import SimpleNamespace
    from bugbounty_ai.app.local_burp_campaign import campaign_client
    from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner
    monkeypatch.setattr(TerminalTaskRunner,'_build_default_supervisor_client',
        lambda:SimpleNamespace(_vm_config=object(),_cred_boundary=object()))
    for root in ['', '/home/metehan/.local/state/nova','/tmp/nova-campaign-../user']:
        with pytest.raises(ValueError):campaign_client(SimpleNamespace(metadata={'guest_job_root':root}))
    root='/tmp/nova-campaign-'+uuid.uuid4().hex
    client=campaign_client(SimpleNamespace(metadata={'guest_job_root':root}))
    assert client.guest_root==root and client._guest_jobs==root+'/state/jobs'
