"""Headless contract and saved project export; no target research in these tests."""
import json
from dataclasses import replace
import pytest
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from tools.owned_account_fixture import OwnedAccountFixture


@pytest.mark.parametrize('mode',[None,'VIEWER','HEADLESS_RESEARCH_V0','HEADLESS_RESEARCH_V1','START_FAILURE'])
def test_mode_is_approved_server_contract(tmp_path,monkeypatch,mode):
    from bugbounty_ai.app.service import NovaApplicationService
    from bugbounty_ai.app.task_service import _PROPOSAL_REGISTRY
    from bugbounty_ai.persistence import db
    from bugbounty_ai.scope.program import ProgramStore
    from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard
    from bugbounty_ai.app import viewer_visibility
    fixture=OwnedAccountFixture(tmp_path/'fixture',tmp_path/'control').start()
    fixture.public.update(version=2,environment='KALI')
    (tmp_path/'control/account-boundary.json').write_text(json.dumps({'contract':fixture.public,'credentials':fixture.credentials}))
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control'))).start()
    calls=[]
    def start(self,command):
        calls.append(command)
        if mode=='START_FAILURE': raise RuntimeError('controlled start failure')
    monkeypatch.setattr(NovaApplicationService,'start_research',start)
    try:
        _http_call(server,'POST','/api/chat/archive',{'archive':history()})
        text=fixture.program_url+' programını Kali Browser ile araştır'
        code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert code==200 and p['status']=='PROPOSED'
        assert p['task_plan']['viewing_mode']=='HEADLESS_RESEARCH_V1'
        body={'task_text':text,'proposal_id':p['proposal_id'],'capability':'program.research_campaign',
              'approval_granted':True,'conversation_id':'c-local','message_id':'m-plan','viewing_mode':'HEADLESS_RESEARCH_V1' if mode=='START_FAILURE' else mode}
        code,result=_http_call(server,'POST','/api/task/execute',body)
        assert fixture.hits==[]
        if mode=='START_FAILURE':
            assert code==200 and result['status']=='FAILED'
            assert 'Araştırma tamamlanamadı' in result['report']
            assert result['report_data']['completed'] is False
            assert result['report_data']['model_cost'] is None
            assert len(calls)==1
        elif mode!='HEADLESS_RESEARCH_V1':
            assert code==400 and not calls
        else:
            assert code==200 and len(calls)==1
            conn=db.connect(str(tmp_path/'nova.db'))
            try:
                row=conn.execute('SELECT program,policy_version FROM research_sessions WHERE session_id=?',(result['session_id'],)).fetchone()
                policy=ProgramStore(conn).load(*row)
                assert policy.metadata['viewing_mode']==mode
                assert mode in policy.metadata['user_attestation']['attestation_statement']
                from bugbounty_ai.scope.rules_compiler import verify_policy_toctou
                assert verify_policy_toctou(policy,policy.policy_version)
                altered=replace(policy,metadata={**policy.metadata,'execution_constraints':{'viewing_mode':'VIEWER'}})
                assert not verify_policy_toctou(altered,policy.policy_version)
                app=server.build_app()
                settings=app.service._settings
                app.close()
                guard=NetworkRequestGuard(settings,result['session_id'])
                viewer_visibility.register(settings.db_path,result['session_id'])
                viewer_visibility.close(settings.db_path,result['session_id'])
                assert not guard._viewer_required(conn)
                ProgramStore(conn).save(replace(policy,metadata={**policy.metadata,'viewing_mode':'VIEWER'}))
                assert guard._viewer_required(conn)
            finally:conn.close()
            assert _http_call(server,'POST','/api/task/execute',body)[0]==409
    finally:server.stop();fixture.stop()


def test_export_bound_to_project_redacts_and_never_runs(tmp_path):
    import secrets
    from bugbounty_ai.persistence import db
    from bugbounty_ai.persistence.chat import ChatStore
    from bugbounty_ai.app.research_report import export_report
    from types import SimpleNamespace
    from bugbounty_ai.tests.test_network_wire_44 import pipeline
    conn,machine,*_=pipeline(tmp_path,'http://127.0.0.1:30000/')
    try:
        archive=history();ChatStore(conn).save(archive)
        pid=archive['conversations'][0]['projectId']
        private=secrets.token_urlsafe(32)
        ChatStore(conn).record_result('c-local','m-plan',{'task_id':'test-report','session_id':machine.session_id,'capability':'program.research_campaign',
            'status':'FAILED','report':'Incomplete\nCookie: sid='+private+'\npassword='+private,'stdout':'','summary':'Incomplete'})
        before=conn.total_changes
        settings=SimpleNamespace(db_path=str(tmp_path/'nova.db'))
        for format in ('markdown','json'):
            output=export_report(conn,settings,task_id='test-report',conversation_id='c-local',project_id=pid,format=format)
            assert private not in output['content'] and 'Incomplete' in output['content']
        for field in ('project_id','conversation_id','task_id'):
            args=dict(task_id='test-report',conversation_id='c-local',project_id=pid,format='json');args[field]='unrelated'
            with pytest.raises(ValueError):export_report(conn,settings,**args)
        assert conn.total_changes==before
    finally:conn.close()


def test_package_contains_manifest_and_terminal_source_resources():
    from tools.build_engine import guest_resources
    from bugbounty_ai.tools.guest_supervisor_client import get_authoritative_manifests
    import hashlib
    packaged={hashlib.sha256(source.read_bytes()).hexdigest() for source,_ in guest_resources()}
    assert all(m.expected_sha256 in packaged for m in get_authoritative_manifests().values())
    assert any(source.name=='terminal_exec.py' for source,_ in guest_resources())
