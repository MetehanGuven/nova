"""Real Browser/API account comparison; no simulated executor substitution."""
import json
import os
import time
from dataclasses import replace

import pytest

from bugbounty_ai.app.account_contract import load_contract
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from tools.owned_account_fixture import OwnedAccountFixture

LIVE = pytest.mark.skipif(os.environ.get('NOVA_TEST_OWNED_BROWSER') != '1', reason='owned local Chrome opt-in')


def proposal(server, fixture):
    assert _http_call(server,'POST','/api/chat/archive',{'archive':history()})[0] == 200
    text=fixture.program_url+' programını oku ve yerel hedefte araştırma yap'
    status,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
    assert status == 200 and p['status'] == 'PROPOSED', p
    return text,p


def execute(server,text,p):
    status,r=_http_call(server,'POST','/api/task/execute',{'task_text':text,'proposal_id':p['proposal_id'],
        'capability':'program.research_campaign','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'})
    assert status == 200, r
    end=time.monotonic()+90
    while r['status']=='RUNNING' and time.monotonic()<end:
        time.sleep(.15); r=_http_call(server,'POST','/api/task/status',{'task_id':r['task_id']})[1]
    return r


@LIVE
@pytest.mark.parametrize('shape,variant,expected',[
    ('ledger','vulnerable','CONFIRMED'),('documents','vulnerable','CONFIRMED'),
    ('ledger','fixed','NO_FINDING'),('documents','fixed','NO_FINDING'),
    ('ledger','shared','INCONCLUSIVE'),('documents','changing','INCONCLUSIVE'),
    ('ledger','mixed','INCONCLUSIVE'),('ledger','invalid','INCONCLUSIVE'),
    ('documents','anonymous','INCONCLUSIVE'),('ledger','reflect','CONFIRMED'),
])
def test_real_account_comparison(tmp_path,shape,variant,expected):
    control=tmp_path/'control'
    lab=OwnedAccountFixture(tmp_path/'fixture',control,variant=variant,shape=shape).start()
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(control)))
    server.start()
    try:
        text,p=proposal(server,lab)
        result=execute(server,text,p)
        assert result['status']=='COMPLETED', result.get('report',result)
        assessment=result['outcome_assessment']
        assert assessment['machine_assessment']==expected
        assert assessment['verified_finding_count']==(expected=='CONFIRMED')
        assert len(lab.hits)==(5 if variant in ('invalid','mixed') else 8)
        assert not any(r['path']=='/excluded' or r['cookie'] for r in lab.hits)
        assert [r['identity'] for r in lab.hits]==['owner','owner','anonymous','anonymous','other','other','other','other'][:len(lab.hits)]
        # No private session material is persisted anywhere in DB/report/chat.
        import sqlite3
        with sqlite3.connect(tmp_path/'nova.db') as db:
            dump='\n'.join(db.iterdump())
        for value in (*lab.credentials.values(), *lab.subjects.values()):
            assert value not in dump and value not in json.dumps(result)
        if expected == 'CONFIRMED':
            from bugbounty_ai.persistence import db as storage
            from bugbounty_ai.research.finding import FindingStore
            conn=storage.connect(str(tmp_path/'nova.db'))
            store=FindingStore(conn,result['session_id'])
            row=conn.execute('SELECT finding_id FROM findings WHERE session_id=?',(result['session_id'],)).fetchone()
            finding=store.get(row[0]);proof=finding.gate.automated_fixture_proof
            assert store._verify_owned_fixture_proof(finding,proof)
            aid=proof['artifacts']['repeat_object']
            conn.execute("UPDATE web_artifacts SET body='{}' WHERE artifact_id=?",(aid,));conn.commit()
            assert not store._verify_owned_fixture_proof(finding,proof)
            conn.close()
    finally:
        server.stop(); lab.stop()


@pytest.mark.parametrize('change', ['source','contract','scope'])
def test_preapproval_change_sends_zero(tmp_path,change):
    control=tmp_path/'control';lab=OwnedAccountFixture(tmp_path/'fixture',control).start()
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(control)));server.start()
    try:
        text,p=proposal(server,lab)
        if change=='source': lab.revision.write_text('v2')
        else:
            path=control/'account-boundary.json';raw=json.loads(path.read_text())
            if change=='contract': raw['contract']['record_sha256']='0'*64
            else: raw['contract']['object_url']=lab.target_url+'excluded'
            path.write_text(json.dumps(raw))
        status,_=_http_call(server,'POST','/api/task/execute',{'task_text':text,'proposal_id':p['proposal_id'],
            'capability':'program.research_campaign','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'})
        assert status==400 and lab.hits==[]
    finally: server.stop();lab.stop()


def test_contract_credentials_never_in_representation(tmp_path):
    # Pure file contract; no Chrome. The fixture only supplies owned metadata.
    lab=OwnedAccountFixture(tmp_path/'fixture',tmp_path/'control').start()
    try:
        contract=load_contract(tmp_path/'control',lab.program_url)
        assert contract is not None
        assert all(value not in repr(contract) for value in lab.credentials.values())
        path=tmp_path/'control'/'account-boundary.json';path.chmod(0o644)
        with pytest.raises(ValueError): load_contract(tmp_path/'control',lab.program_url)
    finally: lab.stop()


@LIVE
@pytest.mark.parametrize('scenario',['stop','emergency','global','source_changed','contract_revoked','redirect'])
def test_account_new_sends_stop_at_boundary(tmp_path,scenario):
    import sqlite3
    control=tmp_path/'control'
    lab=OwnedAccountFixture(tmp_path/'fixture',control,variant='redirect' if scenario=='redirect' else 'vulnerable').start()
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(control)));server.start()
    try:
        text,p=proposal(server,lab)
        def after_request(row):
            if len(lab.hits)!=2 or scenario=='redirect': return
            if scenario=='global': (control/'EMERGENCY_GLOBAL').write_text('isolated account acceptance')
            elif scenario=='source_changed': lab.revision.write_text('v2')
            elif scenario=='contract_revoked': (control/'account-boundary.json').unlink()
            else:
                with sqlite3.connect(tmp_path/'nova.db') as db:
                    sid=db.execute('SELECT session_id FROM research_sessions ORDER BY created_at DESC LIMIT 1').fetchone()[0]
                route='stop' if scenario=='stop' else 'emergency-stop'
                assert _http_call(server,'POST',f'/api/research/{sid}/{route}',{})[0]==200
        lab.on_request=after_request
        result=execute(server,text,p)
        assert result['status']=='FAILED'
        assert result['outcome_assessment']['verified_finding_count']==0
        assert len(lab.hits)==(6 if scenario=='redirect' else 2)
        assert not any(row['path']=='/excluded' for row in lab.hits)
        before=len(lab.hits)
        status,error=_http_call(server,'POST','/api/task/execute',{'task_text':text,'proposal_id':p['proposal_id'],
            'capability':'program.research_campaign','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'})
        assert status==409 and error['error']['code']=='CONFLICT' and len(lab.hits)==before
    finally: server.stop();lab.stop()


@pytest.mark.parametrize('mutation',['non_dict','bad_public','bad_credential','same_subject','outside'])
def test_account_contract_rejects_malformed_or_unowned(tmp_path,mutation):
    lab=OwnedAccountFixture(tmp_path/'fixture',tmp_path/'control').start()
    try:
        path=tmp_path/'control'/'account-boundary.json';raw=json.loads(path.read_text())
        if mutation=='non_dict': raw=[]
        elif mutation=='bad_public': raw['contract']['object_url']={}
        elif mutation=='bad_credential': raw['credentials']['other']={}
        elif mutation=='same_subject': raw['contract']['other_subject_sha256']=raw['contract']['owner_subject_sha256']
        elif mutation=='outside': raw['contract']['object_url']='http://example.invalid/record'
        path.write_text(json.dumps(raw))
        with pytest.raises(ValueError): load_contract(tmp_path/'control',lab.program_url)
        assert lab.hits==[]
    finally: lab.stop()


def test_account_startup_failure_is_audited_without_sending(tmp_path,monkeypatch):
    from bugbounty_ai.tools.browser_bridge import ControlledBrowserBridge, ChromeStartupError
    from bugbounty_ai.persistence import db
    def denied(_): raise ChromeStartupError('chrome_nested_sandbox_denied')
    monkeypatch.setattr(ControlledBrowserBridge,'start',denied)
    lab=OwnedAccountFixture(tmp_path/'fixture',tmp_path/'control').start()
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control')));server.start()
    try:
        text,p=proposal(server,lab);result=execute(server,text,p)
        assert result['status']=='FAILED' and lab.hits==[]
        conn=db.connect(str(tmp_path/'nova.db'))
        row=conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='browser.start_failed'",(result['session_id'],)).fetchone()
        assert json.loads(row[0])=={'reason':'chrome_nested_sandbox_denied','stage':'unknown'}
        conn.close()
    finally: server.stop();lab.stop()
