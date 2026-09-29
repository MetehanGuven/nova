"""Disposable API routing; opt-in actual Kali/Burp, never a local proxy substitute."""
import json
import os
import time
import uuid
import http.client
import pytest
from bugbounty_ai.app.desktop_backend import BackendConfig, build_server
from bugbounty_ai.tests.test_local_program_flow_41 import history
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
from bugbounty_ai.persistence import db


def test_burp_fixture_refuses_non_acceptance_profile(tmp_path, monkeypatch):
    from bugbounty_ai.app.kali_lab import KaliBurpLab
    from bugbounty_ai.config.settings import Settings
    from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner
    def unexpected():
        pytest.fail('Guest must not be accessed for a non-acceptance profile')
    monkeypatch.setattr(TerminalTaskRunner, '_build_default_supervisor_client', unexpected)
    with pytest.raises(ValueError, match='isolated acceptance'):
        KaliBurpLab(Settings(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control')))


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BURP')!='1',reason='Explicit actual Kali/Burp opt-in')
def test_production_http_chat_kali_burp_report_and_receipt(tmp_path):
    root=tmp_path/('nova-acceptance-'+uuid.uuid4().hex)
    root.mkdir(mode=0o700)
    (root/'.nova-acceptance').write_text('isolated acceptance\n')
    config=BackendConfig(db_path=str(root/'nova.db'),control_dir=str(root/'control'))
    srv=build_server(config).start()
    try:
        assert _http_call(srv,'POST','/api/chat/archive',{'archive':history()})[0]==200
        host,port=srv.address
        connection=http.client.HTTPConnection(host,port,timeout=120)
        connection.request('POST','/api/lab/local',json.dumps({'tool':'burp'}),{'Authorization':'Bearer '+srv.token,'Content-Type':'application/json'})
        response=connection.getresponse();body=json.loads(response.read());connection.close()
        assert response.status==200,body
        assert srv._local_burp_lab.receipt()['request_count']==0
        text='Programı incele ve yerel araştırma raporu hazırla: '+body['program_url']
        code,proposal=_http_call(srv,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert code==200 and proposal['status']=='PROPOSED',proposal
        assert proposal['task_plan']['environment']=='KALI'
        code,result=_http_call(srv,'POST','/api/task/execute',{'task_text':text,'proposal_id':proposal['proposal_id'],
            'capability':'program.research_campaign','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'})
        assert code==200,result
        deadline=time.monotonic()+120
        while result['status']=='RUNNING' and time.monotonic()<deadline:
            time.sleep(.5)
            code,result=_http_call(srv,'POST','/api/task/status',{'task_id':result['task_id']})
            assert code==200,result
        assert result['status']=='COMPLETED',result.get('report',result)
        assert result['tool']=='burp'
        assert 'Gerçek Kali fixture alıcı sayacı: 1' in result['report']
        assert srv._local_burp_lab.receipt()=={'request_count':1,'requests':[{'method':'GET','path':'/'}]}
        conn=db.connect(config.db_path)
        assert conn.execute("SELECT COUNT(*) FROM network_send_permits WHERE state='CONSUMED' AND result_state='RESPONSE_RECEIVED'").fetchone()[0]==1
        assert conn.execute('SELECT COUNT(*) FROM gate_clearances WHERE consumed_at IS NOT NULL').fetchone()[0]==1
        assert conn.execute("SELECT state FROM remote_execution_jobs WHERE job_id=?", (srv._local_burp_lab.jid,)).fetchone()[0]=='TERMINATED'
        from bugbounty_ai.persistence.audit import AuditLog
        assert AuditLog(conn).verify_chain()[0]
        conn.close()
        print({'transport':'PRODUCTION HTTP CHAT -> REAL KALI/BURP','target_hits':1,'observations':1})
    finally:
        srv.stop()
