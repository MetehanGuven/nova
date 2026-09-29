"""Opt-in real Kali -> existing Burp -> isolated Kali loopback fixture.

Never starts/stops Burp. Only owned supervisor jobs in a fresh /tmp/nova-* root.
No user's DB/control or default guest job area. Counters are fixture receipts.
"""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import uuid

import pytest

from bugbounty_ai.tests.test_network_wire_44 import pipeline, mutate
from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner
from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
from bugbounty_ai.tools.burp_executor import KaliGuestBurpTransport, BurpControlledExecutor, BurpConnectionSpec, BurpAccessMethod
from bugbounty_ai.tools.execution_backend import BurpExecutionConfig
from bugbounty_ai.tools import guest_send_authority as authority
from bugbounty_ai.scope.program import ProgramStore, ScopeRule, ScopeRuleKind
from bugbounty_ai.scope.guard import Target
from bugbounty_ai.budget.limits import BudgetScope

pytestmark = pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BURP') != '1', reason='Explicit real Kali/Burp opt-in only')


def existing_listener(client):
    output=client._guest_state+'/preflight.json'
    code="import socket,json,pathlib; s=socket.socket(); s.settimeout(2); ready=s.connect_ex(('127.0.0.1',8080))==0; s.close(); pathlib.Path("+repr(output)+").write_text(json.dumps({'listener':ready}))"
    rc,_,_=client._exec_vmrun('runProgramInGuest',['/usr/bin/python3','-c',code])
    return rc==0 and client.read_guest_json(output)['listener']


@pytest.mark.parametrize('scenario',['single','replay','scope','method','lost_permission','two_leg_stop','redirect','unknown'])
def test_real_kali_burp_fixture_receipts(tmp_path,scenario,monkeypatch):
    base=TerminalTaskRunner._build_default_supervisor_client()
    root='/tmp/nova-live-send-'+uuid.uuid4().hex
    client=KaliGuestSupervisorClient(vm_config=base._vm_config,cred_boundary=base._cred_boundary,
        guest_root=root,authority_bind_host=os.environ.get('NOVA_AUTHORITY_BIND_HOST','172.16.204.1'))
    client.deploy_artifacts()
    if not existing_listener(client):
        pytest.fail('Existing Kali Burp listener unavailable; no target request made')
    conn,machine,runner,policy,experiment=pipeline(tmp_path,'http://127.0.0.1:30000/')
    fixture_id='job-'+uuid.uuid4().hex
    ready=client._guest_jobs+'/fixture.ready.json'; counts=client._guest_jobs+'/fixture.counts.json'
    args=['--foreground','--ready-file',ready,'--counts-file',counts,'--path','/allowed,/second,/redirect','--timeout','180','--max-requests','20']
    outside_id=None
    try:
        if scenario=='redirect':
            outside_id='job-'+uuid.uuid4().hex
            outside_ready=client._guest_jobs+'/outside.ready.json';outside_counts=client._guest_jobs+'/outside.counts.json'
            client.start_job(conn=conn,session_id=machine.session_id,experiment_id='owned-outside-fixture',tool_id='acceptance',
                action_type='fixture.setup',policy_hash='owned-fixture',program='nova-burp-fixture',job_id=outside_id,
                args=['--foreground','--ready-file',outside_ready,'--counts-file',outside_counts,'--path','/outside','--timeout','180','--max-requests','10'])
            deadline=time.monotonic()+15
            while True:
                try: outside_port=client.read_guest_json(outside_ready)['port'];break
                except Exception:
                    if time.monotonic()>deadline:raise
                    time.sleep(.1)
            args+=['--redirect-to',f'http://127.0.0.1:{outside_port}/outside']
        client.start_job(conn=conn,session_id=machine.session_id,experiment_id='owned-fixture',tool_id='acceptance',
            action_type='fixture.setup',policy_hash='owned-fixture',program='nova-burp-fixture',args=args,job_id=fixture_id)
        deadline=time.monotonic()+15
        while True:
            try: port=client.read_guest_json(ready)['port']; break
            except Exception:
                if time.monotonic()>deadline: raise
                time.sleep(.1)
        url=f'http://127.0.0.1:{port}/allowed'
        policy=replace(policy,rules=(ScopeRule(ScopeRuleKind.URL_PREFIX,f'http://127.0.0.1:{port}/',True),
            ScopeRule(ScopeRuleKind.URL_PREFIX,f'http://127.0.0.1:{port}/excluded',False)))
        digest=hashlib.sha256(repr(policy).encode()).hexdigest()
        policy=replace(policy,metadata={'lifecycle_state':'ACTIVE','compiled_policy_hash':digest})
        ProgramStore(conn).save(policy)
        experiment=replace(experiment,target_ref=url,policy_hash=digest,requires_approval=True)
        from bugbounty_ai.approval.gate import ApprovalGate
        from bugbounty_ai.core.actors import Actor
        ApprovalGate(conn,machine.session_id).grant(experiment.experiment_id,Actor.HUMAN)
        if scenario=='two_leg_stop': experiment=replace(experiment,action_type='compare.resource_access',parameters={'comparison_url':url.replace('/allowed','/second')})
        class Transport(KaliGuestBurpTransport):
            def _dispatch_leg(self, envelope):
                if scenario=='scope': envelope=replace(envelope,target_url=url.replace('/allowed','/excluded')).with_computed_hash()
                if scenario=='method': envelope=replace(envelope,method='POST').with_computed_hash()
                result=super()._dispatch_leg(envelope)
                if result.get('status')=='FAILED':
                    print({'guest_failure':result.get('error_detail'),'delivery':result.get('delivery_state')})
                if scenario=='replay':
                    try: super()._dispatch_leg(envelope)
                    except Exception: pass
                    else: pytest.fail('Replay executed')
                if scenario=='two_leg_stop': machine.stop()
                return result
        transport=Transport(supervisor_client=client,proxy_port=8080,session_id=machine.session_id,conn=conn)
        transport._deployed=True
        spec=BurpConnectionSpec(access_method=BurpAccessMethod.KALI_GUEST_PROXY,proxy_port=8080)
        runner._executor=BurpControlledExecutor(config=BurpExecutionConfig(spec=spec,session_id=machine.session_id,enabled=True,transport=transport,timeout_s=2),machine=machine)
        if scenario=='lost_permission':
            original=authority.GuestSendAuthority.consume
            def lose(self,request):
                original(self,request)
                raise ConnectionError('Consumed reply unavailable')
            monkeypatch.setattr(authority.GuestSendAuthority,'consume',lose)
        if scenario=='unknown':
            read=client.read_guest_json
            def lost_result(path):
                if path.endswith('.result.json'): raise RuntimeError('Result unavailable')
                return read(path)
            monkeypatch.setattr(client,'read_guest_json',lost_result)
        result=runner.run(experiment,target=Target.from_url(url),policy=policy,scopes=[(BudgetScope.SESSION,machine.session_id)])
        actual=client.read_guest_json(counts)
        expected=0 if scenario in ('scope','method','lost_permission') else 1
        assert actual['request_count']==expected, (scenario,actual,result)
        if scenario=='redirect':
            outside=client.read_guest_json(outside_counts)
            assert outside['request_count']==0
            print({'transport':'REAL KALI/BURP','scenario':'redirect outside receiver','target_hits':outside['request_count']})
        assert all(hit['path']!='/second' for hit in actual['requests']) if scenario=='two_leg_stop' else True
        if scenario=='unknown':
            ledger=conn.execute('SELECT state,result_state FROM network_send_permits').fetchone()
            assert tuple(ledger)==('CONSUMED','UNKNOWN')
        print({'transport':'REAL KALI/BURP','scenario':scenario,'target_hits':actual['request_count'],'requests':actual['requests']})
    finally:
        try: client.cancel_job(fixture_id,conn=conn,reason='owned fixture acceptance finished')
        finally:
            try:
                if outside_id:
                    client.cancel_job(outside_id,conn=conn,reason='owned outside fixture acceptance finished')
            finally: conn.close()


def test_real_guest_owned_fixture_identity_without_target_traffic(tmp_path):
    base=TerminalTaskRunner._build_default_supervisor_client()
    client=KaliGuestSupervisorClient(vm_config=base._vm_config,cred_boundary=base._cred_boundary,
        guest_root='/tmp/nova-live-fixture-'+uuid.uuid4().hex)
    client.deploy_artifacts()
    conn,machine,runner,policy,experiment=pipeline(tmp_path,'http://127.0.0.1:30000/')
    jid='job-'+uuid.uuid4().hex
    ready=client._guest_jobs+'/ready.json';counts=client._guest_jobs+'/counts.json'
    try:
        rec=client.start_job(conn=conn,session_id=machine.session_id,experiment_id='owned-fixture',tool_id='acceptance',
            action_type='fixture.setup',policy_hash='owned-fixture',program='nova-burp-fixture',job_id=jid,
            args=['--foreground','--ready-file',ready,'--counts-file',counts,'--path','/allowed','--timeout','30','--max-requests','1'])
        deadline=time.monotonic()+10
        while True:
            try: info=client.read_guest_json(ready);break
            except Exception:
                if time.monotonic()>deadline:raise
                time.sleep(.1)
        assert info['pid']==rec.pid and info['boot_id']==rec.guest_boot_id and info['process_start_time']==rec.process_start_time
        assert client.read_guest_json(counts)['request_count']==0
        assert client.get_job_status(jid,conn=conn).state.value=='RUNNING'
        ended=client.cancel_job(jid,conn=conn,reason='owned fixture proof complete')
        assert ended.state.value=='TERMINATED'
        assert client.get_job_status(jid,conn=conn).state.value=='TERMINATED'
        print({'transport':'REAL KALI supervised fixture only','target_hits':0,'identity_verified':True,'termination_verified':True})
    finally:
        try: client.cancel_job(jid,conn=conn,reason='owned acceptance cleanup')
        finally: conn.close()
