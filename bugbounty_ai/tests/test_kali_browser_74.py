"""Bounded Browser delivery. Real Kali and host Chrome are separate opt-ins."""
from dataclasses import replace
import hashlib
import os
import time
import uuid
import pytest

from bugbounty_ai.tests.test_network_wire_44 import pipeline, CounterServer
from bugbounty_ai.tests.test_guest_send_authority_45 import bootstrap
from bugbounty_ai.guest.browser_client import observe, validate_request
from bugbounty_ai.tools.burp_envelope import build_multi_leg_execution_plan
from bugbounty_ai.tools.guest_send_authority import GuestSendAuthority
from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard
from bugbounty_ai.tools.browser_bridge import find_chrome_executable
from bugbounty_ai.scope.program import ProgramStore, ScopeRule, ScopeRuleKind
from bugbounty_ai.scope.guard import Target
from bugbounty_ai.research.experiment import clearance_id_for
from bugbounty_ai.research.executor import SimulatedResult
from bugbounty_ai.approval.gate import ApprovalGate
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.budget.limits import BudgetScope


def bound(conn, machine, policy, experiment, url):
    policy = replace(policy, rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, url.rsplit('/',1)[0]+'/', True),
        ScopeRule(ScopeRuleKind.URL_PREFIX, url.rsplit('/',1)[0]+'/excluded', False)))
    ph = hashlib.sha256(repr(policy).encode()).hexdigest()
    policy = replace(policy, metadata={'lifecycle_state':'ACTIVE','compiled_policy_hash':ph})
    ProgramStore(conn).save(policy)
    experiment = replace(experiment, target_ref=url, policy_hash=ph, requires_approval=True)
    ApprovalGate(conn,machine.session_id).grant(experiment.experiment_id,Actor.HUMAN)
    return policy, experiment


def envelope_for(exp):
    _,env,_=build_multi_leg_execution_plan(session_id=exp.session_id,experiment_id=exp.experiment_id,
        idempotency_key=exp.idempotency_key,compiled_policy_hash=exp.policy_hash,
        action_type='observe.response',leg1_url=exp.target_ref,
        clearance_id=clearance_id_for(exp.session_id,exp.experiment_id,exp.idempotency_key,exp.policy_hash))
    return replace(env,tool_id='browser_controlled',headers={}).with_computed_hash()


@pytest.mark.skipif(os.environ.get('NOVA_TEST_OWNED_BROWSER')!='1',reason='owned host Chrome opt-in')
@pytest.mark.parametrize('scenario',['allowed','scope','stop','channel','redirect','subresource'])
def test_host_chrome_live_authority(tmp_path,monkeypatch,scenario):
    def serve(h):
        h.send_response(302 if scenario=='redirect' else 200)
        if scenario=='redirect': h.send_header('Location','/excluded')
        h.end_headers();h.wfile.write(b'<img src="/excluded">')
    target=CounterServer(serve)
    conn,machine,runner,policy,exp=pipeline(tmp_path,target.url)
    policy,exp=bound(conn,machine,policy,exp,target.url)
    guard=NetworkRequestGuard(machine.settings,machine.session_id)
    broker=GuestSendAuthority(guard,'127.0.0.1')
    captures={}
    class Executor:
        def execute(self,e):
            env=envelope_for(e)
            if scenario=='scope': env=replace(env,target_url=target.url+'excluded').with_computed_hash()
            decision,_,_=bootstrap(tmp_path,broker,env,conn,monkeypatch)
            if scenario=='stop': machine.stop()
            if scenario=='channel': broker.close()
            captures['result']=observe(env,decision,chrome=find_chrome_executable())
            return SimulatedResult(e.experiment_id,'obs-'+e.experiment_id,'unknown','Real Browser receipt; no finding claim')
    runner._executor=Executor()
    try:
        runner.run(exp,target=Target.from_url(target.url),policy=policy,scopes=[(BudgetScope.SESSION,machine.session_id)])
        assert len(target.hits)==(1 if scenario in ('allowed','redirect','subresource') else 0), captures
        assert all(path=='/' for _,path in target.hits)
        assert captures['result']['body']==''
    finally:
        broker.close();target.close();conn.close()


@pytest.mark.parametrize('field,value',[('method','POST'),('tool_id','burp_controlled'),
    ('target_url','http://example.invalid/'),('target_url','http://127.0.0.1:8080/'),('headers',{'Cookie':'not-a-credential'})])
def test_unsupported_contract_is_rejected(tmp_path,field,value):
    conn,machine,runner,policy,exp=pipeline(tmp_path,'http://127.0.0.1:30000/')
    try:
        with pytest.raises(ValueError): validate_request(replace(envelope_for(exp),**{field:value}).with_computed_hash())
    finally: conn.close()


@pytest.mark.parametrize('tampered',[False,True])
def test_batched_integrity_still_hashes_guest_bytes(monkeypatch,tampered):
    import base64
    from pathlib import Path
    from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient, SupervisorArtifactTamperedError
    c=KaliGuestSupervisorClient(vm_config=None,cred_boundary=None,guest_root='/tmp/nova-test-12345678')
    root=Path(__file__).parents[1]
    files={'nova-browser-client':root/'guest/browser_client.py','cdp_client.py':root/'guest/cdp_client.py'}
    snapshot={k:base64.b64encode(p.read_bytes()).decode() for k,p in files.items()}
    if tampered: snapshot['cdp_client.py']=base64.b64encode(b'changed code').decode()
    monkeypatch.setattr(c,'_exec_vmrun',lambda *a:(0,'',''))
    monkeypatch.setattr(c,'read_guest_json',lambda *a:snapshot)
    if tampered:
        with pytest.raises(SupervisorArtifactTamperedError): c.verify_runtime_integrity(list(files))
    else:
        assert all(r.matched for r in c.verify_runtime_integrity(list(files)).values())


def test_browser_job_files_must_share_owned_job(tmp_path):
    from bugbounty_ai.guest.supervisor import InGuestSupervisor
    sup=InGuestSupervisor(state_dir=str(tmp_path/'state'),libexec_dir=str(tmp_path/'lib'))
    root=str(sup.jobs_dir/'job-12345678')
    args=['--request',root+'.envelope.json','--out',root+'.result.json','--authority-config',root+'.authority.json']
    assert 'nova-browser-client' in sup._validate_command('nova-browser-client',args)[1]
    for index,value in [(1,'/tmp/unowned.envelope.json'),(5,str(sup.jobs_dir/'job-87654321.authority.json'))]:
        modified=list(args);modified[index]=value
        with pytest.raises(ValueError):sup._validate_command('nova-browser-client',modified)


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1',reason='explicit real Kali Browser opt-in')
def test_real_kali_browser_counters(tmp_path,monkeypatch):
    from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner
    from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
    from bugbounty_ai.tools.kali_browser_transport import KaliBrowserTransport
    base=TerminalTaskRunner._build_default_supervisor_client()
    client=KaliGuestSupervisorClient(vm_config=base._vm_config,cred_boundary=base._cred_boundary,
        guest_root='/tmp/nova-browser-'+uuid.uuid4().hex,
        authority_bind_host=os.environ.get('NOVA_AUTHORITY_BIND_HOST','172.16.204.1'))
    client.deploy_artifacts()
    (tmp_path/'fixture').mkdir()
    fixture_conn,machine,_,_,_=pipeline(tmp_path/'fixture','http://127.0.0.1:30000/')
    fid='job-'+uuid.uuid4().hex
    ready=client._guest_jobs+'/fixture.ready.json';counts=client._guest_jobs+'/fixture.counts.json'
    try:
        client.start_job(conn=fixture_conn,session_id=machine.session_id,experiment_id='owned-fixture',
            tool_id='acceptance',action_type='fixture.setup',policy_hash='owned-fixture',
            program='nova-burp-fixture',job_id=fid,args=['--foreground','--ready-file',ready,
                '--counts-file',counts,'--path','/allowed,/redirect','--timeout','600','--max-requests','20'])
        port=client.read_guest_json(ready)['port']
        for scenario in ('allowed','scope','stop','channel','redirect','replay'):
            (tmp_path/scenario).mkdir()
            url=f'http://127.0.0.1:{port}/'+('redirect' if scenario=='redirect' else 'allowed')
            conn,machine,runner,policy,exp=pipeline(tmp_path/scenario,url)
            policy,exp=bound(conn,machine,policy,exp,url)
            transport=KaliBrowserTransport(supervisor_client=client,session_id=machine.session_id,conn=conn)
            transport._deployed=True
            transport._request_guard=NetworkRequestGuard(machine.settings,machine.session_id)
            captures={}
            class Executor:
                def execute(self,e):
                    env=envelope_for(e)
                    if scenario=='scope': env=replace(env,target_url=f'http://127.0.0.1:{port}/excluded').with_computed_hash()
                    if scenario=='stop': machine.stop()
                    with monkeypatch.context() as patch:
                        if scenario=='channel':
                            patch.setattr(GuestSendAuthority,'consume',lambda *a: {'allowed':False,'reason':'unavailable'})
                        captures['result']=transport._dispatch_leg(env)
                        if scenario=='replay':
                            with pytest.raises(Exception): transport._dispatch_leg(env)
                    return SimulatedResult(e.experiment_id,'obs-'+e.experiment_id,'unknown','Real Kali Browser receipt; no finding claim')
            runner._executor=Executor()
            before=client.read_guest_json(counts)['request_count']
            try:
                runner.run(exp,target=Target.from_url(url),policy=policy,scopes=[(BudgetScope.SESSION,machine.session_id)])
                after=client.read_guest_json(counts)
                delta=after['request_count']-before
                assert delta==(1 if scenario in ('allowed','redirect','replay') else 0),(scenario,delta,captures)
                assert captures.get('result'), 'Guest result must be authenticated, not an early test exception'
                assert all(r['path'] in ('/allowed','/redirect') for r in after['requests'])
                print({'environment':'REAL KALI CHROMIUM, no Burp','scenario':scenario,'target_hits':delta,
                       'delivery':captures['result']['delivery_state']})
            finally: conn.close()
    finally:
        client.cancel_job(fid,conn=fixture_conn,reason='owned Browser fixture finished');fixture_conn.close()
