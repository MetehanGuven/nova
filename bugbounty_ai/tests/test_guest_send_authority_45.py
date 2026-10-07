"""Real TLS and localhost counters; isolated DB. Worker identity injected on Mac."""
from dataclasses import replace
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import sqlite3
import threading
import uuid
from urllib.parse import urlsplit

import pytest

from bugbounty_ai.tests.test_network_wire_44 import CounterServer, pipeline, mutate
from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard
from bugbounty_ai.tools.guest_send_authority import GuestSendAuthority, canonical
from bugbounty_ai.tools.burp_envelope import build_multi_leg_execution_plan
from bugbounty_ai.guest.burp_client import execute_request_via_proxy
from bugbounty_ai.guest import send_authority_client as client
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.scope.guard import Target
from bugbounty_ai.scope.program import ProgramStore
from bugbounty_ai.research.experiment import clearance_id_for
from bugbounty_ai.research.executor import SimulatedResult
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.persistence.chat_migration import restore_pre_v17


def job(conn, envelope, job_id):
    identity = {"guest_boot_id": "isolated-worker", "pid": os.getpid(), "process_start_time": 123}
    conn.execute("""INSERT INTO remote_execution_jobs
        (job_id,session_id,experiment_id,tool_id,guest_identity,guest_boot_id,pid,process_start_time,
         command_contract_id,policy_hash,state,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'RUNNING','now','now')""",
        (job_id,envelope.session_id,envelope.experiment_id,envelope.tool_id,"owned",identity["guest_boot_id"],identity["pid"],123,"test",envelope.policy_hash))
    conn.commit()
    return identity


def bootstrap(tmp_path, broker, envelope, conn, monkeypatch):
    jid = "job-" + uuid.uuid4().hex
    config = broker.register(envelope, jid)
    identity = job(conn, envelope, jid)
    monkeypatch.setattr(client, "worker_identity", lambda: identity)
    config.update(certificate=str(broker.cert), cancel_marker=str(tmp_path / (jid + '.cancel')))
    path = tmp_path / (jid + '.json')
    path.write_text(json.dumps(config)); path.chmod(0o600)
    return client.LiveSendDecision(path, envelope), config, identity


def signed(config, identity):
    data = {"job_id":config["job_id"],"host_epoch":config["host_epoch"],"request_id":config["request_id"],
            "contract_hash":config["contract_hash"],"nonce":uuid.uuid4().hex + uuid.uuid4().hex, **identity}
    data['signature'] = hmac.new(bytes.fromhex(config['key']), canonical(data), hashlib.sha256).hexdigest()
    return data


@pytest.mark.parametrize('scenario', ['allowed','replay','scope','method','policy_mismatch','clearance_missing','revoked','stale','stop','emergency','global','budget','verification_error','lost_channel','expired','identity','redirect','unknown','two_leg_stop','epoch','concurrent_replay','wrong_key','audit_error','consume_reply_lost','approval_revoked','readonly_denied','readonly_missing','readonly_unrelated_denied','stop_after_decision','activation_valid','activation_partial','activation_identity','activation_signature','viewer_closed'])
def test_live_tls_decision_target_counts(tmp_path, scenario, monkeypatch):
    outside = CounterServer()
    def serve(handler):
        if scenario == 'unknown':
            handler.connection.shutdown(2); handler.connection.close(); return
        handler.send_response(302 if scenario == 'redirect' else 200)
        if scenario == 'redirect': handler.send_header('Location',outside.url)
        handler.end_headers(); handler.wfile.write(b'owned')
    target = CounterServer(serve)
    def forward(handler):
        parsed=urlsplit(handler.path)
        connection=http.client.HTTPConnection(parsed.hostname,parsed.port)
        try:
            connection.request(handler.command,parsed.path or '/')
            response=connection.getresponse(); body=response.read()
            handler.send_response(response.status); handler.end_headers(); handler.wfile.write(body)
        except Exception:
            handler.connection.shutdown(2); handler.connection.close()
        finally: connection.close()
    proxy=CounterServer(forward)
    conn,machine,runner,policy,experiment=pipeline(tmp_path,target.url)
    policy_hash=hashlib.sha256(repr(policy).encode()).hexdigest()
    policy=replace(policy, metadata={"lifecycle_state":"ACTIVE","compiled_policy_hash":policy_hash})
    ProgramStore(conn).save(policy)
    from bugbounty_ai.approval.gate import ApprovalGate
    from bugbounty_ai.core.actors import Actor
    experiment=replace(experiment,policy_hash=policy_hash,requires_approval=not scenario.startswith('readonly_'))
    if scenario != 'readonly_missing':
        ApprovalGate(conn,machine.session_id).grant(experiment.experiment_id,Actor.HUMAN)
    if scenario == 'two_leg_stop':
        experiment=replace(experiment,action_type='compare.resource_access')
    guard=NetworkRequestGuard(machine.settings,machine.session_id)
    broker=GuestSendAuthority(guard,'127.0.0.1')
    captures={}
    class Execute:
        def execute(self, exp):
            try:
                return self.run(exp)
            except Exception as exc:
                import traceback
                frames=traceback.extract_tb(exc.__traceback__)
                captures['error']=(type(exc).__name__,[(Path(f.filename).name,f.lineno) for f in frames])
                raise
        def run(self, exp):
            _,env,second=build_multi_leg_execution_plan(session_id=machine.session_id, experiment_id=exp.experiment_id,
                idempotency_key=exp.idempotency_key, compiled_policy_hash=exp.policy_hash, action_type=exp.action_type,
                leg1_url=target.url,leg2_url=target.url+'second' if scenario=='two_leg_stop' else '',
                clearance_id=clearance_id_for(machine.session_id,exp.experiment_id,exp.idempotency_key,exp.policy_hash))
            if scenario=='scope': env=replace(env,target_url=target.url+'excluded').with_computed_hash()
            if scenario=='policy_mismatch': env=replace(env,policy_hash=hashlib.sha256(b'other-compiled-policy').hexdigest()).with_computed_hash()
            if scenario=='clearance_missing': env=replace(env,clearance_id='not-a-granted-clearance').with_computed_hash()
            captures["validation"] = env.validate_content()[2].split(":")[0]
            decision,config,identity=bootstrap(tmp_path,broker,env,conn,monkeypatch)
            if scenario.startswith('activation_'):
                active=tmp_path/'activation.json'
                decision.config['activation']=str(active)
                activation={'job_id':config['job_id'],**identity}
                if scenario=='activation_identity': activation['pid']+=1
                activation['signature']=hmac.new(bytes.fromhex(config['key']),canonical(activation),hashlib.sha256).hexdigest()
                if scenario=='activation_signature': activation['signature']='invalid'
                active.write_text('{' if scenario=='activation_partial' else json.dumps(activation))
            if scenario=='readonly_unrelated_denied': ApprovalGate(conn,machine.session_id).deny('unrelated-experiment',Actor.HUMAN)
            if scenario in ('approval_revoked','readonly_denied'): ApprovalGate(conn,machine.session_id).deny(exp.experiment_id,Actor.HUMAN)
            if scenario in ('revoked','stale','stop','emergency','global'): mutate(machine.settings,machine.session_id,policy,scenario)
            if scenario=='viewer_closed':
                from bugbounty_ai.app.viewer_visibility import register, close
                register(machine.settings.db_path,machine.session_id)
                close(machine.settings.db_path,machine.session_id)
            if scenario=='method':
                # Actual requested bytes differ from registered envelope; not allowed.
                decision.envelope=replace(env,method='POST').with_computed_hash()
            if scenario=='budget': guard._budget.set_limit(BudgetScope.CALL,guard._key,LimitSet(call_limit=0))
            if scenario=='verification_error': monkeypatch.setattr(guard,'validate_current',lambda *a: (_ for _ in ()).throw(RuntimeError('unavailable')))
            if scenario=='identity': monkeypatch.setattr(client,'worker_identity',lambda: {**identity,'process_start_time':124})
            if scenario=='expired':
                original=broker.consume
                def delayed(data):
                    import time
                    result=original(data); time.sleep(.6); return result
                monkeypatch.setattr(broker,'consume',delayed)
            if scenario=='stop_after_decision':
                fresh=decision.is_fresh
                def stop_in_gap():
                    mutate(machine.settings,machine.session_id,policy,'stop')
                    return fresh()
                monkeypatch.setattr(decision,'is_fresh',stop_in_gap)
            if scenario=='wrong_key': decision.config['key']=uuid.uuid4().hex+uuid.uuid4().hex
            if scenario=='audit_error':
                original_audit=AuditLog.record
                def fail_commit(self, actor, action, *args, **kwargs):
                    if action=='network.guest_send_consumed': raise RuntimeError('Audit unavailable')
                    return original_audit(self, actor, action, *args, **kwargs)
                monkeypatch.setattr(AuditLog,'record',fail_commit)
            if scenario=='consume_reply_lost':
                original=broker.consume
                def lost(data):
                    original(data)
                    raise ConnectionError('Consume response lost')
                monkeypatch.setattr(broker,'consume',lost)
            if scenario=='lost_channel': config['port']=1; decision.config['port']=1
            if scenario=='epoch':
                replacement=GuestSendAuthority(guard,'127.0.0.1'); replacement.close()
            if scenario=='concurrent_replay':
                from concurrent.futures import ThreadPoolExecutor
                second_path=tmp_path/'concurrent.json';second_path.write_text(json.dumps(config));second_path.chmod(0o600)
                second_decision=client.LiveSendDecision(second_path,env)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futures=[pool.submit(execute_request_via_proxy, env, '127.0.0.1', proxy.server.server_port, d) for d in (decision,second_decision)]
                    results=[f.result() for f in futures]
                assert sum(r.get('status')=='EXECUTED' for r in results)==1
                assert guard._budget.get_usage(BudgetScope.CALL,guard._key).calls_used==1
                result=next(r for r in results if r.get('status')=='EXECUTED')
            else:
                result=execute_request_via_proxy(decision.envelope, proxy_port=proxy.server.server_port,authorize=decision)
            captures['result']=result
            if scenario=='allowed':
                broker.result(env.request_id,result['delivery_state'])
                assert conn.execute("SELECT result_state FROM network_send_permits WHERE request_id=?",(env.request_id,)).fetchone()[0]=='RESPONSE_RECEIVED'
                assert conn.execute("SELECT count(*) FROM audit_events WHERE session_id=? AND action='network.guest_send_result'",(machine.session_id,)).fetchone()[0]==1
            if scenario=='replay':
                assert not broker.consume(signed(config,identity))['allowed']
                replay=execute_request_via_proxy(env,proxy_port=proxy.server.server_port,authorize=client.LiveSendDecision(decision.path,env))
                assert replay.get('delivery_state')=='NOT_SENT'
            if scenario=='two_leg_stop':
                mutate(machine.settings,machine.session_id,policy,'stop')
                next_decision,_,_=bootstrap(tmp_path,broker,second,conn,monkeypatch)
                next_result=execute_request_via_proxy(second,proxy_port=proxy.server.server_port,authorize=next_decision)
                assert next_result['delivery_state']=='NOT_SENT'
            return SimulatedResult(exp.experiment_id,'obs-'+exp.experiment_id,result.get('outcome','unknown'),'owned counted result')
    runner._executor=Execute()
    try:
        outcome=runner.run(experiment,target=Target.from_url(target.url),policy=policy,scopes=[(BudgetScope.SESSION,machine.session_id)])
        assert 'result' in captures, (outcome,captures)
        expected=1 if scenario in ('allowed','readonly_missing','readonly_unrelated_denied','replay','redirect','unknown','two_leg_stop','concurrent_replay','stop_after_decision','activation_valid') else 0
        assert len(proxy.hits)==len(target.hits)==expected, (scenario,proxy.hits,target.hits,captures)
        assert outside.hits==[]
        if scenario=='unknown': assert captures['result']['delivery_state']=='UNKNOWN'
        if scenario in ('verification_error','audit_error'):
            assert guard._budget.get_usage(BudgetScope.CALL,guard._key).calls_used==0
            assert conn.execute("SELECT state FROM network_send_permits").fetchone()[0]=='DENIED'
        if scenario in ('policy_mismatch','clearance_missing'):
            assert captures['result']['delivery_state']=='NOT_SENT'
            assert conn.execute("SELECT state FROM network_send_permits").fetchone()[0]=='DENIED'
        assert AuditLog(conn).verify_chain()[0]
        if scenario=='stop_after_decision':
            events=AuditLog(conn).events()
            consumed=next(e.seq for e in events if e.action=='network.guest_send_consumed')
            stopped=next(e.seq for e in events if e.action=='session.stop.begin')
            assert consumed < stopped  # STOP occurred after GO, demonstrating the race.
        print({'scenario':scenario,'proxy_hits':len(proxy.hits),'target_hits':len(target.hits),'outside_hits':len(outside.hits)})
    finally:
        broker.close(); conn.close(); proxy.close(); target.close(); outside.close()


def test_audit_append_is_serialized_between_processes(tmp_path):
    import subprocess
    import sys
    path = tmp_path / 'audit.db'
    conn = db.connect(str(path))
    script = """import sys
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.core.actors import Actor
conn=db.connect(sys.argv[1])
for i in range(20): AuditLog(conn).record(Actor.SYSTEM,'isolated.concurrent')
conn.close()
"""
    workers = [subprocess.Popen([sys.executable, '-c', script, str(path)]) for _ in range(3)]
    assert all(worker.wait(timeout=20) == 0 for worker in workers)
    assert conn.execute('SELECT COUNT(*) FROM audit_events').fetchone()[0] == 60
    assert AuditLog(conn).verify_chain() == (True, None)
    conn.close()


def test_v16_upgrade_preserves_rows_and_rollback(tmp_path):
    path=tmp_path/'migration.db'
    conn=db.connect(str(path)); conn.execute("INSERT INTO chat_projects VALUES ('keep','Keep',NULL,NULL)")
    conn.execute('DROP TABLE network_send_permits'); conn.execute('DROP TABLE network_authority_epochs')
    conn.execute("UPDATE schema_meta SET value='16' WHERE key='schema_version'");conn.execute('PRAGMA user_version=16');conn.commit();conn.close()
    for _ in range(3):
        conn=db.connect(str(path)); assert conn.execute("SELECT name FROM chat_projects WHERE project_id='keep'").fetchone()[0]=='Keep';conn.close()
    backup=Path(str(path)+'.pre-v17.bak'); before=backup.read_bytes()
    conn=db.connect(str(path));conn.close();assert before==backup.read_bytes()
    restore_pre_v17(path)
    conn=sqlite3.connect(path);assert conn.execute('PRAGMA user_version').fetchone()[0]==16
    assert conn.execute("SELECT name FROM chat_projects WHERE project_id='keep'").fetchone()[0]=='Keep';conn.close()
    assert Path(str(path)+'.v17-rollback.bak').exists()


def test_job_intent_is_committed_before_guest_start(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from bugbounty_ai.guest.supervisor import InGuestSupervisor
    from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
    conn,machine,runner,policy,experiment=pipeline(tmp_path,'http://127.0.0.1:30000/')
    guest=InGuestSupervisor(tmp_path/'guest-state',tmp_path/'guest-libexec')
    sup=KaliGuestSupervisorClient(vm_config=SimpleNamespace(),cred_boundary=None,local_supervisor=guest)
    monkeypatch.setattr(sup,'verify_runtime_integrity',lambda *a,**kw: {})
    def start(jid):
        separate=db.connect(machine.settings.db_path)
        try: assert separate.execute('SELECT state FROM remote_execution_jobs WHERE job_id=?',(jid,)).fetchone()[0]=='STARTING'
        finally: separate.close()
        raise RuntimeError('Start delivery unknown')
    monkeypatch.setattr(guest,'start_job',start)
    try:
        with pytest.raises(RuntimeError,match='unknown'):
            sup.start_job(conn=conn,session_id=machine.session_id,experiment_id=experiment.experiment_id,
                tool_id='burp_controlled',action_type='observe.response',policy_hash='test-binding',program='nova-burp-client',args=[])
        assert conn.execute('SELECT state FROM remote_execution_jobs').fetchone()[0]=='STARTING'
    finally: conn.close()


def test_failed_v17_migration_is_atomic(tmp_path,monkeypatch):
    path=tmp_path/'failed.db'
    conn=db.connect(str(path)); conn.execute("INSERT INTO chat_projects VALUES ('keep','Keep',NULL,NULL)")
    conn.execute('DROP TABLE network_send_permits');conn.execute('DROP TABLE network_authority_epochs')
    conn.execute("UPDATE schema_meta SET value='16' WHERE key='schema_version'");conn.execute('PRAGMA user_version=16');conn.commit();conn.close()
    monkeypatch.setattr(db,'_SEND_SCHEMA','INVALID MIGRATION SQL;')
    with pytest.raises(sqlite3.Error): db.connect(str(path))
    conn=sqlite3.connect(path)
    try:
        assert conn.execute('PRAGMA user_version').fetchone()[0]==16
        assert conn.execute("SELECT name FROM chat_projects WHERE project_id='keep'").fetchone()[0]=='Keep'
        assert not conn.execute("SELECT name FROM sqlite_master WHERE name='network_send_permits'").fetchone()
    finally: conn.close()
    assert Path(str(path)+'.pre-v17.bak').exists()


def test_cancel_control_failure_revokes_job_before_attempt(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from bugbounty_ai.guest.supervisor import InGuestSupervisor
    from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
    from bugbounty_ai.tools.burp_envelope import build_multi_leg_execution_plan
    conn,machine,runner,policy,experiment=pipeline(tmp_path,'http://127.0.0.1:30000/')
    _,env,_=build_multi_leg_execution_plan(session_id=machine.session_id,experiment_id=experiment.experiment_id,
        idempotency_key=experiment.idempotency_key,compiled_policy_hash='test-binding',action_type='observe.response',
        leg1_url='http://127.0.0.1:30000/',clearance_id='test-clearance')
    jid='job-'+uuid.uuid4().hex
    job(conn,env,jid)
    sup=KaliGuestSupervisorClient(vm_config=SimpleNamespace(),cred_boundary=None,local_supervisor=InGuestSupervisor(tmp_path/'state',tmp_path/'libexec'))
    def offline(*a,**kw):
        assert conn.execute('SELECT state FROM remote_execution_jobs WHERE job_id=?',(jid,)).fetchone()[0]=='CANCEL_REQUESTED'
        raise RuntimeError('Control unavailable')
    monkeypatch.setattr(sup,'verify_runtime_integrity',offline)
    try:
        with pytest.raises(RuntimeError):sup.cancel_job(jid,conn=conn)
        assert conn.execute('SELECT state FROM remote_execution_jobs WHERE job_id=?',(jid,)).fetchone()[0]=='CANCEL_REQUESTED'
    finally:conn.close()
