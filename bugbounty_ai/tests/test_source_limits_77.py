"""Source provenance/constraints, durable counters, independent owned applications."""
from dataclasses import replace
from datetime import datetime, timezone, timedelta
import http.client
import json
import os
import sqlite3
import time
from types import SimpleNamespace
import pytest
from bugbounty_ai.scope.rules_acquisition import AcquisitionResult, AcquisitionStatus
from bugbounty_ai.scope.rules_extractor import DeterministicRulesExtractor
from bugbounty_ai.scope.request_constraints import source_limits
from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard, NetworkRequestDenied


def acquisition(text):
    import hashlib
    return AcquisitionResult(AcquisitionStatus.SUCCESS,'https://program.example/rules','https://program.example/rules',text,hashlib.sha256(text.encode()).hexdigest(),'text/plain','2026-10-08T00:00:00Z')


def test_explicit_source_constraints_and_missing_conflicts():
    text='\n'.join(['In scope','http://127.0.0.1:31000/object','Allowed actions','observe.response','Prohibited actions',
        'HTTP methods: GET','Minimum request interval: 500 ms','Maximum concurrent requests: 1','Total request budget: 8'])
    extract=lambda t:DeterministicRulesExtractor().extract(acquisition(t),'owned')
    c=extract(text)
    assert source_limits(c)==dict(methods=['GET'],min_interval_ms=500,max_concurrent=1,max_requests=8)
    assert not any(r.status.value=='UNSUPPORTED' for r in c.testing_rules)
    for changed in (text.replace('Total request budget: 8',''),text+'\nTotal request budget: 9',text.replace('requests: 1','requests: 2')):
        with pytest.raises(ValueError):source_limits(extract(changed))
    assert source_limits(extract('No numeric limits stated.')) is None
    unknown=extract(text+'\nOnly GET with conditional access after midnight')
    assert any(r.status.value=='UNSUPPORTED' for r in unknown.testing_rules)


def test_document_prose_does_not_grant_execution():
    from bugbounty_ai.scope.document_review import review_document
    result=acquisition('<html><header>All subdomains under false.example are in-scope.</header><section><p>All subdomains under owned.example are in-scope except:</p><ul><li>excluded.owned.example</li></ul><h3>Other product</h3><p>Do not access third-party accounts.</p><a href="https://elsewhere.example/policy">policy</a></section></html>')
    review=review_document(result)
    assert [(f['category'],f['value']) for f in review['facts']][:2]==[('in_scope','*.owned.example'),('out_of_scope','excluded.owned.example')]
    assert all(f['authority']=='source_observation_not_execution_permission' and f['content_hash']==result.content_hash for f in review['facts'])
    assert review['references'][0]['relationship']=='cross_origin_unverified'
    assert 'false.example' not in str(review)


@pytest.mark.parametrize('scenario,reason',[('allowed',None),('method','source_http_method'),('interval','source_request_interval'),('budget','source_request_budget'),('unknown','source_concurrency')])
def test_receiver_counts_for_durable_limits(tmp_path,scenario,reason):
    # Real HTTP receiver; only this limit validator is exercised, NOT Gates/Kali.
    from bugbounty_ai.tests.test_network_wire_44 import CounterServer
    receiver=CounterServer()
    conn=sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE network_send_permits(session_id,state,experiment_id,consumed_at,result_state)')
    guard=object.__new__(NetworkRequestGuard);guard.session_id='isolated'
    limits=dict(methods=['GET'],min_interval_ms=200,max_concurrent=1,max_requests=2)
    policy=SimpleNamespace(metadata={'account_environment':'KALI','execution_constraints':{'http':limits}})
    from urllib.parse import urlsplit
    port=urlsplit(receiver.url).port
    def send():
        guard.validate_request_limits(conn,policy,'HEAD' if scenario=='method' else 'GET','next')
        client=http.client.HTTPConnection('127.0.0.1',port)
        client.request('GET','/');client.getresponse().read();client.close()
    try:
        before=datetime.now(timezone.utc)-timedelta(seconds=2)
        if scenario!='method':
            send()
            conn.execute('INSERT INTO network_send_permits VALUES(?,?,?,?,?)',('isolated','CONSUMED','previous',before.isoformat(),'UNKNOWN' if scenario=='unknown' else 'RESPONSE_RECEIVED'))
        if scenario=='interval':conn.execute('UPDATE network_send_permits SET consumed_at=?',(datetime.now(timezone.utc).isoformat(),))
        if scenario=='budget':limits['max_requests']=1
        prior=len(receiver.hits)
        if reason:
            with pytest.raises(NetworkRequestDenied,match=reason):send()
            assert len(receiver.hits)==prior
        else:
            send();assert len(receiver.hits)==2
        assert len(receiver.hits)==(0 if scenario=='method' else 2 if scenario=='allowed' else 1)
    finally:receiver.close();conn.close()


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1',reason='owned Kali independent applications opt-in')
@pytest.mark.parametrize('variant,shape,expected', [('vulnerable','receipts','CONFIRMED'),('fixed','receipts','NO_FINDING'),('vulnerable','notebook','CONFIRMED'),('fixed','notebook','NO_FINDING'),('shared','notebook','INCONCLUSIVE'),('ambiguous','receipts','INCONCLUSIVE')])
def test_independent_kali_account_api(tmp_path,monkeypatch,variant,shape,expected):
    from bugbounty_ai.tests.test_kali_account_75 import test_real_kali_account_api
    # Reuse the production API/restart/replay/tampered-evidence harness, not the target generator.
    test_real_kali_account_api(tmp_path,monkeypatch,variant,shape,expected)


def test_pacing_occurs_before_job_and_stop_is_not_a_retry(tmp_path):
    from bugbounty_ai.persistence import db
    from bugbounty_ai.tests.test_network_wire_44 import pipeline
    from bugbounty_ai.core.actors import Actor,utc_now_iso
    from bugbounty_ai.tests.test_guest_send_authority_45 import job
    # Full schema/isolated state; pacing unit test, no Browser or target traffic.
    conn,machine,runner,policy,experiment=pipeline(tmp_path,'http://127.0.0.1:31000/')
    guard=NetworkRequestGuard(machine.settings,machine.session_id)
    limits=dict(methods=['GET'],min_interval_ms=100,max_concurrent=1,max_requests=8)
    constrained=replace(policy,metadata={**(policy.metadata or {}),'execution_constraints':{'http':limits}})
    try:
        conn.execute("INSERT INTO network_send_permits (request_id,job_id,session_id,experiment_id,action_group_id,leg_number,contract_hash,host_epoch,state,consumed_at,result_state) VALUES ('r','j',?,'previous','group',1,'hash','epoch','CONSUMED',?,'RESPONSE_RECEIVED')", (machine.session_id,utc_now_iso()))
        conn.commit()
        start=time.monotonic();guard.await_request_slot(constrained)
        assert time.monotonic()-start >= .55
        assert conn.execute('SELECT count(*) FROM network_send_permits').fetchone()[0]==1
        conn.execute("UPDATE network_send_permits SET result_state='UNKNOWN'");conn.commit()
        with pytest.raises(NetworkRequestDenied,match='source_concurrency'):guard.await_request_slot(constrained)
        machine.stop(actor=Actor.HUMAN)
        with pytest.raises(NetworkRequestDenied,match='operational_state'):guard.await_request_slot(constrained)
    finally:conn.close()


@pytest.mark.skipif(os.environ.get('NOVA_TEST_REAL_GUEST_BROWSER')!='1',reason='owned Kali live authority opt-in')
@pytest.mark.parametrize('scenario',['stop','emergency','source','approval'])
def test_independent_kali_revocation(tmp_path,monkeypatch,scenario):
    from bugbounty_ai.tests.test_kali_account_75 import test_real_kali_account_api
    test_real_kali_account_api(tmp_path,monkeypatch,scenario,'receipts','BLOCKED')


def test_html_navigation_and_exception_never_become_allowed_scope():
    from bugbounty_ai.tools.task_interpreter import TaskProposal,ProposalStatus,AIProviderKind
    html='<html><header><nav><h2>Scope</h2><p>navigation.example</p></nav></header><h2>Scope</h2><h3>owned.example</h3><p>Owned services. All subdomains under owned.example are in-scope except:</p><ul><li>excluded.owned.example</li></ul><h3>Another product</h3><footer>footer.example</footer></html>'
    c=DeterministicRulesExtractor().extract(acquisition(html),'owned')
    assert {(a.normalized_value,a.in_scope) for a in c.candidate_assets}=={('*.owned.example',True),('excluded.owned.example',False)}
    assert c.ambiguities  # Partial prose cannot be silently compiled as authority.
    p=TaskProposal(ProposalStatus.CLARIFICATION_REQUIRED,AIProviderKind.DETERMINISTIC_FALLBACK,'offline','', 'rules',candidate_policy=c).to_dict()
    assert p['candidate_policy']['in_scope']==['*.owned.example']
    assert p['candidate_policy']['out_of_scope']==['excluded.owned.example']


def test_guest_failure_diagnostic_is_categorical():
    from bugbounty_ai.guest.browser_client import safe_failure_diagnostic
    import secrets
    secret=secrets.token_urlsafe(24)
    r=safe_failure_diagnostic('authority',SimpleNamespace(failure_type='TimeoutError',failure_stage='tls_connect'),ValueError(secret))
    assert r=={'stage':'authority','authority_stage':'tls_connect','category':'TimeoutError'}
    assert secret not in str(r)
    r=safe_failure_diagnostic(secret,SimpleNamespace(failure_type=secret,failure_stage=secret),ValueError(secret))
    assert set(r.values())=={'unknown','verification_error'}
