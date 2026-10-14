"""Learning receipt integrity and redaction, isolated data only."""
from dataclasses import replace
import json
import pytest
from bugbounty_ai.app.account_learning import make_receipt,validate_receipt
from bugbounty_ai.app.account_contract import AccountContract
from bugbounty_ai.core.redaction import redact
from bugbounty_ai.persistence.chat import clean
from bugbounty_ai.research.artifact import WebArtifact
from bugbounty_ai.tests.test_learned_account_81 import evidence


def sample(case='vulnerable'):
    public={'version':3,'identity_url':'http://127.0.0.1:32100/me','object_url':'http://127.0.0.1:32100/item','public_url':'http://127.0.0.1:32100/help',
        'identity_pointer':'/subject','record_pointer':'/record','authenticated_pointer':'/authenticated','record_owner_pointer':'/record/owner','record_private_pointer':'/record/private'}
    contract=AccountContract(public,{},input_revision='a'*64)
    observed=evidence(public,case=case)
    artifacts={r:WebArtifact(r,'s-owned','e-'+r,'http_response',a.source_url,a.final_url,'application/json',a.status,0,a.truncated,a.body,{},'2026-10-13T00:00:00Z') for r,a in observed.items() if r in ('owner_identity','owner_object','other_identity')}
    return contract,artifacts


def test_receipt_roundtrip_does_not_weaken_secret_redaction():
    c,a=sample();r=make_receipt(c,a,'s-owned','source')
    assert clean(redact(r))==r
    assert redact({'session_id':'authentication-session'})['session_id']=='***REDACTED***'
    assert set(r['artifacts'])=={'owner_identity','owner_object','other_identity'}
    assert 'synthetic test content' not in json.dumps(r)


@pytest.mark.parametrize('case',['same','shared','ownership','expired'])
def test_no_private_distinct_identity_no_learning_receipt(case):
    c,a=sample(case)
    with pytest.raises(ValueError):make_receipt(c,a,'s-owned','source')


def test_learning_redirect_rejected():
    c,a=sample();a['owner_object']=replace(a['owner_object'],final_url=c.public['public_url'])
    with pytest.raises(ValueError):make_receipt(c,a,'s-owned','source')


@pytest.mark.parametrize('source,revision',[('different','a'*64),('source','b'*64)])
def test_source_or_import_changed_before_db_or_send(source,revision):
    c,a=sample();r=make_receipt(c,a,'s-owned','source')
    with pytest.raises(ValueError):validate_receipt(None,r,c.sha256,source,revision)

@pytest.mark.parametrize('change',['none','deny','stop','tamper','other_denial'])
def test_persistent_receipt_veto_and_artifact_integrity(change):
    import sqlite3
    from dataclasses import asdict
    c,a=sample();r=make_receipt(c,a,'s-owned','source')
    conn=sqlite3.connect(':memory:');conn.row_factory=sqlite3.Row
    conn.executescript('CREATE TABLE approvals(session_id TEXT,status TEXT); CREATE TABLE sessions(session_id TEXT,state TEXT); CREATE TABLE audit_events(session_id TEXT,action TEXT,seq INTEGER,details TEXT);')
    conn.execute('CREATE TABLE web_artifacts('+','.join(k+' '+('INTEGER' if k in ('status','size','truncated') else 'TEXT') for k in asdict(next(iter(a.values()))))+')')
    for artifact in a.values():
        values=asdict(artifact);values['summary']=json.dumps(values['summary'])
        conn.execute('INSERT INTO web_artifacts VALUES('+','.join('?' for _ in values)+')',tuple(values.values()))
    conn.execute('INSERT INTO sessions VALUES (?,?)',('s-owned','RUNNING'))
    conn.execute('INSERT INTO audit_events VALUES (?,?,?,?)',('s-owned','account.learning_completed',1,json.dumps(r)))
    if change in ('deny','other_denial'):conn.execute('INSERT INTO approvals VALUES (?,?)',('s-owned' if change=='deny' else 's-unrelated','DENIED'))
    if change=='stop':conn.execute("UPDATE sessions SET state='STOPPING'")
    if change=='tamper':conn.execute("UPDATE web_artifacts SET body='{}' WHERE artifact_id='owner_object'")
    if change in ('none','other_denial'):assert validate_receipt(conn,r,c.sha256,'source',c.input_revision)==r
    else:
        with pytest.raises(ValueError):validate_receipt(conn,r,c.sha256,'source',c.input_revision)
    conn.close()
