"""Source-bound learning receipt. It grants no cross-account research permission."""
import json
from dataclasses import asdict
from .account_contract import digest, evidence_digest
from ..research.artifact import WebArtifactStore


def make_receipt(contract, artifacts, session_id, source_revision):
    for role,a in artifacts.items():
        expected=contract.public['object_url' if role=='owner_object' else 'identity_url']
        if a.status!=200 or a.truncated or a.source_url!=expected or a.final_url!=expected:
            raise ValueError('Incomplete learning response')
    owner=artifacts['owner_object']
    identity=artifacts['owner_identity']
    other=artifacts['other_identity']
    relation=json.loads(owner.body)
    owner_id=evidence_digest(identity.body,'identity_sha256')
    other_id=evidence_digest(other.body,'identity_sha256')
    if (owner.status!=200 or owner.truncated or not owner_id or not other_id or owner_id==other_id or
        relation.get('owner_sha256')!=owner_id or relation.get('private_record') is not True or not relation.get('record_sha256')):
        raise ValueError('Owned private object relation not established; research remains closed')
    return {'schema':'account-learning-v1','research_session_ref':session_id,'source_revision':source_revision,
        'contract_sha256':contract.sha256,'input_revision':contract.input_revision,'target':contract.public['object_url'],
        'owner_sha256':owner_id,'other_sha256':other_id,'record_sha256':relation['record_sha256'],
        'artifacts':{role:{'id':a.artifact_id,'sha256':digest(asdict(a))} for role,a in artifacts.items()}}


def validate_receipt(conn, receipt, contract_hash, source_revision, input_revision):
    if (not isinstance(receipt,dict) or receipt.get('schema')!='account-learning-v1' or
        receipt.get('contract_sha256')!=contract_hash or receipt.get('source_revision')!=source_revision or
        not input_revision or receipt.get('input_revision')!=input_revision):
        raise ValueError('Learning source or account contract changed')
    sid=receipt['research_session_ref']
    if conn.execute("SELECT 1 FROM approvals WHERE session_id=? AND status='DENIED'",(sid,)).fetchone():
        raise ValueError('Learning approval revoked')
    state=conn.execute('SELECT state FROM sessions WHERE session_id=?',(sid,)).fetchone()
    if not state or state[0] != 'RUNNING':
        raise ValueError('Learning session is stopped or unavailable')
    saved=conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='account.learning_completed' ORDER BY seq DESC LIMIT 1",(sid,)).fetchone()
    if not saved or json.loads(saved[0])!=receipt:
        raise ValueError('Learning receipt mismatch')
    if set(receipt['artifacts'])!={'owner_identity','owner_object','other_identity'}:
        raise ValueError('Incomplete learning evidence')
    for proof in receipt['artifacts'].values():
        a=WebArtifactStore(conn,sid).get(proof['id'])
        if a is None or digest(asdict(a))!=proof['sha256']:
            raise ValueError('Learning evidence changed')
    return receipt


def latest_receipt(conn, conversation_id, contract, source_revision):
    for row in conn.execute("SELECT result_json FROM chat_tasks WHERE conversation_id=? AND status='COMPLETED' ORDER BY rowid DESC",(conversation_id,)):
        receipt=json.loads(row[0]).get('learning')
        if receipt:
            try:return validate_receipt(conn,receipt,contract.sha256,source_revision,contract.input_revision)
            except (ValueError,KeyError,TypeError):continue
    return None
