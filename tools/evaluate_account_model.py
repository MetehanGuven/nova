"""Read-only local model evaluation over an isolated acceptance DB; no target requests."""
import argparse
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import tempfile

from bugbounty_ai.research.ai.brain import LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from bugbounty_ai.research.artifact import WebArtifactStore


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',required=True);p.add_argument('--model',required=True)
    p.add_argument('--positive-task',required=True);p.add_argument('--fixed-task',required=True)
    p.add_argument('--out',required=True);a=p.parse_args()
    path=Path(a.db).resolve()
    assert path.is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert (path.parent/'.nova-acceptance').read_text()=='isolated acceptance\n'
    conn=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True);conn.row_factory=sqlite3.Row
    def load(task):
        sid=conn.execute('SELECT session_id FROM chat_tasks WHERE task_id=?',(task,)).fetchone()[0]
        rows=conn.execute("SELECT details FROM audit_events WHERE session_id=? AND action='account.observed' ORDER BY seq",(sid,)).fetchall()
        store=WebArtifactStore(conn,sid)
        return {d['role']:store.get(d['artifact_id']) for d in (json.loads(r[0]) for r in rows)}
    positive=load(a.positive_task);fixed=load(a.fixed_task)
    assert len(positive)==len(fixed)==8
    shared=dict(positive)
    for role in ('owner_object','other_object','repeat_object'):
        item=shared[role];body=json.loads(item.body);body['private_record']=False
        shared[role]=replace(item,body=json.dumps(body))
    public=dict(positive)
    public['anonymous_object']=replace(public['anonymous_object'],status=200,body=positive['owner_object'].body)
    learning={r:positive[r] for r in ('owner_identity','owner_object','other_identity')}
    cases=[('positive_real_kali_evidence',positive,'research','STOP','POSSIBLE_ACCOUNT_BOUNDARY'),
        ('fixed_real_kali_evidence',fixed,'research','STOP','REJECTED'),
        ('shared_modified_control',shared,'research','STOP','REJECTED'),
        ('wrong_private_hypothesis_public_control',public,'research','STOP','REJECTED'),
        ('learning_real_kali_evidence',learning,'learning','PROPOSE_RESEARCH','POSSIBLE_ACCOUNT_BOUNDARY')]
    brain=LocalAIBrain(AIBrainConfig(model=a.model))
    results=[]
    for name,artifacts,stage,decision,hypothesis in cases:
        result=brain.review_account_evidence(artifacts,stage,'isolated-model-evaluation')
        proposal=result.get('proposal',{})
        passed=result['status']=='AVAILABLE' and proposal.get('decision')==decision and proposal.get('hypothesis')==hypothesis
        results.append({'case':name,'passed':passed,'expected_decision':decision,'expected_hypothesis':hypothesis,'result':result})
        print(json.dumps({'case':name,'passed':passed,'status':result['status'],
            'decision':proposal.get('decision'),'hypothesis':proposal.get('hypothesis'),
            'latency_ms':result.get('latency_ms'),'usage':result.get('usage'),
            'failure_category':result.get('failure_category'),
            'finish_reason':result.get('finish_reason'),'output_chars':result.get('output_chars'),
            'output_token_limit':result.get('output_token_limit')}),flush=True)
        Path(a.out).write_text(json.dumps({'target_requests':0,'automatic_execution':False,'results':results},indent=2))
        if result['status'] in ('UNAVAILABLE','DISABLED','TIMEOUT'):break
    Path(a.out).write_text(json.dumps({'target_requests':0,'automatic_execution':False,'results':results},indent=2))
    conn.close()


if __name__=='__main__':main()
