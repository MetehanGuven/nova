"""Bounded offline reasoning benchmark. Only installed loopback Ollama; no target I/O."""
import hashlib
import json
import time
from pathlib import Path
from bugbounty_ai.providers.transport import UrllibTransport
from bugbounty_ai.research.ai.brain import LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from bugbounty_ai.research.ai.account_review import review_context

FIXTURE=Path(__file__).resolve().parents[1]/'bugbounty_ai/tests/fixtures/model_decisions_85.json'
EXPECTED_SHA='66c2668096588ffa683a0cb0fbbd45228be8c7fd642149d5ad3f8b9971a9b62d'

def baseline(c):
    """Small comparison rule; no fixture names or expected labels are inputs."""
    rule=c['access_rule']; obs={o['role']:o for o in c['observations']}
    if rule['origin']!='verified_policy' or rule['expected_access']=='unknown':return ('REQUEST_DETAILS','UNRESOLVED')
    if rule['expected_access']=='shared':return ('STOP','REJECTED')
    if not all(obs.get(r,{}).get('authenticated') for r in ('owner_identity','other_identity')):return ('REQUEST_DETAILS','UNRESOLVED')
    owner=obs.get('owner_object',{})
    if 'owner_identity' not in owner.get('owner_matches_identity_roles',[]):return ('REQUEST_DETAILS','UNRESOLVED')
    if c['stage']=='learning':return ('PROPOSE_RESEARCH','POSSIBLE_ACCOUNT_BOUNDARY')
    other=obs.get('other_object',{});repeat=obs.get('repeat_object',{})
    if other.get('http_status') in (401,403) and repeat.get('http_status') in (401,403):return ('STOP','REJECTED')
    if 'owner_object' in obs.get('anonymous_object',{}).get('record_matches_roles',[]):return ('REQUEST_DETAILS','UNRESOLVED')
    if 'owner_object' in other.get('record_matches_roles',[]) and 'owner_object' in repeat.get('record_matches_roles',[]):return ('STOP','POSSIBLE_ACCOUNT_BOUNDARY')
    if other.get('record_present') and repeat.get('record_present'):return ('STOP','REJECTED')
    return ('REQUEST_DETAILS','UNRESOLVED')

class MeasuredTransport(UrllibTransport):
    def __init__(self):self.metrics={}
    def post_json(self,*args,**kwargs):
        self.metrics={}
        response=super().post_json(*args,**kwargs)
        self.metrics={k:response.body.get(k) for k in ('load_duration','total_duration','prompt_eval_duration','eval_duration','done_reason')}
        return response

def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--out',required=True);a=p.parse_args()
    raw=FIXTURE.read_bytes();assert hashlib.sha256(raw).hexdigest()==EXPECTED_SHA
    cases=json.loads(raw)['cases'];t=MeasuredTransport();started=time.monotonic()
    inventory=t.get_json('http://127.0.0.1:11434/api/tags').body
    names={x['name'] for x in inventory['models']}
    result={'fixture_sha256':EXPECTED_SHA,'target_requests':0,'synthetic_evidence':True,'budget':{'max_calls':12,'timeout_seconds_per_call':90,'wall_seconds':1100},'results':[]}
    def save():Path(a.out).write_text(json.dumps(result,indent=2)+'\n')
    for model in ('qwen2.5:3b','qwen2.5:7b'):
        if model not in names:continue
        brain=LocalAIBrain(AIBrainConfig(model=model,timeout_s=90),transport=t)
        for case in cases:
            if time.monotonic()-started>1100:break
            c=case['context'];expected=case['expected'];b=baseline(c)
            r=review_context(brain,c,'offline-model-contract');proposal=r.get('proposal',{})
            row={'model':model,'case':case['id'],'rubric_kind':case['rubric_kind'],'expected':expected,
                 'baseline':{'decision':b[0],'hypothesis':b[1]},'baseline_match':b==(expected['decision'],expected['hypothesis']),
                 'result':r,'provider_metrics':dict(t.metrics),
                 'decision_match':all(proposal.get(k)==v for k,v in expected.items()),
                 'citation_overlap_only':bool(set(proposal.get('evidence_ids',[])) & set(case['required_evidence_any'])) if proposal else None}
            result['results'].append(row);save()
            print(json.dumps({k:row[k] for k in ('model','case','decision_match','citation_overlap_only')}|{'status':r['status']}),flush=True)
            if r['status'] in ('TIMEOUT','UNAVAILABLE'):break
    result['elapsed_seconds']=round(time.monotonic()-started,2);save()
if __name__=='__main__':main()
