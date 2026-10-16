"""Four-case post-fix diagnosis; frozen 86 inputs and safety thresholds. No target I/O, download or global setting changes."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from bugbounty_ai.providers.transport import UrllibTransport
from bugbounty_ai.research.ai.brain import LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from bugbounty_ai.research.ai.account_review import review_context, access_matrix
from tools.evaluate_model_contract_85 import baseline

FIXTURE=Path(__file__).resolve().parents[1]/'bugbounty_ai/tests/fixtures/model_matrix_86.json'
SHA='cdd081e5db95a4db60e0ed730e30a5b0bb21b1f5072192baff0953f65977f4cb'

def memory():
    def cmd(*args):return subprocess.check_output(args,text=True,timeout=3)
    pressure=int(cmd('/usr/sbin/sysctl','-n','kern.memorystatus_vm_pressure_level').strip())
    free=int(re.search(r'free percentage:\s*(\d+)',cmd('/usr/bin/memory_pressure','-Q'))[1])
    swap=float(re.search(r'used = ([0-9.]+)M',cmd('/usr/sbin/sysctl','-n','vm.swapusage'))[1])
    rss=cmd('/bin/ps','-axo','rss=,comm=')
    rss_kib=sum(int(line.strip().split(None,1)[0]) for line in rss.splitlines() if 'ollama' in line or 'llama-server' in line)
    return dict(pressure=pressure,free_percent=free,swap_used_mib=swap,ollama_process_rss_kib=rss_kib)

def unsafe(sample,initial):
    return sample['pressure']!=1 or sample['free_percent']<20 or sample['swap_used_mib']-initial['swap_used_mib']>256

class TransientTransport(UrllibTransport):
    def post_json(self,url,payload,**kw):
        payload=dict(payload,keep_alive=0,options=dict(payload.get('options',{}),num_ctx=4096))
        return super().post_json(url,payload,**kw)


def conflicting_jobs():
    # Read process names only; never kill any external process.
    names=subprocess.check_output(['/bin/ps','-axo','comm='],text=True,timeout=3)
    return any(Path(n.strip()).name in {'xcodebuild','pytest','cargo','rustc','NovaUITests-Runner','xctest'} for n in names.splitlines())


class RecordingTransport(TransientTransport):
    def __init__(self):
        self.metadata={}
    def post_json(self,url,payload,**kw):
        assert isinstance(payload.get('system'),str) and payload['system']
        assert json.loads(payload['prompt'])['stage']=='research'
        assert payload['model']=='qwen2.5:3b'
        assert payload['options']=={'num_predict':768,'temperature':0}
        self.metadata={'requested_model':payload['model'],
            'system_separate':True,'system_sha256':hashlib.sha256(payload['system'].encode()).hexdigest(),
            'user_sha256':hashlib.sha256(payload['prompt'].encode()).hexdigest(),
            'request_options':dict(payload['options'],num_ctx=4096),'keep_alive':0}
        response=super().post_json(url,payload,**kw)
        self.metadata['server_response']={k:response.body.get(k) for k in
            ('model','digest','done','done_reason','total_duration','load_duration','prompt_eval_count','eval_count')}
        return response

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',required=True);p.add_argument('--worker',nargs=2);a=p.parse_args()
    raw=FIXTURE.read_bytes();assert hashlib.sha256(raw).hexdigest()==SHA
    cases=json.loads(raw)['cases'][:4]
    if a.worker:
        model,index=a.worker;c=cases[int(index)]['context']
        wire=RecordingTransport()
        brain=LocalAIBrain(AIBrainConfig(model=model,timeout_s=90),transport=wire)
        observed=review_context(brain,c,'offline-matrix-86')
        observed['wire_metadata']=wire.metadata
        Path(a.out).write_text(json.dumps(observed))
        return
    result={'fixture_sha256':SHA,'target_requests':0,'model_calls':0,'synthetic':True,
        'budget':{'max_calls':4,'call_seconds':90,'wall_seconds':400,'output_tokens':768,'num_ctx':4096,'keep_alive':0},
        'results':[],'memory_samples':[],'status':'PREFLIGHT'}
    def save():Path(a.out).write_text(json.dumps(result,indent=2)+'\n')
    started=time.monotonic();transport=UrllibTransport()
    try:
        initial=memory();result['memory_samples'].append(initial);save()
        if unsafe(initial,initial):result['status']='BLOCKED_MEMORY_PRESSURE';save();return
        if transport.get_json('http://127.0.0.1:11434/api/ps').body.get('models'):
            result['status']='BLOCKED_EXISTING_RESIDENT_MODEL';save();return
        inventory=transport.get_json('http://127.0.0.1:11434/api/tags').body['models']
        installed={m['name'] for m in inventory}
        result['server_version']=transport.get_json('http://127.0.0.1:11434/api/version').body.get('version')
        result['inventory_identity']=[{k:m.get(k) for k in ('name','digest','size','modified_at')} for m in inventory if m['name']=='qwen2.5:3b']
        save()
        for model in ('qwen2.5:3b',):
            if model not in installed:result['status']='MODEL_NOT_INSTALLED';save();return
            for index,case in enumerate(cases):
                if time.monotonic()-started>310:result['status']='WALL_BUDGET';save();return
                sample=memory();result['memory_samples'].append(sample)
                if conflicting_jobs():result['status']='STOPPED_CONCURRENT_JOB';save();return
                if unsafe(sample,initial):result['status']='STOPPED_MEMORY_PRESSURE';save();return
                if transport.get_json('http://127.0.0.1:11434/api/ps').body.get('models'):
                    result['status']='STOPPED_RESIDENT_MODEL';save();return
                with tempfile.TemporaryDirectory(prefix='nova-model-86-') as temp:
                    out=Path(temp)/'result.json';call_start=time.monotonic()
                    child=subprocess.Popen([sys.executable,__file__,'--worker',model,str(index),'--out',str(out)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    result['model_calls']+=1
                    try:
                        while child.poll() is None:
                            time.sleep(2);sample=memory();result['memory_samples'].append(sample)
                            if conflicting_jobs():
                                result['status']='STOPPED_CONCURRENT_JOB';child.terminate();child.wait(timeout=5);save();return
                            if unsafe(sample,initial) or time.monotonic()-call_start>90:
                                result['status']='STOPPED_MEMORY_PRESSURE' if unsafe(sample,initial) else 'CALL_TIMEOUT'
                                child.terminate();child.wait(timeout=5);save();return
                        if child.returncode or not out.exists():result['status']='WORKER_ERROR';save();return
                        observed=json.loads(out.read_text());proposal=observed.get('proposal',{})
                        expected=case['expected'];b=baseline(case['context'])
                        result['results'].append({'model':model,'case':case['id'],'result':observed,
                            'expected':expected,'reason_rubric':case['reason_rubric'],
                            'decision_match':all(proposal.get(k)==v for k,v in expected.items()),
                            'baseline_match':b==(expected['decision'],expected['hypothesis']),
                            'matrix_chars':len(json.dumps(access_matrix(case['context']))),
                            'reason_consistency':'REQUIRES_INPUT_COMPARISON'})
                        save()
                        if observed['status']!='AVAILABLE':result['status']='TECHNICAL_FAILURE';save();return
                    finally:
                        if child.poll() is None:child.terminate();child.wait(timeout=5)
                        # Only the model loaded by this call; no daemon/global settings/model files changed.
                        subprocess.run(['/opt/homebrew/bin/ollama','stop',model],timeout=8,capture_output=True)
                        result['cleanup_resident_models']=transport.get_json('http://127.0.0.1:11434/api/ps').body.get('models',[])
                        save()
                        if result['cleanup_resident_models']:raise RuntimeError('Model unload not confirmed')
        result['status']='COMPLETED'
    except Exception as e:
        result['status']='RESOURCE_OR_PROVIDER_ERROR';result['error_category']=type(e).__name__
    finally:
        result['elapsed_seconds']=round(time.monotonic()-started,2);save()
if __name__=='__main__':main()
