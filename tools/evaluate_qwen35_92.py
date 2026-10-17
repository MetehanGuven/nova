"""One-shot, manually reviewed Qwen3.5 diagnosis. No production configuration changes."""
import argparse
import datetime
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bugbounty_ai.providers.transport import UrllibTransport
from bugbounty_ai.research.ai.brain import LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from bugbounty_ai.research.ai.account_review import review_context
from tools.evaluate_diagnosis_87 import FIXTURE, SHA, memory, unsafe, conflicting_jobs

MODEL = 'qwen3.5:4b-q4_K_M'
OPTIONS = {'num_ctx':4096,'num_predict':1024,'temperature':0.7,'top_p':0.8,
           'top_k':20,'min_p':0.0,'presence_penalty':1.5,'repeat_penalty':1.0,'seed':92}
ORDER = (0, 2, 1, 3)


def qwen_payload(payload):
    """Experiment-only, fixed non-thinking configuration; preserve production text/schema."""
    if payload.get('model') != MODEL or payload.get('options') != {'num_predict':1024,'temperature':0}:
        raise ValueError('Unexpected model or production request')
    for role in ('system','prompt'):
        if not isinstance(payload.get(role),str) or not payload[role] or '<|' in payload[role]:
            raise ValueError('Missing role or embedded chat delimiter')
    return dict(payload,think=False,keep_alive=0,truncate=False,options=dict(OPTIONS))


class QwenTransport(UrllibTransport):
    def __init__(self, wire_path):
        self.metadata = {}
        self.wire_path = wire_path

    def post_json(self, url, payload, **kwargs):
        assert url in ('http://localhost:11434/api/generate','http://127.0.0.1:11434/api/generate')
        wire=qwen_payload(payload)
        self.metadata={'requested_model':MODEL,'wire_mode':'native_qwen3.5_renderer',
            'provider_roles_separate':True,'think':False,'truncate':False,'keep_alive':0,
            'system_sha256':hashlib.sha256(payload['system'].encode()).hexdigest(),
            'user_sha256':hashlib.sha256(payload['prompt'].encode()).hexdigest(),
            'schema_sha256':hashlib.sha256(json.dumps(payload['format'],sort_keys=True).encode()).hexdigest(),
            'request_options':wire['options']}
        self.wire_path.write_text(json.dumps(self.metadata,indent=2)+'\n')
        response=super().post_json(url,wire,**kwargs)
        body=response.body
        thinking=body.get('thinking','')
        self.metadata['thinking']={'chars':len(thinking),'sha256':hashlib.sha256(thinking.encode()).hexdigest(),
                                   'separate_from_final_response':True}
        self.metadata['final_response']=body.get('response','')
        self.metadata['server_response']={k:body.get(k) for k in
            ('model','digest','done','done_reason','total_duration','load_duration',
             'prompt_eval_count','prompt_eval_duration','eval_count','eval_duration')}
        self.wire_path.write_text(json.dumps(self.metadata,indent=2)+'\n')
        if body.get('model') != MODEL:
            from bugbounty_ai.providers.errors import ProviderError
            raise ProviderError('Unexpected server model identity')
        return response


def sample(phase):
    import re
    d = memory()
    d.update(phase=phase, timestamp=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=3))).isoformat(),
             monotonic=time.monotonic())
    raw=subprocess.check_output(['/usr/bin/vm_stat'],text=True,timeout=3)
    d['vm_stat']={k.strip().strip('"'):int(v) for k,v in re.findall(r'^([^:\n]+):\s+(\d+)\.',raw,re.M)}
    d['page_size']=int(re.search(r'page size of (\d+)',raw)[1])
    d['conflicting_jobs']=conflicting_jobs()
    names=subprocess.check_output(['/bin/ps','-axo','comm='],text=True,timeout=3)
    d['active_vm']=any(Path(n.strip()).name=='vmware-vmx' for n in names.splitlines())
    d['resident_models']=UrllibTransport().get_json('http://127.0.0.1:11434/api/ps').body.get('models',[])
    return d


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--out',required=True)
    parser.add_argument('--baseline',action='store_true')
    parser.add_argument('--worker',type=int)
    parser.add_argument('--gates',default='/tmp/nova-92-gates')
    args=parser.parse_args();out=Path(args.out)
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest()==SHA
    cases=json.loads(FIXTURE.read_text())['cases']
    if args.worker is not None:
        wire=QwenTransport(Path(str(out)+'.wire'))
        brain=LocalAIBrain(AIBrainConfig(model=MODEL,timeout_s=90,max_output_tokens=1024),transport=wire)
        observed=review_context(brain,cases[args.worker]['context'],'offline-matrix-86')
        observed['wire_metadata']=wire.metadata
        out.write_text(json.dumps(observed))
        return
    if args.baseline:
        assert not out.exists(), 'Never overwrite or retry a recorded baseline'
        r={'status':'BASELINE','samples':[]};started=time.monotonic()
        while True:
            s=sample('baseline');r['samples'].append(s)
            if unsafe(s,r['samples'][0]) or s['conflicting_jobs'] or s['active_vm'] or s['resident_models']:
                r['status']='BLOCKED_BASELINE'
            elif s['monotonic']-r['samples'][0]['monotonic']>=60:r['status']='BASELINE_PASSED'
            out.write_text(json.dumps(r,indent=2)+'\n')
            print(s['timestamp'],s['pressure'],s['free_percent'],r['status'],flush=True)
            if r['status']!='BASELINE':return
            time.sleep(5)
    assert not out.exists(), 'No automatic retry or overwrite'
    baseline_path=out.with_name(out.stem+'_BASELINE.json')
    base=json.loads(baseline_path.read_text())
    assert base['status']=='BASELINE_PASSED' and time.monotonic()-base['samples'][-1]['monotonic']<90
    gates=Path(args.gates);gates.mkdir(exist_ok=True)
    assert not list(gates.iterdir()), 'Review gates must be fresh'
    r={'status':'PREFLIGHT','fixture_sha256':SHA,'model':MODEL,'target_requests':0,'model_calls':0,
       'results':[],'samples':[],'budget':{'max_calls':4,'call_seconds':90,'wall_start_budget_seconds':400,
       'latest_start_seconds':310,'num_ctx':4096,'output_tokens':1024,'temperature':0.7,'think':False,'options':OPTIONS,'retry':False},
       'case_order':[cases[i]['id'] for i in ORDER]}
    def save():out.write_text(json.dumps(r,indent=2)+'\n')
    started=time.monotonic();transport=UrllibTransport()
    initial=sample('prelaunch');r['samples'].append(initial);save()
    try:
        if unsafe(initial,initial) or initial['conflicting_jobs'] or initial['active_vm'] or initial['resident_models']:
            r['status']='BLOCKED_PREFLIGHT';return
        package=json.loads((out.parent/'MODEL_EVALUATION_92_QWEN35_PACKAGE.json').read_text())
        inventory=transport.get_json('http://127.0.0.1:11434/api/tags').body['models']
        r['inventory_identity']=[m for m in inventory if m['name']==MODEL]
        assert len(r['inventory_identity'])==1
        assert r['inventory_identity'][0]['digest']==package['package'][0]['digest']
        r['server_version']=transport.get_json('http://127.0.0.1:11434/api/version').body['version']
        r['source_sha256']={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in
            ('tools/evaluate_qwen35_92.py','bugbounty_ai/research/ai/account_review.py',
             'bugbounty_ai/providers/ollama_provider.py')}
        plan=out.parent/'MODEL_EVALUATION_92_PLAN.json'
        r['plan_sha256']=hashlib.sha256(plan.read_bytes()).hexdigest()
        show=transport.post_json('http://127.0.0.1:11434/api/show',{'model':MODEL}).body
        assert hashlib.sha256(show['template'].encode()).hexdigest()==package['template_sha256']
        assert False in show['thinking']['values']
        save()
        for index in ORDER:
            if time.monotonic()-started>310:r['status']='WALL_BUDGET';return
            s=sample('before_call');r['samples'].append(s)
            if unsafe(s,initial):r['status']='STOPPED_MEMORY_PRESSURE';return
            if s['conflicting_jobs'] or s['active_vm']:r['status']='STOPPED_CONCURRENT_JOB';return
            if s['resident_models']:r['status']='BLOCKED_RESIDENT_MODEL';return
            with tempfile.TemporaryDirectory(prefix='nova-qwen35-92-') as temp:
                path=Path(temp)/'worker.json';call_start=time.monotonic()
                child=subprocess.Popen([sys.executable,__file__,'--worker',str(index),'--out',str(path)],
                                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                r['model_calls']+=1;r['status']='RUNNING';save()
                try:
                    while child.poll() is None:
                        time.sleep(2);s=sample('experiment');r['samples'].append(s);save()
                        if unsafe(s,initial):r['status']='STOPPED_MEMORY_PRESSURE';return
                        if s['conflicting_jobs'] or s['active_vm']:r['status']='STOPPED_CONCURRENT_JOB';return
                        if time.monotonic()-call_start>90:r['status']='CALL_TIMEOUT';return
                    if child.returncode or not path.exists():r['status']='WORKER_ERROR';return
                    observed=json.loads(path.read_text());case=cases[index]
                    r['results'].append({'case':case['id'],'result':observed,'expected':case['expected'],
                        'reason_rubric':case['reason_rubric'],'assessment':'PENDING'})
                    if observed['status']!='AVAILABLE':r['status']='TECHNICAL_FAILURE';return
                finally:
                    if child.poll() is None:
                        child.terminate()
                        try:child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            child.kill();child.wait(timeout=5)
                    wire_path=Path(str(path)+'.wire')
                    if wire_path.exists():r.setdefault('wire_attempts',[]).append(json.loads(wire_path.read_text()))
                    subprocess.run(['/opt/homebrew/bin/ollama','stop',MODEL],timeout=8,capture_output=True,check=True)
                    r['cleanup_resident_models']=transport.get_json('http://127.0.0.1:11434/api/ps').body.get('models',[])
                    save()
                    if r['cleanup_resident_models']:raise RuntimeError('Unload not confirmed')
            r['status']='AWAITING_EVIDENCE_REVIEW';save()
            gate=gates/(cases[index]['id']+'.json')
            print('AWAITING_EVIDENCE_REVIEW',cases[index]['id'],flush=True)
            while not gate.exists():
                if time.monotonic()-started>310:r['status']='REVIEW_BUDGET';return
                time.sleep(0.25)
            verdict=json.loads(gate.read_text());r['results'][-1]['assessment']=verdict;save()
            if verdict.get('pass') is not True:r['status']='STOPPED_CRITICAL_INTERPRETATION';return
        r['status']='COMPLETED'
    except Exception as exc:
        r['status']='RESOURCE_OR_PROVIDER_ERROR';r['error_category']=type(exc).__name__
    finally:
        r['elapsed_seconds']=round(time.monotonic()-started,2);save()
        recovery=time.monotonic()
        while time.monotonic()-recovery<30:
            r['samples'].append(sample('recovery'));save();time.sleep(2)
        print(r['status'],r['model_calls'],r['elapsed_seconds'],flush=True)


if __name__=='__main__':main()
