"""One-shot, manually reviewed Phi diagnosis. No production configuration changes."""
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

MODEL = 'phi4-mini:3.8b-q4_K_M'
ORDER = (0, 2, 1, 3)


def phi_payload(payload):
    """Explicit Microsoft chat delimiters; bypass the package's broken no-tools template."""
    if payload.get('model') != MODEL or payload.get('options') != {'num_predict':768,'temperature':0}:
        raise ValueError('Unexpected model or sampling contract')
    system, user = payload.get('system'), payload.get('prompt')
    if not isinstance(system, str) or not system or not isinstance(user, str) or not user:
        raise ValueError('Both roles required')
    if '<|' in system or '<|' in user:
        raise ValueError('Embedded chat delimiter')
    result = dict(payload)
    result.pop('system')
    result.update(raw=True, keep_alive=0,
                  prompt='<|system|>'+system+'<|end|><|user|>'+user+'<|end|><|assistant|>',
                  options=dict(payload['options'],num_ctx=4096))
    return result


class PhiTransport(UrllibTransport):
    def __init__(self, wire_path):
        self.metadata = {}
        self.wire_path = wire_path

    def post_json(self, url, payload, **kwargs):
        assert url == 'http://localhost:11434/api/generate' or url == 'http://127.0.0.1:11434/api/generate'
        wire = phi_payload(payload)
        self.metadata = {'requested_model':MODEL,'provider_roles_separate':True,
            'wire_mode':'raw_canonical_phi_chat','system_sha256':hashlib.sha256(payload['system'].encode()).hexdigest(),
            'user_sha256':hashlib.sha256(payload['prompt'].encode()).hexdigest(),
            'rendered_sha256':hashlib.sha256(wire['prompt'].encode()).hexdigest(),
            'request_options':wire['options'],'keep_alive':0}
        self.wire_path.write_text(json.dumps(self.metadata,indent=2)+'\n')
        response = super().post_json(url,wire,**kwargs)
        self.metadata['server_response'] = {k:response.body.get(k) for k in
            ('model','digest','done','done_reason','total_duration','load_duration','prompt_eval_count','eval_count')}
        self.wire_path.write_text(json.dumps(self.metadata,indent=2)+'\n')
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
    parser.add_argument('--gates',default='/tmp/nova-91-gates')
    args=parser.parse_args();out=Path(args.out)
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest()==SHA
    cases=json.loads(FIXTURE.read_text())['cases']
    if args.worker is not None:
        wire=PhiTransport(Path(str(out)+'.wire'))
        brain=LocalAIBrain(AIBrainConfig(model=MODEL,timeout_s=90),transport=wire)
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
       'latest_start_seconds':310,'num_ctx':4096,'output_tokens':768,'temperature':0,'retry':False},
       'case_order':[cases[i]['id'] for i in ORDER]}
    def save():out.write_text(json.dumps(r,indent=2)+'\n')
    started=time.monotonic();transport=UrllibTransport()
    initial=sample('prelaunch');r['samples'].append(initial);save()
    try:
        if unsafe(initial,initial) or initial['conflicting_jobs'] or initial['active_vm'] or initial['resident_models']:
            r['status']='BLOCKED_PREFLIGHT';return
        package=json.loads((out.parent/'MODEL_EVALUATION_91_PHI_PACKAGE.json').read_text())
        inventory=transport.get_json('http://127.0.0.1:11434/api/tags').body['models']
        r['inventory_identity']=[m for m in inventory if m['name']==MODEL]
        assert len(r['inventory_identity'])==1
        assert r['inventory_identity'][0]['digest']==package['package'][0]['digest']
        r['server_version']=transport.get_json('http://127.0.0.1:11434/api/version').body['version']
        r['source_sha256']={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in
            ('tools/evaluate_phi_91.py','bugbounty_ai/research/ai/account_review.py',
             'bugbounty_ai/providers/ollama_provider.py')}
        save()
        for index in ORDER:
            if time.monotonic()-started>310:r['status']='WALL_BUDGET';return
            s=sample('before_call');r['samples'].append(s)
            if unsafe(s,initial):r['status']='STOPPED_MEMORY_PRESSURE';return
            if s['conflicting_jobs'] or s['active_vm']:r['status']='STOPPED_CONCURRENT_JOB';return
            if s['resident_models']:r['status']='BLOCKED_RESIDENT_MODEL';return
            with tempfile.TemporaryDirectory(prefix='nova-phi-91-') as temp:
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
