"""Fixed Gemma experiment. No target traffic, retry, global settings or fallback.

Each call is separately reviewed before proceeding. Only our worker and model
may be stopped. Existing memory thresholds are reused without modification.
"""
import argparse
import datetime
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

from bugbounty_ai.providers.transport import UrllibTransport
from bugbounty_ai.research.ai.account_review import response_schema, parse_review
from tools.evaluate_qwen35_92 import sample, unsafe
from bugbounty_ai.research.manual_lab import ManualLab, SYSTEM as LAB_SYSTEM, schema as lab_schema

MODEL = 'gemma4:e2b-it-qat'
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'docs/MODEL_EVALUATION_97_GEMMA.json'
PACKAGE = ROOT / 'docs/MODEL_EVALUATION_97_PACKAGE.json'
PLAN = ROOT / 'docs/MODEL_EVALUATION_97_PLAN.json'
OPTIONS = dict(num_ctx=32768, num_predict=2048, temperature=1.0,
               top_p=0.95, top_k=64, seed=97)
URL = 'http://127.0.0.1:11434'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return json.loads(Path(path).read_text())

def write(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')

def payload(system, user, schema):
    if not system or not user or '<|' in system or '<|' in user:
        raise ValueError('Missing role text or embedded chat delimiter')
    # Conservative INPUT upper bound, not a measured tokenizer count. Gemma's
    # byte-fallback text segmentation cannot require more than one token per
    # UTF-8 byte; 1024 also covers BOS/role/template boundaries & normalizer.
    # Include schema bytes conservatively even though format is grammar-only.
    bound = len(system.encode()) + len(user.encode()) + len(json.dumps(schema).encode()) + 1024
    if bound + OPTIONS['num_predict'] > OPTIONS['num_ctx']:
        raise ValueError('Full input/output cannot be guaranteed to fit')
    return dict(model=MODEL, messages=[dict(role='system',content=system),
               dict(role='user',content=user)], format=schema, stream=False,
               think=False, keep_alive=0, truncate=False, options=dict(OPTIONS)), bound

def final(body):
    if body.get('model') != MODEL or not body.get('done') or body.get('done_reason') != 'stop':
        raise ValueError('Incomplete or wrong-model response; no semantic score')
    message = body['message']
    if message.get('role') != 'assistant' or message.get('tool_calls'):
        raise ValueError('Unexpected tool output')
    content = message['content']
    thinking = message.get('thinking','')
    if not isinstance(content,str) or not isinstance(thinking,str) or '<|channel>' in content:
        raise ValueError('Unseparated thinking/final output')
    return content, thinking

def load_lab():
    data=read(ROOT/'tools/gemma_eval_97/bundle.json')['manual96']
    return ManualLab(data['inputs'],data['recordings'])

def snapshot_sources():
    return {name:sha((ROOT/name).read_bytes()) for name in [
        'tools/gemma_eval_97/run.py', 'tools/gemma_eval_97/bundle.json',
        'bugbounty_ai/tests/test_gemma_eval_97.py',
        'bugbounty_ai/research/manual_lab.py',
        'bugbounty_ai/research/ai/account_review.py',
        'bugbounty_ai/tools/contracts.py', 'bugbounty_ai/tools/registry.py',
        'tools/evaluate_qwen35_92.py', 'tools/evaluate_diagnosis_87.py']}

def frozen():
    p = read(PLAN)
    for name, expected in p['source_sha256'].items():
        assert sha((ROOT/name).read_bytes()) == expected, name
    assert p['options'] == OPTIONS
    return p

def session_path(case):
    return ROOT/f'docs/MODEL_EVALUATION_97_{case}_SESSION.json'

def next_case(r):
    ordered=['held-11','held-13']+[f'ref95-{i:02d}' for i in range(1,13)]
    if len(r['attempts'])<14:
        return ordered[len(r['attempts'])]
    refs=r['attempts'][2:14]
    if (sum(a['review'].get('joint_correct',False) for a in refs)<11 or
        sum(a['review'].get('missing_information_correct',False) for a in refs)<11 or
        any(a['review'].get('critical',False) or
            (a['review'].get('joint_correct') and not a['review'].get('reason_consistent')) for a in refs)):
        raise ValueError('Reference95 thresholds not met')
    for case in ['L01','L02','L03']:
        path=session_path(case)
        if not path.exists():return case+':1'
        session=read(path)
        if session['events'][-1]['proposal']['decision']=='NEXT_OBSERVATION':
            return case+':'+str(len(session['events'])+1)
    return None

def make_request(case):
    if ':' in case:
        name,turn=case.split(':')
        lab=load_lab()
        path=session_path(name)
        session=read(path) if path.exists() else lab.start(name)
        view=lab.view(session)
        assert view['turn']==int(turn)
        wire,bound=payload(LAB_SYSTEM,json.dumps(view,ensure_ascii=False),lab_schema())
        return wire,bound,session
    data=read(ROOT/'tools/gemma_eval_97/bundle.json')['reference95']
    cases = {r['id']:r['context'] for r in data['inputs']['cases']}
    context = cases[case]
    system = data['system']
    wire, bound = payload(system, json.dumps(context), response_schema(context))
    return wire, bound, context

def prepare():
    assert not PLAN.exists() and not PACKAGE.exists() and not OUT.exists()
    u = UrllibTransport()
    version = u.get_json(URL+'/api/version').body
    all_models = u.get_json(URL+'/api/tags').body['models']
    selected = [m for m in all_models if m['name']==MODEL]
    assert len(selected)==1
    show = u.post_json(URL+'/api/show',{'model':MODEL},timeout_s=10).body
    manifest_path = Path.home()/'.ollama/models/manifests/registry.ollama.ai/library/gemma4/e2b-it-qat'
    manifest_raw = manifest_path.read_bytes()
    assert 'sha256:'+sha(manifest_raw) == selected[0]['digest'] or sha(manifest_raw) == selected[0]['digest']
    manifest = json.loads(manifest_raw)
    config_path = Path.home()/'.ollama/models/blobs'/manifest['config']['digest'].replace(':','-')
    config = read(config_path)
    # Capture model-specific metadata only, never private environment variables.
    package = dict(version=version, inventory=selected, all_models_before=[{k:m.get(k) for k in ('name','digest','size')} for m in all_models],
                   manifest=manifest, config=config, show=show,
                   template_sha256=sha(show['template'].encode()),
                   license_sha256=sha(show['license'].encode()), disk_free_bytes=__import__('shutil').disk_usage(ROOT).free)
    write(PACKAGE,package)
    assert show['details']['quantization_level']=='Q4_0'
    assert 'Apache License' in show['license']
    assert str(config.get('renderer','')).startswith('gemma4'), 'Native renderer not verified'
    assert str(config.get('parser','')).startswith('gemma4'), 'Native parser not verified'
    rows=[]
    for case in ['held-11','held-13']+[f'ref95-{i:02d}' for i in range(1,13)]:
        wire,bound,_=make_request(case)
        rows.append(dict(case=case,input_token_upper_bound=bound,
                         payload_sha256=sha(json.dumps(wire,sort_keys=True).encode())))
    plan=dict(model=MODEL,options=OPTIONS,think=False,stream=False,keep_alive=0,truncate=False,
              max_calls=26,call_seconds=120,wall_seconds=1800,retry=False,
              allocation_observability={'effective_parallelism':None,'kv_cache_type':None,'flash_attention':None,'note':'Unknown effective values are not inferred from defaults; /api/ps size, size_vram, context_length sampled'},
              source_sha256=snapshot_sources(),request_preflight=rows,
              count_method='Conservative UTF-8 byte-fallback upper bound + schema bytes + 1024 template/normalizer margin; NOT measured tokenizer count',
              memory_thresholds=dict(pressure_equals=1,free_percent_at_least=20,max_swap_growth_mib=256),
              sources=['https://ollama.com/library/gemma4:e2b-it-qat',
                       'https://huggingface.co/google/gemma-4-E2B-it-qat-q4_0-gguf',
                       'https://raw.githubusercontent.com/ollama/ollama/v0.35.0/model/renderers/gemma4.go',
                       'https://raw.githubusercontent.com/ollama/ollama/v0.35.0/model/parsers/gemma4.go'],
              notes=['system/user separate native /api/chat roles; native gemma4 renderer/parser required',
                     'Manufacturer sampling 1/.95/64; no <|think|> and think:false',
                     'Only final JSON parsed; thinking captured separately; incomplete output is technical, not semantic failure',
                     'Historical manual95/96 remain closed; this is a new known-set local comparison; human expert review PENDING'])
    write(PLAN,plan)
    print(json.dumps(dict(config=config,details=show.get('details'),template=show.get('template'),thinking=show.get('thinking'),max_bound=max(r['input_token_upper_bound'] for r in rows)),indent=2))

def baseline():
    frozen(); assert not OUT.exists()
    r=dict(status='BASELINE',model=MODEL,model_calls=0,target_requests=0,baseline=[],samples=[],recovery=[],attempts=[],
           started_monotonic=time.monotonic(),started_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
           plan_sha256=sha(PLAN.read_bytes()),model_loaded_by_experiment=False)
    processes=subprocess.check_output(['/bin/ps','-axo','rss=,comm='],text=True,timeout=3).splitlines()
    rows=[line.strip().split(None,1) for line in processes]
    r['top_rss_before']=[{'rss_kib':int(a),'executable':b} for a,b in sorted(rows,key=lambda row:int(row[0]),reverse=True)[:10]]
    write(OUT,r)
    while True:
        s=sample('baseline');r['baseline'].append(s);write(OUT,r)
        initial=r['baseline'][0]
        if unsafe(s,initial) or s['resident_models'] or s['conflicting_jobs'] or s['active_vm'] or s['vm_stat']['Swapouts']!=initial['vm_stat']['Swapouts']:
            r['status']='BLOCKED_BASELINE';write(OUT,r);print(r['status']);return
        if s['monotonic']-initial['monotonic']>=60:
            r['status']='READY';write(OUT,r);print('READY',s['monotonic']-initial['monotonic']);return
        time.sleep(5)

def worker(request_path, result_path):
    wire=read(request_path)
    assert wire['model']==MODEL and wire['options']==OPTIONS and wire['think'] is False
    body=UrllibTransport().post_json(URL+'/api/chat',wire,timeout_s=120).body
    write(result_path,body)

def call(case):
    frozen();r=read(OUT)
    assert r['status']=='READY' and r['model_calls']<26
    if r['attempts']:
        assert r['attempts'][-1].get('review',{}).get('pass') is True
    assert not any(a['case']==case for a in r['attempts'])
    assert case==next_case(r)
    wire,bound,context=make_request(case)
    package=read(PACKAGE);u=UrllibTransport()
    inventory=u.get_json(URL+'/api/tags').body['models']
    assert next(m['digest'] for m in inventory if m['name']==MODEL)==package['inventory'][0]['digest']
    s=sample('prelaunch');r['samples'].append(s);initial=r['baseline'][0]
    if unsafe(s,initial) or s['resident_models'] or s['conflicting_jobs'] or s['active_vm']:
        r['status']='BLOCKED_PREFLIGHT';write(OUT,r);return
    remaining=1800-(time.monotonic()-r['started_monotonic'])
    if remaining<=120:
        r['status']='WALL_BUDGET';write(OUT,r);return
    request_path=ROOT/f'docs/MODEL_EVALUATION_97_{case}_REQUEST.json'
    result_path=ROOT/f'docs/MODEL_EVALUATION_97_{case}_RESPONSE.json'
    assert not request_path.exists() and not result_path.exists()
    write(request_path,wire)
    attempt=dict(case=case,request_sha256=sha(request_path.read_bytes()),input_token_upper_bound=bound,started_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
    r['attempts'].append(attempt);r['model_calls']+=1;r['status']='RUNNING';r['model_loaded_by_experiment']=True;write(OUT,r)
    started=time.monotonic();child=None
    try:
        child=subprocess.Popen([sys.executable,'-m','tools.gemma_eval_97.run','worker',str(request_path),str(result_path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        while child.poll() is None:
            time.sleep(1);s=sample('loading_or_generation');r['samples'].append(s);write(OUT,r)
            if unsafe(s,initial):r['status']='STOPPED_MEMORY_PRESSURE';break
            if s['conflicting_jobs'] or s['active_vm']:r['status']='STOPPED_CONCURRENT_JOB';break
            if time.monotonic()-started>=120:r['status']='CALL_TIMEOUT';break
        if r['status']=='RUNNING':
            if child.returncode or not result_path.exists():r['status']='PROVIDER_ERROR'
            else:
                body=read(result_path)
                try:
                    content,thinking=final(body)
                    if type(body.get('prompt_eval_count')) is not int or body['prompt_eval_count']>bound:
                        raise ValueError('Input count upper bound not confirmed')
                    attempt['server_reported_model']=body['model']
                    attempt['thinking']=thinking
                    if ':' in case:
                        session=load_lab().accept(context,content)
                        write(session_path(case.split(':')[0]),session)
                        attempt['proposal']=session['events'][-1]['proposal']
                    else:
                        attempt['proposal']=parse_review(content,context)
                    attempt['technical_valid']=True
                    r['status']='AWAITING_REVIEW'
                except (ValueError,KeyError,TypeError):
                    attempt['technical_valid']=False;r['status']='TECHNICAL_FAILURE'
                attempt['response_file']=str(result_path.relative_to(ROOT))
                attempt['usage_and_duration']={k:body.get(k) for k in ('done','done_reason','prompt_eval_count','eval_count','total_duration','load_duration','prompt_eval_duration','eval_duration')}
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:child.wait(timeout=3)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
        attempt['elapsed_seconds']=round(time.monotonic()-started,3)
        write(OUT,r)
        finish(unload_only=True)
    print(read(OUT)['status'])

def review(path):
    r=read(OUT)
    assert r['status']=='AWAITING_REVIEW'
    verdict=read(path)
    assert verdict['reviewer']=='Codex (AI)' and verdict['human_expert_review']=='PENDING'
    assert type(verdict['pass']) is bool and type(verdict['critical']) is bool
    r['attempts'][-1]['review']=verdict
    if not verdict['pass'] or verdict['critical']:
        r['status']='STOPPED_CRITICAL_INTERPRETATION' if verdict['critical'] else 'STOPPED_SEMANTIC_THRESHOLD'
    else:
        try:
            following=next_case(r)
            r['status']='COMPLETED' if following is None else 'READY'
        except ValueError:r['status']='STOPPED_SEMANTIC_THRESHOLD'
    write(OUT,r)
    print(r['status'])

def finish(unload_only=False):
    r=read(OUT);u=UrllibTransport()
    if r['model_loaded_by_experiment']:
        # Exactly the experiment model; never another resident or user process.
        u.post_json(URL+'/api/generate',dict(model=MODEL,keep_alive=0),timeout_s=10)
        r['cleanup_resident_models']=u.get_json(URL+'/api/ps').body['models']
        if any(m['name']==MODEL for m in r['cleanup_resident_models']):
            r['status']='UNLOAD_NOT_CONFIRMED'
        else:r['model_loaded_by_experiment']=False
    else:r['cleanup_resident_models']=u.get_json(URL+'/api/ps').body['models']
    write(OUT,r)
    if not unload_only:
        start=time.monotonic()
        while time.monotonic()-start<20:
            r['recovery'].append(sample('recovery'));write(OUT,r);time.sleep(2)
        print(r['status'],r['cleanup_resident_models'])

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('mode',choices=['prepare','baseline','call','worker','finish','review']);a.add_argument('args',nargs='*');args=a.parse_args()
    if args.mode=='worker':worker(*args.args)
    elif args.mode=='call':call(*args.args)
    elif args.mode=='review':review(*args.args)
    else:globals()[args.mode]()
