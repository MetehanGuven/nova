"""Two synthetic Qwen controls, one dispatch per stage, offline semantic review.
No target execution, retry, automatic semantic approval or cloud fallback.
"""
import argparse
import fcntl
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from native_fit import bound, MODEL
sys.path.insert(0,str(ROOT/'base98'))
spec=importlib.util.spec_from_file_location('qwen_base98',ROOT/'base98/runner.py')
base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
save,load,filehash=base.save,base.load,base.filehash
DIGEST='07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522'
WEIGHT_DIGEST='f5ee307a2982106a6eb82b62b2c00b575c9072145a759ae4660378acda8dcf2d'
ORDER=['held-11','held-13']
OPTIONS=dict(num_ctx=131072,num_predict=32768,temperature=1.0,top_p=.95,top_k=20,
             min_p=0.0,presence_penalty=1.5,repeat_penalty=1.0,frequency_penalty=0.0,
             seed=97,num_batch=256,draft_num_predict=0)
LIMITS=dict(max_calls=2,call_seconds=300,baseline_seconds=60,transfer_reserve_seconds=600,rental_seconds=5400)
ENV={'OLLAMA_HOST':'127.0.0.1:11434','OLLAMA_NUM_PARALLEL':'1','OLLAMA_MAX_LOADED_MODELS':'1',
     'OLLAMA_KV_CACHE_TYPE':'f16','OLLAMA_FLASH_ATTENTION':'1'}


def verify():
    manifest=load(ROOT/'MANIFEST.json')
    actual={str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.name!='MANIFEST.json'}
    if actual!=set(manifest['files']):raise ValueError('PACKAGE_INVENTORY_CHANGED')
    for n,h in manifest['files'].items():
        if (ROOT/n).is_symlink() or filehash(ROOT/n)!=h:raise ValueError('PACKAGE_HASH_CHANGED')
    return filehash(ROOT/'MANIFEST.json')


def requests():
    data=load(ROOT/'inputs.json')
    wires=[]
    for case in ORDER:
        ctx=data['contexts'][case]
        # Same serialization, messages and schema as the frozen remote98 controls.
        wire=dict(model=MODEL,messages=[dict(role='system',content=data['system']),dict(role='user',content=json.dumps(ctx))],
                  format=base.response_schema(ctx),think=True,stream=False,truncate=False,keep_alive=0,options=dict(OPTIONS))
        bound(wire);wires.append(wire)
    return wires


def raw_save(path,raw):
    with Path(path).open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(Path(path).parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)


def freeze(out,mode,started=None,present=False):
    binding=verify();out=Path(out).resolve()
    if out.exists() or out==ROOT or ROOT in out.parents:raise ValueError('NEW_EXTERNAL_DIRECTORY_REQUIRED')
    if mode not in ('fake',base.SUPERVISED):raise ValueError('MODE_NOT_ALLOWED')
    policy=base.supervision(started,present) if mode==base.SUPERVISED else None
    wires=requests()
    if policy:base.enforce_rental_deadline(dict(mode=mode,supervision=policy),960)
    out.mkdir(parents=True,mode=0o700)
    for i,w in enumerate(wires):save(out/f'call-{i:02d}.request.json',w)
    save(out/'plan.json',dict(mode=mode,model=MODEL,model_digest=DIGEST,weight_digest=WEIGHT_DIGEST,
        options=OPTIONS,limits=LIMITS,order=ORDER,package_manifest_sha256=binding,supervision=policy,
        request_hashes=[filehash(out/f'call-{i:02d}.request.json') for i in range(2)],native_fit=[bound(w) for w in wires],
        thinking_in_output_budget=True,keep_alive=0,unload_policy='EACH_STAGE_ONLY_OWN_MODEL',human_expert_review='PENDING'))


def validate(out):
    plan=load(out/'plan.json');wires=requests()
    fixed=dict(model=MODEL,model_digest=DIGEST,weight_digest=WEIGHT_DIGEST,options=OPTIONS,limits=LIMITS,order=ORDER,
               package_manifest_sha256=verify(),native_fit=[bound(w) for w in wires],thinking_in_output_budget=True,
               keep_alive=0,unload_policy='EACH_STAGE_ONLY_OWN_MODEL',human_expert_review='PENDING')
    if any(plan.get(k)!=v for k,v in fixed.items()) or plan['mode'] not in ('fake',base.SUPERVISED):raise ValueError('PLAN_CHANGED')
    if plan['mode']==base.SUPERVISED:
        p=plan['supervision']
        if (p.get('provider_auto_delete') is not False or p.get('operator_present') is not True
            or p.get('local_deadline_unix')!=p['rental_started_unix']+5400 or p.get('pod_deletion')!='NOT_VERIFIED'
            or p.get('rental_fee_stopped') is not False):raise ValueError('SUPERVISION_CHANGED')
    for i,w in enumerate(wires):
        if load(out/f'call-{i:02d}.request.json')!=w or filehash(out/f'call-{i:02d}.request.json')!=plan['request_hashes'][i]:raise ValueError('REQUEST_CHANGED')
    return plan


def server_settings():
    """Read only the six public deployment settings; never log other environment."""
    matches=[]
    for p in Path('/proc').iterdir():
        if not p.name.isdigit():continue
        try:cmd=(p/'cmdline').read_bytes().split(b'\0')
        except (OSError,PermissionError):continue
        if len(cmd)>1 and Path(os.fsdecode(cmd[0])).name=='ollama' and cmd[1]==b'serve':matches.append(p)
    if len(matches)!=1:raise ValueError('SINGLE_OLLAMA_SERVER_NOT_VERIFIED')
    wanted={k.encode() for k in ENV}
    rows=(matches[0]/'environ').read_bytes().split(b'\0')
    actual={os.fsdecode(k):os.fsdecode(v) for row in rows if b'=' in row for k,v in [row.split(b'=',1)] if k in wanted}
    if actual!=ENV:raise ValueError('EXPLICIT_SERVER_SETTINGS_NOT_VERIFIED')
    return actual


def preflight(out):
    base.check_loopback();settings=server_settings()
    if base.local_api('/api/ps').get('models')!=[]:raise ValueError('RESIDENT_LIST_NOT_EMPTY')
    version=base.local_api('/api/version')
    if version.get('version')!='0.35.0':raise ValueError('RUNTIME_VERSION_MISMATCH')
    tags=base.local_api('/api/tags');rows=[m for m in tags.get('models',[]) if m.get('name')==MODEL]
    if len(rows)!=1 or rows[0].get('digest')!=DIGEST:raise ValueError('PACKAGE_DIGEST_MISMATCH')
    show=base.local_api('/api/show',{'model':MODEL});info=show.get('model_info',{});details=show.get('details',{})
    if (details.get('family')!='qwen35moe' or details.get('quantization_level')!='Q4_K_M'
        or info.get('tokenizer.ggml.model')!='gpt2' or info.get('tokenizer.ggml.pre')!='qwen35'
        or show.get('template','').strip()!='{{ .Prompt }}' or show.get('messages') or show.get('system')
        or not any(v is True for v in show.get('thinking',{}).get('values',[]))
        or 'Apache License' not in show.get('license','')):raise ValueError('NATIVE_FORMAT_NOT_VERIFIED')
    save(out/'package.json',dict(version=version,inventory=rows,template=show['template'],details=details,
         tokenizer={k:v for k,v in info.items() if k in ('tokenizer.ggml.model','tokenizer.ggml.pre')},
         thinking=show['thinking'],license=show['license'],server_settings=settings))


def placement():
    try:
        rows=base.local_api('/api/ps')['models']
        if any(r.get('name')!=MODEL for r in rows):raise ValueError('OTHER_RESIDENT_MODEL')
        return dict(time=time.time(),models=rows,cpu_offload='UNVERIFIED',
                    full_gpu_placement='NOT_CLAIMED',source='Ollama /api/ps size/size_vram; not a layer placement trace')
    except (OSError,KeyError):return dict(time=time.time(),measurement='UNAVAILABLE',cpu_offload='UNVERIFIED',full_gpu_placement='NOT_CLAIMED')


def technical(body,context):
    result=dict(technical_valid=False,semantic_score=None)
    if body.get('transport_error'):return dict(result,outcome=body['transport_error'])
    if body.get('error') or body.get('model')!=MODEL:return dict(result,outcome='PROVIDER_ERROR')
    msg=body.get('message',{})
    if not isinstance(msg,dict):return dict(result,outcome='PROVIDER_ERROR')
    thinking=msg.get('thinking','')
    result.update(thinking=dict(raw_field='message.thinking',characters=len(thinking),sha256=hashlib.sha256(thinking.encode()).hexdigest()) if isinstance(thinking,str) else None,
                  content=msg.get('content',''),finish_reason=body.get('done_reason'))
    if body.get('done_reason')=='length':return dict(result,outcome='TOKEN_LIMIT')
    if body.get('done') is not True or body.get('done_reason')!='stop':return dict(result,outcome='INCOMPLETE_PROVIDER_RESPONSE')
    if msg.get('role')!='assistant' or msg.get('tool_calls') or not isinstance(thinking,str) or not isinstance(result['content'],str):
        return dict(result,outcome='TECHNICAL_OUTPUT_ERROR')
    if not result['content'].strip():return dict(result,outcome='EMPTY_FINAL')
    try:
        base.parse_review(result['content'],context) # validation only; never use its redacted return as raw output
        proposal=json.loads(result['content'])
    except (ValueError,TypeError,KeyError):return dict(result,outcome='TECHNICAL_OUTPUT_ERROR')
    return dict(result,technical_valid=True,outcome='VALID_FINAL',proposal=proposal)


def worker(out,index):
    out=Path(out).resolve();plan=validate(out);s=load(out/'state.json')
    if not (index in (0,1) and s['status']=='CALLING' and s['model_calls']==index+1 and s['attempts'][-1]['index']==index):raise ValueError('RESERVATION_REQUIRED')
    raw_save(out/f'.dispatch-{index:02d}',plan['request_hashes'][index].encode())
    wire=load(out/f'call-{index:02d}.request.json');bound(wire)
    if plan['mode']=='fake':
        answer=dict(decision='STOP',hypothesis='POSSIBLE_ACCOUNT_BOUNDARY' if index==0 else 'REJECTED',
                    evidence_ids=[wire['format']['properties']['evidence_ids']['items']['enum'][0]],
                    reason='Canned fake output; not model evidence.',expected_evidence='Canned fake only.')
        raw=json.dumps(dict(model=MODEL,done=True,done_reason='stop',message=dict(role='assistant',thinking='Fake thinking, not a scored answer.',content=json.dumps(answer)),prompt_eval_count=100,eval_count=50,fake=True)).encode()
    else:
        base.enforce_rental_deadline(plan,900);preflight(out)
        raw_save(out/f'.send-{index:02d}',plan['request_hashes'][index].encode())
        req=urllib.request.Request('http://127.0.0.1:11434/api/chat',data=json.dumps(wire).encode(),headers={'Content-Type':'application/json'})
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req,timeout=300) as r:raw=r.read(1048577)
        except http.client.IncompleteRead as e:raw=e.partial
        except (TimeoutError,socket.timeout):raw=json.dumps(dict(transport_error='TIMEOUT')).encode()
        except OSError:raw=json.dumps(dict(transport_error='PROVIDER_ERROR')).encode()
    raw_save(out/f'call-{index:02d}.response.json',raw)
    if len(raw)>1048576:raise ValueError('PROVIDER_BODY_TOO_LARGE')


def checkpoint(out,state,approved=False):
    plan=validate(out);n=state['model_calls']
    if type(n) is not int or not 1<=n<=2 or n!=len(state['attempts']) or state['mode']!=plan['mode']:raise ValueError('CHECKPOINT_HISTORY_INVALID')
    contexts=load(ROOT/'inputs.json')['contexts']
    for i,row in enumerate(state['attempts']):
        if row['index']!=i or row['case']!=ORDER[i] or row['status'] not in ('WAIT_REVIEW','REVIEWED'):raise ValueError('UNCERTAIN_ATTEMPT_NO_RESEND')
        if row['request_sha256']!=plan['request_hashes'][i] or row['response_sha256']!=filehash(out/f'call-{i:02d}.response.json'):raise ValueError('CHECKPOINT_HASH_MISMATCH')
        rebuilt=technical(load(out/f'call-{i:02d}.response.json'),contexts[ORDER[i]])
        if any(row.get(k)!=v for k,v in rebuilt.items()) or not rebuilt['technical_valid']:raise ValueError('CHECKPOINT_OUTPUT_INVALID')
        if approved or row['status']=='REVIEWED':
            verdict=base.validate_review(load(out/f'review-{i:02d}.json'),row)
            gold=load(ROOT/'grading/gold.json')[ORDER[i]]
            if (row.get('review')!=verdict or base.review_stop(dict(row,joint_correct=True),verdict)
                or not verdict['reason_consistent'] or any(rebuilt['proposal'][k]!=gold[k] for k in ('decision','hypothesis'))):raise ValueError('REVIEW_NOT_APPROVED')
    if state.get('unload') not in ('CONFIRMED','FAKE_NO_MODEL_LOADED'):raise ValueError('UNLOAD_NOT_CONFIRMED')


def approve(out):
    out=Path(out).resolve()
    with (out/'job.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        s=load(out/'state.json')
        if s['status']!='CHECKPOINT_PENDING_REVIEW':raise ValueError('NOT_REVIEWABLE')
        checkpoint(out,s)
        row=s['attempts'][-1];i=row['index'];v=base.validate_review(load(out/f'review-{i:02d}.json'),row)
        gold=load(ROOT/'grading/gold.json')[row['case']]
        joint=all(row['proposal'][k]==gold[k] for k in ('decision','hypothesis'))
        row.update(review=v,joint_correct=joint,status='REVIEWED')
        s['status']='CHECKPOINT_APPROVED' if joint and not base.review_stop(row,v) and v['reason_consistent'] else 'STOPPED_SEMANTIC'
        if s['status']=='CHECKPOINT_APPROVED' and s['model_calls']==2:s['status']='COMPLETED_FAKE' if s['mode']=='fake' else 'COMPLETED'
        save(out/'state.json',s);base.export(out)


def resume(archive,out,started=None,present=False):
    from collect import verify as receive
    out=Path(out).resolve();receive(archive,out,on_mac=False)
    s=load(out/'state.json');save(out/'state.json',dict(s,status='IMPORT_NOT_VALIDATED'))
    plan=validate(out)
    if s['status']!='CHECKPOINT_APPROVED' or s['model_calls']!=1:raise ValueError('APPROVED_FIRST_CHECKPOINT_REQUIRED')
    checkpoint(out,s,approved=True)
    if plan['mode']==base.SUPERVISED:
        new=base.supervision(started,present)
        if new['rental_started_unix']<=plan['supervision']['rental_started_unix']:raise ValueError('NEW_RENTAL_START_REQUIRED')
        plan.setdefault('prior_rentals',[]).append(plan['supervision']);plan['supervision']=new
        base.enforce_rental_deadline(plan,960)
    plan['parent_checkpoint_sha256']=filehash(archive)
    save(out/'plan.json',plan);save(out/'state.json',s)


def run(out):
    out=Path(out).resolve()
    with (out/'job.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=validate(out)
        if (out/'state.json').exists():
            s=load(out/'state.json')
            if s['status']!='CHECKPOINT_APPROVED' or s['model_calls']!=1:raise ValueError('EXISTING_JOB_NO_RESEND')
            checkpoint(out,s,approved=True)
        else:
            if list(out.glob('.dispatch-*')) or list(out.glob('call-*.response.json')):raise ValueError('ORPHAN_ATTEMPT_NO_RESEND')
            s=dict(mode=plan['mode'],model_calls=0,attempts=[],samples=[],allocations=[],human_expert_review='PENDING',target_requests=0)
        index=s['model_calls']
        if (out/f'.dispatch-{index:02d}').exists() or (out/f'call-{index:02d}.response.json').exists():raise ValueError('ATTEMPT_ALREADY_CONSUMED')
        s['status']='PREFLIGHT';save(out/'state.json',s)
        fake=plan['mode']=='fake';child=None;invoked=False;start=time.monotonic();row=None
        try:
            if not fake:base.enforce_rental_deadline(plan,960);preflight(out)
            initial=base.sample(fake);s['samples'].append(initial)
            if base.unsafe(initial,initial):raise ValueError('BASELINE_RESOURCE_BLOCK')
            s['baseline']='SIMULATED_FAKE' if fake else '60S_MONITORING'
            if not fake:
                t=time.monotonic()
                while time.monotonic()-t<60:
                    base.enforce_rental_deadline(plan,900)
                    sample=base.sample(False);s['samples'].append(sample);save(out/'state.json',s)
                    if base.unsafe(sample,initial) or base.local_api('/api/ps').get('models')!=[]:raise ValueError('BASELINE_RESOURCE_BLOCK')
                    time.sleep(2)
                s['baseline']='60S_PASSED'
            validate(out)
            if not fake:base.enforce_rental_deadline(plan,900)
            row=dict(index=index,case=ORDER[index],status='RESERVED',request_sha256=plan['request_hashes'][index],started_at=time.time())
            s['attempts'].append(row);s['model_calls']+=1;s['status']='CALLING';save(out/'state.json',s)
            callstart=time.monotonic()
            child=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'worker',str(out),str(index)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            invoked=True
            while child.poll() is None:
                if not fake:base.enforce_rental_deadline(plan,600)
                sample=base.sample(fake);s['samples'].append(sample)
                if not fake:s['allocations'].append(placement())
                save(out/'state.json',s)
                if base.unsafe(sample,initial):raise ValueError('RESOURCE_STOP')
                if time.monotonic()-callstart>=300:raise ValueError('TIMEOUT')
                time.sleep(.03 if fake else 2)
            row['elapsed_seconds']=time.monotonic()-callstart
            path=out/f'call-{index:02d}.response.json'
            if path.exists():row['response_sha256']=filehash(path);save(out/'state.json',s)
            if child.returncode or not path.exists():raise ValueError('PROVIDER_ERROR')
            try:body=load(path)
            except (ValueError,UnicodeError):raise ValueError('INCOMPLETE_PROVIDER_BODY')
            if not isinstance(body,dict):raise ValueError('PROVIDER_ERROR')
            row.update(technical(body,load(ROOT/'inputs.json')['contexts'][ORDER[index]]))
            row['usage']={k:body[k] for k in ('prompt_eval_count','eval_count','done_reason','total_duration','load_duration','prompt_eval_duration','eval_duration') if k in body}
            if row['outcome']=='VALID_FINAL':
                if (type(body.get('prompt_eval_count')) is not int or not 0<body['prompt_eval_count']<=plan['native_fit'][index]['input_tokens_upper']
                    or type(body.get('eval_count')) is not int or not 0<=body['eval_count']<=32768):raise ValueError('PROVIDER_TOKEN_ACCOUNTING_INVALID')
                row['status']='WAIT_REVIEW';s['status']='CHECKPOINT_PENDING_REVIEW'
            else:row['status']='NONSCORABLE';s['status']='STOPPED_'+row['outcome']
        except Exception as exc:
            s['status']='STOPPED_INCOMPLETE';s['error']=str(exc)[:160]
            if row is not None:row['status']='UNCERTAIN_NO_RESEND';row['outcome']=str(exc)[:160];row['semantic_score']=None
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
            if row is not None:
                row['elapsed_seconds']=time.monotonic()-callstart
                path=out/f'call-{index:02d}.response.json'
                if path.exists():row['response_sha256']=filehash(path)
            s['unload']='FAKE_NO_MODEL_LOADED' if fake else 'NOT_LOADED_BY_THIS_JOB'
            if not fake and invoked and (out/f'.send-{index:02d}').exists():
                try:
                    base.local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    s['unload']='CONFIRMED' if not any(m.get('name')==MODEL for m in base.local_api('/api/ps')['models']) else 'UNCONFIRMED'
                except Exception:s['unload']='UNCONFIRMED'
                if s['unload']!='CONFIRMED':s['status']='STOPPED_UNLOAD_UNCONFIRMED'
            try:
                recovery=base.sample(fake);s['samples'].append(recovery)
                if 'initial' in locals() and base.unsafe(recovery,initial):s['status']='STOPPED_RESOURCE_RECOVERY'
            except Exception:s['recovery_measurement']='UNAVAILABLE'
            s['elapsed_seconds']=s.get('elapsed_seconds',0)+time.monotonic()-start
            save(out/'state.json',s);base.export(out)


def detach(out):
    out=Path(out).resolve();validate(out)
    with (out/'job.log').open('ab') as log:
        p=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'run',str(out)],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,close_fds=True,cwd=ROOT)
    print(p.pid)

if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    f=sub.add_parser('freeze');f.add_argument('out');f.add_argument('--mode',choices=['fake',base.SUPERVISED],required=True);f.add_argument('--rental-started-at');f.add_argument('--operator-present',action='store_true')
    r=sub.add_parser('resume');r.add_argument('archive');r.add_argument('out');r.add_argument('--rental-started-at');r.add_argument('--operator-present',action='store_true')
    for name in ('run','detach','approve','export'):sub.add_parser(name).add_argument('out')
    w=sub.add_parser('worker');w.add_argument('out');w.add_argument('index',type=int)
    sub.add_parser('resources')
    a=p.parse_args()
    if a.cmd=='freeze':freeze(a.out,a.mode,a.rental_started_at,a.operator_present)
    elif a.cmd=='resume':resume(a.archive,a.out,a.rental_started_at,a.operator_present)
    elif a.cmd=='worker':worker(a.out,a.index)
    elif a.cmd=='export':validate(Path(a.out));base.export(a.out)
    elif a.cmd=='resources':
        verify();s=base.sample(False);print(json.dumps(s))
        if base.unsafe(s,s):raise ValueError('RESOURCE_SNAPSHOT_BLOCKED')
    else:globals()[a.cmd](a.out)
