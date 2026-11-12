"""Twelve independent synthetic comparisons; no semantic dispatch approval or retry."""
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

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from presentation import render
spec = importlib.util.spec_from_file_location('join101_qwen_helpers', ROOT/'q100/runner.py')
q = importlib.util.module_from_spec(spec); spec.loader.exec_module(q)
base = q.base
save, load, filehash, raw_save = q.save, q.load, q.filehash, q.raw_save
MODEL, DIGEST = q.MODEL, q.DIGEST
# Six paired blocks, each arm first three times; all case/arm/seed combinations once.
ORDER = [('J01','joined_nohint',11), ('J01','joined',11),
         ('J02','joined',23), ('J02','joined_nohint',23),
         ('J03','joined_nohint',11), ('J03','joined',11),
         ('J01','joined',23), ('J01','joined_nohint',23),
         ('J02','joined_nohint',11), ('J02','joined',11),
         ('J03','joined',23), ('J03','joined_nohint',23)]
LIMITS = dict(max_calls=12, call_seconds=300, total_call_seconds=3600,
              baseline_seconds=60, transfer_reserve_seconds=600, cleanup_reserve_seconds=30, rental_seconds=5400)


def verify():
    m = load(ROOT/'MANIFEST.json')
    actual = {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.name != 'MANIFEST.json'}
    if actual != set(m['files']): raise ValueError('PACKAGE_INVENTORY_CHANGED')
    for n,h in m['files'].items():
        if (ROOT/n).is_symlink() or filehash(ROOT/n) != h: raise ValueError('PACKAGE_HASH_CHANGED')
    return filehash(ROOT/'MANIFEST.json')


def sources():
    return {c['id']: c['source'] for c in load(ROOT/'inputs.json')['cases']}


def requests():
    cases = sources(); system = (ROOT/'system.txt').read_text(); wires = []
    for cid,arm,seed in ORDER:
        ctx = cases[cid]
        wire = dict(model=MODEL, messages=[dict(role='system',content=system),
            dict(role='user',content=json.dumps(render(ctx,arm),ensure_ascii=False))],
            format=base.response_schema(ctx), think=True, stream=False, truncate=False, keep_alive=0,
            options=dict(q.OPTIONS,seed=seed))
        q.bound(wire); wires.append(wire)
    return wires


def fixed():
    wires = requests()
    return dict(model=MODEL,model_digest=DIGEST,weight_digest=q.WEIGHT_DIGEST,runtime='0.35.0',
        options_except_seed={k:v for k,v in q.OPTIONS.items() if k!='seed'},seeds=[11,23],
        order=[list(x) for x in ORDER],limits=LIMITS,package_manifest_sha256=verify(),
        native_fit=[q.bound(w) for w in wires],semantic_dispatch_gate=False, target_requests=0,
        human_expert_review='PENDING',thinking_in_output_budget=True,keep_alive=0,
        unload_policy='COLD_EACH_CALL_ONLY_OWN_MODEL',contract='join101-explicit-relations-v1')


def freeze(out, mode, started=None, present=False):
    out=Path(out).resolve()
    if mode not in ('fake',base.SUPERVISED): raise ValueError('MODE_NOT_ALLOWED')
    if out.exists() or out==ROOT or ROOT in out.parents: raise ValueError('NEW_EXTERNAL_DIRECTORY_REQUIRED')
    plan=fixed(); plan['mode']=mode
    plan['supervision']=base.supervision(started,present) if mode==base.SUPERVISED else None
    if mode!= 'fake': base.enforce_rental_deadline(plan,990) # baseline + one call + cleanup + transfer
    out.mkdir(parents=True,mode=0o700)
    for i,w in enumerate(requests()): save(out/f'call-{i:02d}.request.json',w)
    plan['request_hashes']=[filehash(out/f'call-{i:02d}.request.json') for i in range(12)]
    save(out/'plan.json',plan)


def validate(out):
    plan=load(out/'plan.json')
    if any(plan.get(k)!=v for k,v in fixed().items()): raise ValueError('FROZEN_PLAN_CHANGED')
    if plan['mode'] not in ('fake',base.SUPERVISED): raise ValueError('MODE_CHANGED')
    if plan['mode']==base.SUPERVISED:
        s=plan['supervision']
        if (s.get('provider_auto_delete') is not False or s.get('operator_present') is not True
            or s.get('pod_deletion')!='NOT_VERIFIED' or s.get('rental_fee_stopped') is not False
            or s.get('local_deadline_unix')!=s['rental_started_unix']+5400): raise ValueError('SUPERVISION_CHANGED')
    for i,w in enumerate(requests()):
        if load(out/f'call-{i:02d}.request.json')!=w or filehash(out/f'call-{i:02d}.request.json')!=plan['request_hashes'][i]:
            raise ValueError('REQUEST_CHANGED')
    return plan


def worker(out,index):
    out=Path(out).resolve();plan=validate(out);s=load(out/'state.json')
    if not (0<=index<12 and s['status']=='CALLING' and s['model_calls']==index+1 and s['attempts'][-1]['index']==index):
        raise ValueError('RESERVATION_REQUIRED')
    raw_save(out/f'.dispatch-{index:02d}',plan['request_hashes'][index].encode())
    wire=load(out/f'call-{index:02d}.request.json');q.bound(wire)
    if plan['mode']=='fake':
        answer=dict(decision='STOP',hypothesis='REJECTED',evidence_ids=[wire['format']['properties']['evidence_ids']['items']['enum'][0]],
                    reason='Canned non-gold fake only.',expected_evidence='Not model evidence.')
        raw=json.dumps(dict(model=MODEL,done=True,done_reason='stop',message=dict(role='assistant',thinking='Fake thinking, never graded.',content=json.dumps(answer)),prompt_eval_count=100,eval_count=40,fake=True)).encode()
    else:
        base.enforce_rental_deadline(plan,930);q.preflight(out)
        raw_save(out/f'.send-{index:02d}',plan['request_hashes'][index].encode())
        req=urllib.request.Request('http://127.0.0.1:11434/api/chat',data=json.dumps(wire).encode(),headers={'Content-Type':'application/json'})
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req,timeout=300) as response: raw=response.read(1048577)
        except http.client.IncompleteRead as exc: raw=exc.partial
        except (TimeoutError,socket.timeout): raw=json.dumps(dict(transport_error='TIMEOUT')).encode()
        except OSError: raw=json.dumps(dict(transport_error='PROVIDER_ERROR')).encode()
    raw_save(out/f'call-{index:02d}.response.json',raw)
    if len(raw)>1048576: raise ValueError('PROVIDER_BODY_TOO_LARGE')


def completed_pairs(rows):
    return sum(all(any(r['case']==c and r['seed']==seed and r['arm']==arm and r.get('status')=='RECORDED' for r in rows)
                   for arm in ('joined_nohint','joined')) for c in ('J01','J02','J03') for seed in (11,23))


def run(out):
    out=Path(out).resolve()
    with (out/'job.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=validate(out)
        if (out/'state.json').exists() or list(out.glob('.dispatch-*')) or list(out.glob('.send-*')) or list(out.glob('call-*.response.json')):
            raise ValueError('EXISTING_JOB_NO_RESEND')
        fake=plan['mode']=='fake';start=time.monotonic();child=None;row=None;callstart=None;initial=None
        s=dict(mode=plan['mode'],status='PREFLIGHT',model_calls=0,attempts=[],baseline_samples=[],target_requests=0,
               human_expert_review='PENDING',semantic_review='PENDING_OFFLINE',complete_pairs=0,
               unload='NOT_LOADED_BY_THIS_JOB',total_call_seconds=0,full_gpu_placement='UNVERIFIED',cpu_offload='UNVERIFIED')
        save(out/'state.json',s)
        try:
            if not fake: base.enforce_rental_deadline(plan,990);q.preflight(out)
            initial=base.sample(fake);s['baseline_samples'].append(initial)
            if base.unsafe(initial,initial): raise ValueError('BASELINE_RESOURCE_BLOCK')
            s['baseline']='SIMULATED_NOT_RESOURCE_EVIDENCE' if fake else 'MONITORING_60S'
            if not fake:
                tick=time.monotonic()
                while time.monotonic()-tick<60:
                    base.enforce_rental_deadline(plan,930)
                    sample=base.sample(False);s['baseline_samples'].append(sample);save(out/'state.json',s)
                    if base.unsafe(sample,initial) or base.local_api('/api/ps').get('models')!=[]: raise ValueError('BASELINE_RESOURCE_BLOCK')
                    time.sleep(2)
                s['baseline']='60S_PASSED'
            cases=sources()
            for index,(cid,arm,seed) in enumerate(ORDER):
                row=None;callstart=None;child=None
                validate(out)
                if s['model_calls']>=12 or s['total_call_seconds']+300>3600: raise ValueError('CALL_BUDGET')
                if not fake: base.enforce_rental_deadline(plan,930);q.preflight(out)
                sample=base.sample(fake)
                if base.unsafe(sample,initial): raise ValueError('RESOURCE_STOP_PREFLIGHT')
                measurement=dict(samples=[sample],allocations=[],runtime_metadata=load(out/'package.json') if not fake else {'status':'FAKE_UNVERIFIED'})
                measurement_path=out/f'call-{index:02d}.measurements.json';save(measurement_path,measurement)
                row=dict(index=index,case=cid,arm=arm,seed=seed,status='RESERVED',started_at=time.time(),
                         request_sha256=plan['request_hashes'][index],semantic_score=None)
                s['attempts'].append(row);s['model_calls']+=1;s['status']='CALLING';save(out/'state.json',s)
                callstart=time.monotonic()
                child=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'worker',str(out),str(index)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                while child.poll() is None:
                    if not fake: base.enforce_rental_deadline(plan,630)
                    sample=base.sample(fake);measurement['samples'].append(sample)
                    if not fake: measurement['allocations'].append(q.placement())
                    save(measurement_path,measurement)
                    if base.unsafe(sample,initial): raise ValueError('RESOURCE_STOP')
                    if time.monotonic()-callstart>=300: raise ValueError('TIMEOUT')
                    time.sleep(.02 if fake else 1)
                row['elapsed_seconds']=time.monotonic()-callstart;s['total_call_seconds']+=row['elapsed_seconds'];callstart=None
                path=out/f'call-{index:02d}.response.json'
                if path.exists(): row['response_sha256']=filehash(path);save(out/'state.json',s)
                if child.returncode or not path.exists(): raise ValueError('PROVIDER_ERROR')
                try: body=load(path)
                except (ValueError,UnicodeError): raise ValueError('INCOMPLETE_PROVIDER_BODY')
                if not isinstance(body,dict): raise ValueError('PROVIDER_ERROR')
                msg=body.get('message')
                if msg is not None and (not isinstance(msg,dict) or msg.get('role')!='assistant' or msg.get('tool_calls')):
                    raise ValueError('PROVIDER_ERROR')
                row.update(q.technical(body,cases[cid]))
                row['usage']={k:body[k] for k in ('prompt_eval_count','eval_count','done_reason','total_duration','load_duration','prompt_eval_duration','eval_duration') if k in body}
                # Complete schema failures are observed technical failures; do not silently repair.
                if row['outcome'] not in ('VALID_FINAL','TECHNICAL_OUTPUT_ERROR'): raise ValueError(row['outcome'])
                if (type(body.get('prompt_eval_count')) is not int or not 0<body['prompt_eval_count']<=plan['native_fit'][index]['input_tokens_upper']
                    or type(body.get('eval_count')) is not int or not 0<=body['eval_count']<=32768): raise ValueError('PROVIDER_TOKEN_ACCOUNTING_INVALID')
                row['status']='RECORDED';s['complete_pairs']=completed_pairs(s['attempts'])
                row['unload']='FAKE_NO_MODEL_LOADED' if fake else 'UNVERIFIED'
                if not fake:
                    base.local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    if any(m.get('name')==MODEL for m in base.local_api('/api/ps')['models']): raise ValueError('UNLOAD_UNCONFIRMED')
                    row['unload']='CONFIRMED'
                recovery=base.sample(fake);measurement['samples'].append(recovery);save(measurement_path,measurement)
                row['measurements_sha256']=filehash(measurement_path)
                if base.unsafe(recovery,initial): raise ValueError('RESOURCE_RECOVERY_STOP')
                s['unload']=row['unload'];s['status']='BETWEEN_CALLS';save(out/'state.json',s);base.export(out)
            s['status']='COMPLETED_FAKE' if fake else 'COMPLETED'
        except Exception as exc:
            s['status']='STOPPED_INCOMPLETE';s['error']=str(exc)[:160]
            if row is not None and row.get('status')!='RECORDED':
                row['status']='UNCERTAIN_OR_NONSCORABLE_NO_RESEND';row['outcome']=str(exc)[:160];row['semantic_score']=None
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try: child.wait(timeout=3)
                except subprocess.TimeoutExpired: child.kill();child.wait(timeout=3)
            if row is not None:
                if callstart is not None:
                    row['elapsed_seconds']=time.monotonic()-callstart;s['total_call_seconds']+=row['elapsed_seconds']
                path=out/f"call-{row['index']:02d}.response.json"
                if path.exists(): row['response_sha256']=filehash(path)
                path=out/f"call-{row['index']:02d}.measurements.json"
                if path.exists(): row['measurements_sha256']=filehash(path)
            if fake: s['unload']='FAKE_NO_MODEL_LOADED'
            elif row is not None and (out/f".send-{row['index']:02d}").exists():
                try:
                    base.local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    s['unload']='CONFIRMED' if not any(m.get('name')==MODEL for m in base.local_api('/api/ps')['models']) else 'UNCONFIRMED'
                except Exception: s['unload']='UNCONFIRMED'
                if s['unload']!='CONFIRMED': s['status']='STOPPED_UNLOAD_UNCONFIRMED'
            try:
                s['recovery_sample']=base.sample(fake)
                if initial is not None and base.unsafe(s['recovery_sample'],initial): s['status']='STOPPED_RESOURCE_RECOVERY'
            except Exception: s['recovery_measurement']='UNVERIFIED'
            s['elapsed_seconds']=time.monotonic()-start;save(out/'state.json',s);base.export(out)


def detach(out):
    out=Path(out).resolve();validate(out)
    if (out/'state.json').exists(): raise ValueError('EXISTING_JOB_NO_RESEND')
    with (out/'job.log').open('ab') as log:
        child=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'run',str(out)],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,close_fds=True,cwd=ROOT)
    print(child.pid)


if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    f=sub.add_parser('freeze');f.add_argument('out');f.add_argument('--mode',choices=['fake',base.SUPERVISED],required=True);f.add_argument('--rental-started-at');f.add_argument('--operator-present',action='store_true')
    for name in ('run','detach','export'):sub.add_parser(name).add_argument('out')
    w=sub.add_parser('worker');w.add_argument('out');w.add_argument('index',type=int)
    sub.add_parser('resources')
    a=p.parse_args()
    if a.cmd=='freeze': freeze(a.out,a.mode,a.rental_started_at,a.operator_present)
    elif a.cmd=='worker': worker(a.out,a.index)
    elif a.cmd=='export': validate(Path(a.out));base.export(a.out)
    elif a.cmd=='resources':
        verify();s=base.sample(False);print(json.dumps(s))
        if base.unsafe(s,s): raise SystemExit('RESOURCE_SNAPSHOT_BLOCKED')
    else: globals()[a.cmd](a.out)
