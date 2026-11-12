"""Fixed synthetic comparison; remote98 helpers reused without changing them."""
import argparse
import importlib.util
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time
import fcntl
import urllib.request
import http.client

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from native_fit import bound as native_bound
sys.path.insert(0, str(ROOT / 'base98'))
spec = importlib.util.spec_from_file_location('base98', ROOT / 'base98/runner.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
MODEL = base.MODEL
DIGEST = 'e0812a55773bfeac846b2d605b4d93638b8dfa7119d9587f3d91475afc78185e'
ORDER = ['C01-F','C01-T','C02-T','C02-F','C03-F','C03-T','C04-T','C04-F','C05-F','C05-T','C06-T','C06-F']
save, load, filehash = base.save, base.load, base.filehash


def verify():
    manifest = load(ROOT / 'MANIFEST.json')
    actual = {str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.name != 'MANIFEST.json'}
    if actual != set(manifest['files']):
        raise ValueError('PACKAGE_INVENTORY_CHANGED')
    for name, digest in manifest['files'].items():
        p = ROOT / name
        if p.is_symlink() or filehash(p) != digest:
            raise ValueError('PACKAGE_HASH_CHANGED')
    return filehash(ROOT / 'MANIFEST.json')


def requests():
    data = load(ROOT / 'inputs.json')
    cases = {c['id']: c for c in data['cases']}
    system = (ROOT / 'system.txt').read_text()
    wires = []
    for name in ORDER:
        cid, arm = name.split('-')
        case = cases[cid]
        user = json.dumps(case['flat_context' if arm == 'F' else 'typed_context'], ensure_ascii=False)
        schema = case['response_schema']
        wires.append(dict(model=MODEL, messages=[dict(role='system', content=system), dict(role='user', content=user)],
                          format=schema, think=False, stream=False, keep_alive=0, truncate=False, options=dict(base.OPTIONS)))
    for wire in wires:
        native_bound(wire)
    return wires


def freeze(out, mode, started=None, present=False):
    binding = verify()
    out = Path(out).resolve()
    if out == ROOT or ROOT in out.parents or out.exists():
        raise ValueError('NEW_OUTPUT_DIRECTORY_REQUIRED')
    wires = requests()
    supervision = base.supervision(started, present) if mode == base.SUPERVISED else None
    if supervision:
        base.enforce_rental_deadline(dict(mode=mode, supervision=supervision), 180)
    out.mkdir(parents=True, mode=0o700)
    # Freeze every complete request before any dispatch. Gold never read here.
    for i, wire in enumerate(wires):
        save(out / f'call-{i:02d}.request.json', wire)
    save(out / 'plan.json', dict(mode=mode, model=MODEL, model_digest=DIGEST,
        options=base.OPTIONS, order=ORDER, max_calls=12, call_seconds=120, wall_seconds=1800,
        package_manifest_sha256=binding, supervision=supervision,
        request_hashes=[filehash(out / f'call-{i:02d}.request.json') for i in range(12)],
        native_fit_status='SOURCE_BOUND_VERIFIED', live_blocker=None,
        native_fit=[native_bound(w) for w in wires],
        semantic_error_gate=False, target_requests=0, human_expert_review='PENDING'))
    raw_save(out/'.plan.sha256',filehash(out/'plan.json').encode())


def validate(out):
    plan = load(out / 'plan.json')
    if (out/'.plan.sha256').read_text()!=filehash(out/'plan.json'):
        raise ValueError('PLAN_HASH_CHANGED')
    if plan['package_manifest_sha256'] != verify() or plan['order'] != ORDER:
        raise ValueError('FROZEN_PLAN_CHANGED')
    expected = requests()
    if plan.get('native_fit') != [native_bound(w) for w in expected] or plan.get('native_fit_status')!='SOURCE_BOUND_VERIFIED':
        raise ValueError('NATIVE_FIT_BINDING_CHANGED')
    if plan['mode'] not in ('fake', base.SUPERVISED) or plan['model_digest'] != DIGEST or plan['options'] != base.OPTIONS:
        raise ValueError('FIXED_CONFIGURATION_REQUIRED')
    if (plan['max_calls'], plan['call_seconds'], plan['wall_seconds']) != (12, 120, 1800):
        raise ValueError('FIXED_LIMITS_REQUIRED')
    for i, wire in enumerate(expected):
        path = out / f'call-{i:02d}.request.json'
        if load(path) != wire or filehash(path) != plan['request_hashes'][i]:
            raise ValueError('REQUEST_CHANGED')
    return plan


def raw_save(path, raw):
    with Path(path).open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)


def require_native_fit():
    """Check all 12 complete requests against the source-derived bound."""
    return [native_bound(wire) for wire in requests()]


def runtime_format_check():
    # Non-generating metadata check; actual runtime/digest checked by base98.
    if base.local_api('/api/version').get('version')!='0.35.0':
        raise ValueError('UNSUPPORTED_NATIVE_RUNTIME_VERSION')
    rows=[m for m in base.local_api('/api/tags').get('models',[]) if m.get('name')==MODEL]
    if len(rows)!=1 or rows[0].get('digest')!=DIGEST:
        raise ValueError('UNSUPPORTED_NATIVE_RUNTIME_DIGEST')
    show=base.local_api('/api/show',{'model':MODEL})
    if (show.get('model_info',{}).get('tokenizer.ggml.model')!='gemma4'
            or show.get('template','').strip()!='{{ .Prompt }}'
            or show.get('messages') or show.get('details',{}).get('family')!='gemma4'):
        raise ValueError('UNSUPPORTED_NATIVE_RUNTIME_FORMAT')


def worker(out, index):
    out = Path(out).resolve()
    plan = validate(out)
    state = load(out / 'state.json')
    if not (0 <= index < 12 and state['status'] == 'CALLING' and state['model_calls'] == index + 1
            and state['attempts'][-1]['index'] == index):
        raise ValueError('RESERVED_ATTEMPT_REQUIRED')
    if plan['mode'] != 'fake':
        # Recheck exact request envelope and source-derived input bound.
        require_native_fit()
        base.check_loopback()
        runtime_format_check()
        base.enforce_rental_deadline(plan, 120)
    raw_save(out / f'.dispatch-{index:02d}', plan['request_hashes'][index].encode())
    wire = load(out / f'call-{index:02d}.request.json')
    if plan['mode'] != 'fake':
        req = urllib.request.Request('http://127.0.0.1:11434/api/chat',
            data=json.dumps(wire).encode(), headers={'Content-Type':'application/json'})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=120) as response:
                raw = response.read(1048577)
        except http.client.IncompleteRead as exc:
            raw_save(out / f'call-{index:02d}.response.json', exc.partial)
            raise ValueError('INCOMPLETE_PROVIDER_BODY') from exc
        raw_save(out / f'call-{index:02d}.response.json', raw)
        if len(raw)>1048576: raise ValueError('PROVIDER_BODY_TOO_LARGE')
        return
    # Intentionally non-gold canned output; semantic errors must not gate.
    answer = dict(decision='STOP', hypothesis='REJECTED', evidence_ids=[wire['format']['properties']['evidence_ids']['items']['enum'][0]],
                  reason='Canned fake response, not model evidence.', expected_evidence='Canned fake; not assessed.')
    body = dict(model=MODEL, done=True, done_reason='stop', message=dict(role='assistant', content=json.dumps(answer)),
                prompt_eval_count=100, eval_count=40, fake=True)
    raw_save(out / f'call-{index:02d}.response.json', json.dumps(body).encode())


def technical(body, context):
    if body.get('model') != MODEL or body.get('done') is not True or body.get('done_reason') != 'stop':
        raise ValueError('INCOMPLETE_OR_WRONG_PROVIDER_RESULT')
    msg = body.get('message', {})
    if msg.get('role') != 'assistant' or msg.get('tool_calls'):
        raise ValueError('UNEXPECTED_PROVIDER_RESULT')
    try:
        proposal = base.parse_review(msg['content'], context)
        return dict(technical_valid=True, proposal=proposal)
    except (KeyError, ValueError, TypeError):
        return dict(technical_valid=False, error='COMPLETE_OUTPUT_SCHEMA_FAILURE')


def run(out):
    out = Path(out).resolve()
    with (out / 'job.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan = validate(out)
        # No restart/resume of a consumed or uncertain job. No reset option.
        if (out / 'state.json').exists() or list(out.glob('.dispatch-*')) or list(out.glob('call-*.response.json')):
            raise ValueError('EXISTING_JOB_NO_RESEND')
        state = dict(mode=plan['mode'], status='PREFLIGHT', model_calls=0, attempts=[], samples=[], target_requests=0,
                     human_expert_review='PENDING', semantic_review='PENDING_OFFLINE', unload='NOT_LOADED_BY_THIS_JOB',
                     supervision=plan['supervision'], native_fit_status=plan['native_fit_status'], complete_pairs=0)
        save(out / 'state.json', state)
        start = time.monotonic(); child = None; invoked = False
        fake = plan['mode'] == 'fake'
        try:
            if not fake:
                # Bound verified before non-generating runtime metadata checks.
                require_native_fit()
                base.enforce_rental_deadline(plan, 180)
                base.remote_preflight(plan, out)
                runtime_format_check()
            initial = base.sample(fake)
            if base.unsafe(initial, initial): raise ValueError('BASELINE_RESOURCE_BLOCK')
            state['samples'].append(initial)
            state['baseline'] = 'SIMULATED_OFFLINE_NOT_RESOURCE_EVIDENCE' if fake else 'MEASURING_60S_LINUX'
            if not fake:
                baseline_start=time.monotonic()
                while time.monotonic()-baseline_start<60:
                    base.enforce_rental_deadline(plan,120)
                    current=base.sample(False);state['samples'].append(current);save(out/'state.json',state)
                    if base.unsafe(current,initial) or base.local_api('/api/ps')['models']:
                        raise ValueError('BASELINE_RESOURCE_BLOCK')
                    time.sleep(2)
            cases = {c['id']: c for c in load(ROOT / 'inputs.json')['cases']}
            for index, name in enumerate(ORDER):
                validate(out)
                if not fake:
                    base.enforce_rental_deadline(plan,120)
                    if base.local_api('/api/ps')['models']:raise ValueError('OTHER_RESIDENT_MODEL')
                if time.monotonic() - start + 120 >= 1800:
                    raise ValueError('WALL_BUDGET')
                sample = base.sample(fake); state['samples'].append(sample)
                if base.unsafe(sample, initial):
                    raise ValueError('RESOURCE_STOP_PREFLIGHT')
                row = dict(index=index, case=name, started_at=time.time(), status='RESERVED',
                           request_sha256=plan['request_hashes'][index])
                state['attempts'].append(row); state['model_calls'] += 1
                state['status']='CALLING'; save(out / 'state.json', state)
                callstart = time.monotonic()
                child = subprocess.Popen([sys.executable, str(ROOT / 'runner.py'), 'worker', str(out), str(index)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                invoked = True
                while child.poll() is None:
                    if not fake:base.enforce_rental_deadline(plan)
                    sample = base.sample(fake); state['samples'].append(sample); save(out / 'state.json', state)
                    if base.unsafe(sample, initial): raise ValueError('RESOURCE_STOP')
                    if time.monotonic() - callstart >= 120: raise ValueError('CALL_TIMEOUT')
                    if time.monotonic() - start >= 1800: raise ValueError('WALL_BUDGET')
                    time.sleep(.02 if fake else 1)
                path = out / f'call-{index:02d}.response.json'
                if path.exists():
                    row['response_sha256']=filehash(path);save(out/'state.json',state)
                if child.returncode or not path.exists(): raise ValueError('PROVIDER_ERROR')
                row.update(response_sha256=filehash(path), elapsed_seconds=time.monotonic()-callstart, status='RESPONSE_SAVED')
                save(out / 'state.json', state)
                body = load(path)
                if type(body.get('prompt_eval_count')) is not int or body['prompt_eval_count']>plan['native_fit'][index]['input_tokens_upper']:
                    raise ValueError('PROVIDER_TOKEN_ACCOUNTING_INVALID')
                row.update(technical(body, cases[name.split('-')[0]]['flat_context']))
                row['usage'] = {k: body[k] for k in ('prompt_eval_count','eval_count','total_duration','load_duration','prompt_eval_duration','eval_duration','done_reason') if k in body}
                row['status']='RECORDED'
                state['complete_pairs'] = sum(all(any(r['case']==cid+'-'+arm and r['status']=='RECORDED' for r in state['attempts']) for arm in ('F','T')) for cid in cases)
                save(out / 'state.json', state)
                if not fake:
                    base.local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    if any(m['name']==MODEL for m in base.local_api('/api/ps')['models']):raise ValueError('UNLOAD_UNCONFIRMED')
            state['status']='COMPLETED_FAKE' if fake else 'COMPLETED'
        except Exception as exc:
            state['status']='STOPPED_INCOMPLETE';state['error']=str(exc)[:160]
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try: child.wait(timeout=3)
                except subprocess.TimeoutExpired: child.kill();child.wait(timeout=3)
            state['unload']='FAKE_NO_MODEL_LOADED' if fake else 'NOT_LOADED_BY_THIS_JOB'
            if not fake and invoked:
                try:
                    base.local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    state['unload']='CONFIRMED' if not any(m['name']==MODEL for m in base.local_api('/api/ps')['models']) else 'UNCONFIRMED'
                except Exception:state['unload']='UNCONFIRMED'
            state['elapsed_seconds']=time.monotonic()-start
            save(out / 'state.json', state)
            base.export(out)


def detach(out):
    out = Path(out).resolve();validate(out)
    with (out / 'job.log').open('ab') as log:
        child = subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'run',str(out)],
            stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,close_fds=True,cwd=ROOT)
    print(child.pid)


if __name__ == '__main__':
    parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='cmd',required=True)
    f=sub.add_parser('freeze');f.add_argument('out');f.add_argument('--mode',choices=['fake',base.SUPERVISED],required=True)
    f.add_argument('--rental-started-at');f.add_argument('--operator-present',action='store_true')
    for name in ('run','detach','export'):sub.add_parser(name).add_argument('out')
    w=sub.add_parser('worker');w.add_argument('out');w.add_argument('index',type=int)
    sub.add_parser('resources')
    a=parser.parse_args()
    if a.cmd=='freeze':freeze(a.out,a.mode,a.rental_started_at,a.operator_present)
    elif a.cmd=='resources':
        verify();s=base.sample(False);print(json.dumps(s));
        if base.unsafe(s,s):raise ValueError('RESOURCE_SNAPSHOT_BLOCKED')
    elif a.cmd=='worker':worker(a.out,a.index)
    elif a.cmd=='export':base.export(a.out)
    else:globals()[a.cmd](a.out)
