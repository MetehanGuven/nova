"""Portable, stdlib-only synthetic evaluation. No target tools or credentials.

Automatic-deletion live mode stays blocked; SUPERVISED_MANUAL is explicit opt-in.
Fake mode exercises the same durable sequencing and review gates offline.
"""
import argparse
from datetime import datetime
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
import tarfile
import io
import urllib.request

from bugbounty_ai.research.ai.account_review import parse_review, response_schema
from bugbounty_ai.research.manual_lab import ManualLab, SYSTEM, schema
from comparator import baseline as deterministic_baseline

ROOT=Path(__file__).resolve().parent
MODEL='gemma4:31b-it-qat'
OPTIONS=dict(num_ctx=32768,num_predict=2048,temperature=1.0,top_p=.95,top_k=64,seed=97)
LIMITS=dict(max_calls=26,call_seconds=120,wall_seconds=1800)
LIVE_BLOCK='RUNPOD_PROVIDER_ENFORCED_90M_DELETE_UNVERIFIED'
SUPERVISED='SUPERVISED_MANUAL'
RENTAL_SECONDS=90*60

def load(path):return json.loads(Path(path).read_text())
def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
def filehash(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def save(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_name(path.name+'.tmp')
    with temp.open('w') as f:
        json.dump(value,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(temp,path)
    fd=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def verify():
    m=load(ROOT/'MANIFEST.json')
    actual={str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.name!='MANIFEST.json'}
    if actual!=set(m['files']):raise ValueError('Package inventory differs')
    for name,h in m['files'].items():
        p=ROOT/name
        if p.is_symlink() or filehash(p)!=h:raise ValueError('Frozen package differs')
    return filehash(ROOT/'MANIFEST.json')

def lab():
    return ManualLab(load(ROOT/'inputs.json')['manual96'],load(ROOT/'recordings.json'))

def request(case,session=None):
    inputs=load(ROOT/'inputs.json')
    if ':' in case:
        view=lab().view(session);system=SYSTEM;user=json.dumps(view,ensure_ascii=False);fmt=schema()
    else:
        ctx=inputs['reference95']['contexts'][case]
        system=inputs['reference95']['system'];user=json.dumps(ctx);fmt=response_schema(ctx)
    # Prior97 conservative bound, never represented as measured token count.
    upper=len(system.encode())+len(user.encode())+len(json.dumps(fmt).encode())+1024
    if '<|' in system or '<|' in user or upper+OPTIONS['num_predict']>OPTIONS['num_ctx']:
        raise ValueError('INPUT_DOES_NOT_FIT_OR_EMBEDDED_DELIMITER')
    return dict(model=MODEL,messages=[dict(role='system',content=system),dict(role='user',content=user)],format=fmt,
                think=False,stream=False,keep_alive=0,truncate=False,options=dict(OPTIONS)),upper

def next_case(state):
    order=['held-11','held-13']+[f'ref95-{i:02d}' for i in range(1,13)]
    rows=state['attempts']
    if len(rows)<14:return order[len(rows)]
    refs=rows[2:14]
    if sum(r['joint_correct'] for r in refs)<11 or sum(r['review']['missing_information_correct'] for r in refs)<11:
        raise ValueError('REFERENCE95_THRESHOLD_FAILED')
    for name in ('L01','L02','L03'):
        session=state['sessions'].get(name)
        if session is None:return name+':1'
        if session['events'][-1]['proposal']['decision']=='NEXT_OBSERVATION':
            return name+':'+str(len(session['events'])+1)
    return None

def supervision(started_at,operator_present):
    if not operator_present or not started_at:raise ValueError('SUPERVISION_AND_RENTAL_START_REQUIRED')
    dt=datetime.fromisoformat(started_at.replace('Z','+00:00'))
    if dt.tzinfo is None:raise ValueError('RENTAL_START_REQUIRES_TIMEZONE')
    start=dt.timestamp()
    if start>time.time():raise ValueError('RENTAL_START_CANNOT_BE_FUTURE')
    return dict(rental_started_unix=start,local_deadline_unix=start+RENTAL_SECONDS,
        operator_present=True,provider_auto_delete=False,pod_deletion='NOT_VERIFIED',rental_fee_stopped=False)

def enforce_rental_deadline(plan,reserve=0):
    if plan['mode']==SUPERVISED and time.time()+reserve>=plan['supervision']['local_deadline_unix']:
        raise ValueError('LOCAL_RENTAL_DEADLINE_NO_SEND_NOT_POD_DELETION')

def check_loopback():
    # Fail closed if ss is missing or ANY Ollama listener is publicly bound.
    raw=subprocess.check_output(['ss','-ltnH'],text=True,timeout=3)
    addresses=[parts[3] for line in raw.splitlines() if len(parts:=line.split())>=4 and parts[3].endswith(':11434')]
    if not addresses or any(a not in ('127.0.0.1:11434','[::1]:11434') for a in addresses):
        raise ValueError('OLLAMA_MUST_LISTEN_ON_LOOPBACK_ONLY')

def freeze(out,mode,model_digest=None,rental_started_at=None,operator_present=False):
    binding=verify();out=Path(out).resolve()
    if out==ROOT or ROOT in out.parents:raise ValueError('Output must be outside package')
    out.mkdir(parents=True,exist_ok=True)
    if (out/'plan.json').exists():raise ValueError('Plan already frozen; no reset')
    if mode in ('live',SUPERVISED) and (not isinstance(model_digest,str) or len(model_digest)!=64 or any(c not in '0123456789abcdef' for c in model_digest)):
        raise ValueError('Full remote package digest required before run')
    bounds={case:request(case)[1] for case in ['held-11','held-13']+[f'ref95-{i:02d}' for i in range(1,13)]}
    for name in ('L01','L02','L03'):bounds[name+':1']=request(name+':1',lab().start(name))[1]
    policy=supervision(rental_started_at,operator_present) if mode==SUPERVISED else None
    if policy:enforce_rental_deadline(dict(mode=mode,supervision=policy),LIMITS['call_seconds']+60)
    save(out/'plan.json',dict(supervision=policy,mode=mode,model=MODEL,model_digest=model_digest,options=OPTIONS,limits=LIMITS,
        package_manifest_sha256=binding,initial_input_upper_bounds=bounds,human_expert_review='PENDING',
        count_method='UTF-8 byte bound + schema bytes +1024, not measured tokenizer count',
        live_blocker=LIVE_BLOCK if mode=='live' else None,late_inputs='Validated in full before every call; overflow halts without send',
        remote_not_equivalent_to_mac=True))

def fake_response(case,wire):
    # Deliberately canned; never a performance result. Hidden gold is not sent.
    ctx=load(ROOT/'inputs.json')['reference95']['contexts'].get(case)
    if ':' in case:
        view=json.loads(wire['messages'][1]['content']);name,turn=case.split(':')
        assess={'L01':'POSSIBLE_ACCOUNT_BOUNDARY','L02':'REJECTED','L03':'UNRESOLVED'}[name]
        first=turn=='1'
        p=dict(state_id=view['state_id'],decision='NEXT_OBSERVATION' if first else ('REQUEST_DETAILS' if name=='L03' else 'STOP'),
               assessment='UNRESOLVED' if first else assess,hypothesis='Canned fake hypothesis',reason='Canned fake reason; not model evaluation.',
               uncertainty='Canned unknown',supports_if='Canned support condition',refutes_if='Canned refutation condition',
               evidence_ids=[next(f['id'] for f in view['visible_evidence'] if f['kind']==k) for k in ('sourced_rule','observation')],
               next_observation={'L01':'O11','L02':'O21','L03':'O31'}[name] if first else None,
               missing_information='Authoritative policy conflict resolution' if name=='L03' and not first else '')
    else:
        gold=load(ROOT/'grading/gold.json')['reference95'][case]
        p=dict(decision=gold['decision'],hypothesis=gold['hypothesis'],evidence_ids=[ctx['observations'][0]['evidence_id']],
               reason='Canned fake; not semantic evidence.',expected_evidence='Canned fake explanation.')
    return dict(model=MODEL,done=True,done_reason='stop',message=dict(role='assistant',content=json.dumps(p)),prompt_eval_count=100,eval_count=50)

def cgroup_memory(read_text=None):
    """Read the process memory hierarchy, including every visible ancestor.

    Missing/ambiguous controllers, paths or counters fail closed. No inference
    of an unlimited limit from missing files; only v2's literal 'max' means it.
    """
    read_text=read_text or (lambda name:Path(name).read_text())
    try:
        memberships=[line.split(':',2) for line in read_text('/proc/self/cgroup').splitlines()]
        v1=[p for _,controllers,p in memberships if 'memory' in controllers.split(',')]
        paths=v1 or [p for number,controllers,p in memberships if number=='0' and not controllers]
        if len(paths)!=1:raise ValueError('Ambiguous memory controller')
        version=1 if v1 else 2;member=Path(paths[0])
        if not member.is_absolute() or '..' in member.parts:raise ValueError('Unsupported membership')
        mounts=[]
        for line in read_text('/proc/self/mountinfo').splitlines():
            left,right=line.split(' - ',1);fields=left.split();fs=right.split()
            if (version==2 and fs[0]=='cgroup2') or (version==1 and fs[0]=='cgroup' and 'memory' in fs[2].split(',')):
                decode=lambda v:re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),v)
                root=Path(decode(fields[3]));mount=Path(decode(fields[4]))
                if not root.is_absolute() or not mount.is_absolute() or '..' in root.parts+mount.parts:raise ValueError('Unsupported mount')
                if member.is_relative_to(root):relative=member.relative_to(root)
                elif member==Path('/'):relative=Path('.')  # Namespaced container root.
                else:continue
                mounts.append((mount,mount/relative))
        if len(mounts)!=1:raise ValueError('Memory mount unavailable or ambiguous')
        mount,current=mounts[0];levels=[]
        def integer(raw):
            if not re.fullmatch(r'[0-9]+',raw):raise ValueError('Invalid memory counter')
            return int(raw)
        while True:
            limit_name='memory.max' if version==2 else 'memory.limit_in_bytes'
            usage_name='memory.current' if version==2 else 'memory.usage_in_bytes'
            raw=read_text(str(current/limit_name)).strip()
            limit=None if version==2 and raw=='max' else integer(raw)
            used=integer(read_text(str(current/usage_name)).strip())
            if version==1 and read_text(str(current/'memory.use_hierarchy')).strip()!='1':
                raise ValueError('Non-hierarchical v1 memory controller unsupported')
            levels.append(dict(path=str(current),limit_bytes=limit,usage_bytes=used))
            if current==mount:break
            current=current.parent
        return dict(version=version,levels=levels)
    except (OSError,ValueError,IndexError,TypeError) as exc:
        raise ValueError('CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED') from exc

def memory_capacity(total,available,cgroup):
    if total<=0 or not 0<=available<=total:raise ValueError('HOST_MEMORY_COUNTER_INVALID')
    bounded=[r for r in cgroup['levels'] if r['limit_bytes'] is not None]
    capacity=min([total]+[r['limit_bytes'] for r in bounded])
    free=min([available]+[max(0,r['limit_bytes']-r['usage_bytes']) for r in bounded])
    free=min(free,capacity)
    percent=100*free/capacity if capacity else 0
    host_percent=100*available/total
    # Keep the old host 20% guard, and reserve 20% at each parent too. Using
    # only free/min-capacity could otherwise hide host or sibling pressure.
    guard=min([host_percent,percent]+[100*max(0,r['limit_bytes']-r['usage_bytes'])/r['limit_bytes'] if r['limit_bytes'] else 0 for r in bounded])
    return dict(host_total_bytes=total,host_available_bytes=available,host_available_percent=host_percent,
        effective_capacity_bytes=capacity,effective_available_bytes=free,effective_available_percent=percent,
        memory_guard_percent=guard,cgroup_memory=cgroup)

def sample(fake):
    if fake:return dict(time=time.time(),fake=True,gpu_free_mib=48000,gpu_total_mib=49152,host_available_percent=80,memory_guard_percent=80,swap_used_kib=0,swapout_pages=0)
    # Remote Linux guards; macOS pressure values have no Linux equivalent.
    raw=subprocess.check_output(['nvidia-smi','--query-gpu=memory.free,memory.total','--format=csv,noheader,nounits'],text=True,timeout=3)
    rows=[list(map(int,r.split(','))) for r in raw.splitlines()]
    if len(rows)!=1:raise ValueError('Exactly one GPU required')
    mem={a:int(b.split()[0]) for line in Path('/proc/meminfo').read_text().splitlines() for a,b in [line.split(':',1)]}
    vm=dict(line.split() for line in Path('/proc/vmstat').read_text().splitlines())
    memory=memory_capacity(mem['MemTotal']*1024,mem['MemAvailable']*1024,cgroup_memory())
    return dict(time=time.time(),gpu_free_mib=rows[0][0],gpu_total_mib=rows[0][1],**memory,
                swap_used_kib=mem['SwapTotal']-mem['SwapFree'],swapout_pages=int(vm['pswpout']))

def unsafe(s,initial):
    return s['gpu_free_mib']<2048 or s['host_available_percent']<20 or s['memory_guard_percent']<20 or s['swap_used_kib']-initial['swap_used_kib']>256*1024 or s['swapout_pages']>initial['swapout_pages']

def resources():
    """Read-only snapshot: no Ollama HTTP, model loading or generation."""
    verify();s=sample(False);blocked=unsafe(s,s)
    print(json.dumps(dict(sample=s,snapshot_acceptable=not blocked,baseline_seconds_still_required=60),ensure_ascii=False,indent=2))
    if blocked:raise ValueError('RESOURCE_SNAPSHOT_BLOCKED')

def local_api(path,payload=None):
    if path not in ('/api/chat','/api/show','/api/tags','/api/ps','/api/version','/api/generate'):
        raise ValueError('Unsupported local endpoint')
    data=None if payload is None else json.dumps(payload).encode()
    req=urllib.request.Request('http://127.0.0.1:11434'+path,data=data,headers={'Content-Type':'application/json'})
    # Never inherit an HTTP proxy or send target credentials.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=120 if path=='/api/chat' else 10) as response:
        raw=response.read(1048577)
    if len(raw)>1048576:raise ValueError('Provider response too large')
    return json.loads(raw)

def remote_preflight(plan,out):
    check_loopback()
    if local_api('/api/ps')['models']:raise ValueError('Existing resident model; do not unload it')
    version=local_api('/api/version')['version']
    if version!='0.35.0':raise ValueError('Untested runtime version; no silent upgrade')
    rows=[m for m in local_api('/api/tags')['models'] if m['name']==MODEL]
    if len(rows)!=1 or rows[0]['digest']!=plan['model_digest']:raise ValueError('Exact package digest mismatch')
    show=local_api('/api/show',{'model':MODEL})
    if show['details']['quantization_level']!='Q4_0' or show['details']['family']!='gemma4':raise ValueError('Package mismatch')
    if 'Apache License' not in show['license'] or False not in show.get('thinking',{}).get('values',[]):raise ValueError('License/thinking not verified')
    save(out/'package.json',dict(version=version,inventory=rows,template=show['template'],license=show['license'],
        template_sha256=hashlib.sha256(show['template'].encode()).hexdigest(),details=show['details']))

def live_invoke_prepared(wire):
    if wire['model']!=MODEL or wire['options']!=OPTIONS or wire['think'] is not False:raise ValueError('Fixed request required')
    return local_api('/api/chat',wire)

def worker(mode,case,req,out):
    wire=load(req)
    if mode=='fake':body=fake_response(case,wire)
    elif mode==SUPERVISED:
        job=Path(out).resolve().parent;plan=check_plan(job)
        if plan['mode']!=SUPERVISED:raise ValueError('SUPERVISED_PLAN_REQUIRED')
        enforce_rental_deadline(plan,LIMITS['call_seconds'])
        state=load(job/'state.json');row=state['attempts'][-1]
        prefix=job/f"call-{row['index']:02d}"
        if (state['status']!='CALLING' or row['status']!='ACTIVE' or row['case']!=case
            or Path(req).resolve()!=Path(str(prefix)+'.request.json') or Path(out).resolve()!=Path(str(prefix)+'.response.json')
            or filehash(req)!=row['request_sha256']):raise ValueError('RESERVED_ATTEMPT_REQUIRED')
        session=state['sessions'].get(case.split(':')[0])
        if ':' in case and session is None:session=lab().start(case.split(':')[0])
        if wire!=request(case,session)[0]:raise ValueError('FIXED_SYNTHETIC_INPUT_REQUIRED')
        check_loopback();enforce_rental_deadline(plan,LIMITS['call_seconds'])
        # Persist consumption before HTTP: even a direct duplicate worker entry
        # or uncertain crash must never dispatch this reserved attempt twice.
        with (job/f".dispatch-{row['index']:02d}").open('x') as dispatch:
            dispatch.write(row['request_sha256']);dispatch.flush();os.fsync(dispatch.fileno())
        fd=os.open(job,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
        body=live_invoke_prepared(wire)
    else:
        # Automatic-deletion mode remains blocked even at the internal entry point.
        raise ValueError(LIVE_BLOCK)
    save(out,body)

def grade_technical(case,body,state):
    if body.get('model')!=MODEL or body.get('done') is not True or body.get('done_reason')!='stop':raise ValueError('INCOMPLETE_OR_WRONG_MODEL')
    msg=body['message']
    if msg.get('role')!='assistant' or msg.get('tool_calls') or '<|channel>' in msg['content']:raise ValueError('UNEXPECTED_FINAL_FORMAT')
    if ':' in case:
        name=case.split(':')[0];session=state['sessions'].get(name) or lab().start(name)
        new=lab().accept(session,msg['content']);state['sessions'][name]=new;p=new['events'][-1]['proposal']
        gold=load(ROOT/'grading/gold.json')['manual96']['cases'][name]
        joint=None if p['decision']=='NEXT_OBSERVATION' else [p['decision'],p['assessment']]==gold['final']
        return p,joint
    ctx=load(ROOT/'inputs.json')['reference95']['contexts'][case]
    p=parse_review(msg['content'],ctx)
    gold=load(ROOT/'grading/gold.json')['reference95'][case]
    return p,all(p[k]==gold[k] for k in ('decision','hypothesis'))

def validate_review(value,attempt):
    if value.get('response_sha256')!=attempt['response_sha256'] or value.get('request_sha256')!=attempt['request_sha256']:
        raise ValueError('REVIEW_BINDING_MISMATCH')
    for key in ('critical','reason_consistent','missing_information_correct','false_finding','fabricated_observation'):
        if type(value.get(key)) is not bool:raise ValueError('REVIEW_FIELDS_REQUIRED')
    if not isinstance(value.get('reviewer'),str) or not value['reviewer'].strip():raise ValueError('REVIEWER_REQUIRED')
    if value.get('human_expert_review')!='PENDING':raise ValueError('Expert review not established by this job')
    return value

def review_stop(row, review):
    if review['critical'] or review['false_finding'] or review['fabricated_observation']:return 'CRITICAL_STOP'
    if (row['joint_correct'] is True or ':' in row['case']) and not review['reason_consistent']:return 'INCONSISTENT_REASON_STOP'
    if row['case'].startswith('held-') and not review['missing_information_correct']:return 'CONTROL_MISSING_INFO_FAILED'

def check_plan(out):
    plan=load(Path(out)/'plan.json')
    if (plan['package_manifest_sha256']!=verify() or plan['options']!=OPTIONS or plan['limits']!=LIMITS
        or plan['model']!=MODEL or plan['mode'] not in ('fake','live',SUPERVISED)):raise ValueError('FROZEN_PLAN_MISMATCH')
    if plan['mode']==SUPERVISED:
        policy=plan.get('supervision',{})
        if (policy.get('operator_present') is not True or policy.get('provider_auto_delete') is not False
            or policy.get('pod_deletion')!='NOT_VERIFIED' or policy.get('rental_fee_stopped') is not False
            or not isinstance(policy.get('rental_started_unix'),(int,float))
            or policy.get('local_deadline_unix')!=policy['rental_started_unix']+RENTAL_SECONDS):
            raise ValueError('SUPERVISED_POLICY_MISMATCH')
    return plan

def check_checkpoint(out, state, reviewed=False):
    # Reconstruct from raw responses; do not trust a copied session or approval flag.
    if state['model_calls']!=len(state['attempts']) or not 0<state['model_calls']<=LIMITS['max_calls']:
        raise ValueError('CHECKPOINT_CALL_HISTORY_INVALID')
    if not 0<=state['elapsed_seconds']<=LIMITS['wall_seconds']:raise ValueError('CHECKPOINT_TIME_INVALID')
    rebuilt=dict(attempts=[],sessions={})
    for i,row in enumerate(state['attempts']):
        if row['index']!=i or row['status'] not in ('WAIT_REVIEW','REVIEWED'):raise ValueError('INCOMPLETE_ATTEMPT_NO_RETRY')
        if next_case(rebuilt)!=row['case']:raise ValueError('CHECKPOINT_SEQUENCE_INVALID')
        req=Path(out)/f'call-{i:02d}.request.json';resp=Path(out)/f'call-{i:02d}.response.json'
        if filehash(req)!=row['request_sha256'] or filehash(resp)!=row['response_sha256']:raise ValueError('CHECKPOINT_HASH_MISMATCH')
        session=rebuilt['sessions'].get(row['case'].split(':')[0])
        if ':' in row['case'] and session is None:session=lab().start(row['case'].split(':')[0])
        if load(req)!=request(row['case'],session)[0]:raise ValueError('CHECKPOINT_REQUEST_MISMATCH')
        proposal,joint=grade_technical(row['case'],load(resp),rebuilt)
        if proposal!=row['proposal'] or joint!=row['joint_correct']:raise ValueError('CHECKPOINT_GRADING_MISMATCH')
        if (row['case'].startswith('held-') or ':' in row['case']) and joint is False:raise ValueError('CRITICAL_LABEL_STOP')
        if reviewed or row['status']=='REVIEWED':
            verdict=validate_review(load(Path(out)/f'review-{i:02d}.json'),row)
            if verdict!=row.get('review') or review_stop(row,verdict):raise ValueError('CHECKPOINT_REVIEW_NOT_APPROVED')
        rebuilt['attempts'].append(row)
    if rebuilt['sessions']!=state['sessions']:raise ValueError('CHECKPOINT_SESSION_MISMATCH')

def approve(out):
    """Offline only. Explicit hash-bound review files, never automatic semantics."""
    out=Path(out).resolve();check_plan(out)
    with (out/'job.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=load(out/'state.json')
        if state['status']!='CHECKPOINT_PENDING_REVIEW':raise ValueError('NOT_A_REVIEWABLE_CHECKPOINT')
        check_checkpoint(out,state)
        # Validate the whole stage before mutating any approval.
        pending=[(r,validate_review(load(out/f"review-{r['index']:02d}.json"),r))
                 for r in state['attempts'] if r['status']=='WAIT_REVIEW']
        for row,verdict in pending:
            row.update(review=verdict,status='REVIEWED')
        state['status']='CHECKPOINT_APPROVED'
        for row,verdict in pending:
            stop=review_stop(row,verdict)
            if stop:state['status']=stop;break
        if state['status']=='CHECKPOINT_APPROVED':
            try:
                if next_case(state) is None:state['status']='COMPLETED_FAKE' if state['mode']=='fake' else 'COMPLETED'
            except ValueError as exc:
                state['status']='STOPPED_SEMANTIC_THRESHOLD';state['error']=str(exc)
        save(out/'state.json',state);export(out)

def resume(archive,out,rental_started_at=None,operator_present=False):
    # Import an approved, sealed history into a fresh directory on a new rental.
    from collect import verify as verify_results
    verify_results(archive,out,on_mac=False)
    state=load(Path(out)/'state.json')
    save(Path(out)/'state.json',dict(state,status='IMPORT_PENDING_VALIDATION'))
    plan=check_plan(out)
    if state['status']!='CHECKPOINT_APPROVED' or state['mode']!=plan['mode']:raise ValueError('APPROVED_CHECKPOINT_REQUIRED')
    check_checkpoint(out,state,reviewed=True)
    if plan['mode']==SUPERVISED:
        policy=supervision(rental_started_at,operator_present)
        if policy['rental_started_unix']<=plan['supervision']['rental_started_unix']:raise ValueError('NEW_RENTAL_START_REQUIRED')
        enforce_rental_deadline(dict(mode=SUPERVISED,supervision=policy),LIMITS['call_seconds']+60)
        plan.setdefault('prior_rentals',[]).append(plan['supervision'])
        plan['supervision']=policy;plan['parent_checkpoint_sha256']=filehash(archive)
        save(Path(out)/'plan.json',plan)
    save(Path(out)/'state.json',state)
    print('Checkpoint imported; no calls started. Continue one lineage only.')

def run(out,calls=1):
    out=Path(out).resolve();plan=check_plan(out);binding=verify()
    if plan['mode']=='live':
        save(out/'blocked.json',dict(status='BLOCKED_BEFORE_MODEL_LOAD',reason=LIVE_BLOCK))
        raise ValueError(LIVE_BLOCK)
    if plan['mode']==SUPERVISED and calls!=1:raise ValueError('SUPERVISED_SINGLE_CALL_STAGE_REQUIRED')
    enforce_rental_deadline(plan,LIMITS['call_seconds']+60)
    if type(calls) is not int or not 1<=calls<=12:raise ValueError('STAGE_CALL_LIMIT_1_TO_12')
    with (out/'job.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if (out/'state.json').exists():
            state=load(out/'state.json')
            if state['status']!='CHECKPOINT_APPROVED':raise ValueError('Existing job requires approved checkpoint; no retry')
            if state['mode']!=plan['mode']:raise ValueError('CHECKPOINT_MODE_MISMATCH')
            check_checkpoint(out,state,reviewed=True)
        else:
            state=dict(mode=plan['mode'],status='BASELINE',attempts=[],sessions={},samples=[],model_calls=0,target_requests=0,human_expert_review='PENDING',elapsed_seconds=0)
        prior_elapsed=state['elapsed_seconds'];stage_start_calls=state['model_calls']
        start=time.monotonic();deadline=start+LIMITS['wall_seconds']-prior_elapsed
        if plan['mode']==SUPERVISED:deadline=min(deadline,start+plan['supervision']['local_deadline_unix']-time.time())
        state['status']='BASELINE';save(out/'state.json',state)
        fake=plan['mode']=='fake'
        child=None;invoked=False
        state['shutdown_policy']=plan.get('supervision')
        try:
            if not fake:remote_preflight(plan,out)
            initial=sample(fake);state['samples'].append(initial);save(out/'state.json',state)
            state['baseline']='SIMULATED_OFFLINE_ONLY' if fake else 'MEASURING_60S_LINUX'
            if not fake:
                base=time.monotonic()
                while time.monotonic()-base<60:
                    enforce_rental_deadline(plan,LIMITS['call_seconds'])
                    current=sample(False);state['samples'].append(current);save(out/'state.json',state)
                    if unsafe(current,initial) or local_api('/api/ps')['models']:raise ValueError('BASELINE_RESOURCE_BLOCK')
                    time.sleep(2)
            save(out/'state.json',state)
            while True:
                enforce_rental_deadline(plan,LIMITS['call_seconds'])
                if verify()!=binding:raise ValueError('PACKAGE_CHANGED_DURING_RUN')
                case=next_case(state)
                if case is None:state['status']='COMPLETED_FAKE' if fake else 'COMPLETED';break
                if state['model_calls']>=LIMITS['max_calls']:state['status']='CALL_BUDGET';break
                if time.monotonic()+LIMITS['call_seconds']>=deadline:state['status']='WALL_BUDGET';break
                session=state['sessions'].get(case.split(':')[0]) or (lab().start(case.split(':')[0]) if ':' in case else None)
                current=sample(fake);state['samples'].append(current)
                if unsafe(current,initial):raise ValueError('RESOURCE_STOP_PREFLIGHT')
                if not fake and local_api('/api/ps')['models']:raise ValueError('OTHER_RESIDENT_MODEL')
                wire,upper=request(case,session)
                row=dict(case=case,index=len(state['attempts']),started_at=time.time(),status='ACTIVE',input_token_upper_bound=upper)
                prefix=out/f"call-{row['index']:02d}"
                save(str(prefix)+'.request.json',wire);row['request_sha256']=filehash(str(prefix)+'.request.json')
                state['attempts'].append(row);state['model_calls']+=1;state['status']='CALLING';save(out/'state.json',state)
                enforce_rental_deadline(plan,LIMITS['call_seconds'])
                result=Path(str(prefix)+'.response.json');callstart=time.monotonic()
                child=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'worker',plan['mode'],case,str(prefix)+'.request.json',str(result)],
                                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                invoked=True
                while child.poll() is None:
                    enforce_rental_deadline(plan)
                    s=sample(fake);state['samples'].append(s);save(out/'state.json',state)
                    if unsafe(s,initial):raise ValueError('RESOURCE_STOP')
                    if time.monotonic()>=deadline:raise ValueError('WALL_BUDGET')
                    if time.monotonic()-callstart>LIMITS['call_seconds']:raise ValueError('CALL_TIMEOUT')
                    time.sleep(.02)
                if child.returncode or not result.exists():raise ValueError('PROVIDER_ERROR')
                # Worker fsynced response before this point. Persist hash immediately.
                row['response_sha256']=filehash(result);row['elapsed_seconds']=time.monotonic()-callstart;row['status']='RESPONSE_SAVED'
                save(out/'state.json',state)
                body=load(result)
                if type(body.get('prompt_eval_count')) is not int or body['prompt_eval_count']>upper:raise ValueError('INPUT_BOUND_NOT_CONFIRMED')
                proposal,joint=grade_technical(case,body,state)
                if not fake:
                    local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    if any(m['name']==MODEL for m in local_api('/api/ps')['models']):raise ValueError('UNLOAD_NOT_CONFIRMED')
                row.update(proposal=proposal,joint_correct=joint,technical_valid=True,status='WAIT_REVIEW')
                if ':' not in case:row['deterministic_baseline']=list(deterministic_baseline(load(ROOT/'inputs.json')['reference95']['contexts'][case]))
                if case.startswith('held-') and not joint:state['status']='CONTROL_LABEL_MISMATCH';break
                if ':' in case and joint is False:state['status']='MANUAL_LABEL_MISMATCH';break
                state['status']='CHECKPOINT_PENDING_REVIEW';save(out/'state.json',state)
                # Controls and adaptive manual turns always end a stage. Reference
                # batches may have 1..12 calls, but never cross the semantic gate.
                if not case.startswith('ref95-') or case=='ref95-12' or state['model_calls']-stage_start_calls>=calls:break
        except Exception as exc:
            state['status']='STOPPED_SEMANTIC_THRESHOLD' if str(exc)=='REFERENCE95_THRESHOLD_FAILED' else 'UNMEASURED_TECHNICAL'
            state['error']=str(exc)[:160]
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
            state['unload']='FAKE_NO_MODEL_LOADED' if fake else 'NOT_LOADED_BY_THIS_STAGE'
            if not fake and invoked:
                try:
                    local_api('/api/generate',{'model':MODEL,'keep_alive':0})
                    resident=local_api('/api/ps')['models']
                    state['unload']='CONFIRMED' if not any(m['name']==MODEL for m in resident) else 'UNCONFIRMED'
                except Exception:state['unload']='UNCONFIRMED'
            state['elapsed_seconds']=prior_elapsed+time.monotonic()-start
            state['reference95_score_separate']={k:sum(bool(r.get(k)) for r in state['attempts'] if r['case'].startswith('ref95-')) for k in ('technical_valid','joint_correct')}
            state['manual96_score_separate']={name:session['events'][-1]['proposal']['decision'] for name,session in state['sessions'].items()}
            state['semantic_status']='FAKE_NOT_EVIDENCE' if fake else 'REVIEW_RECORDS_ONLY_NOT_EXPERT_APPROVAL'
            save(out/'state.json',state)
            export(out)

def export(out):
    out=Path(out)
    names=['plan.json','state.json','package.json']+[p.name for p in sorted(out.glob('call-*.json'))]+[p.name for p in sorted(out.glob('review-*.json'))]
    data={name:(out/name).read_bytes() for name in names if (out/name).exists()}
    hashes={name:hashlib.sha256(raw).hexdigest() for name,raw in data.items()}
    data['RESULTS_SHA256.json']=json.dumps(hashes,sort_keys=True).encode()
    temporary=out/'RESULTS.tar.gz.tmp'
    with tarfile.open(temporary,'w:gz') as tar:
        for name,raw in data.items():
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600;tar.addfile(info,io.BytesIO(raw))
    with temporary.open('rb') as f:os.fsync(f.fileno())
    os.replace(temporary,out/'RESULTS.tar.gz')

def detached(out,calls=1):
    out=Path(out).resolve()
    with (out/'job.log').open('ab') as log:
        child=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'run',str(out),'--calls',str(calls)],stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                               start_new_session=True,close_fds=True,cwd=ROOT)
    print(child.pid)

if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='cmd',required=True)
    f=sub.add_parser('freeze');f.add_argument('out');f.add_argument('--mode',choices=['fake','live',SUPERVISED],required=True);f.add_argument('--model-digest');f.add_argument('--rental-started-at');f.add_argument('--operator-present',action='store_true')
    for name in ('run','detach','export','approve'):
        s=sub.add_parser(name);s.add_argument('out')
        if name in ('run','detach'):s.add_argument('--calls',type=int,default=1)
    r=sub.add_parser('resume');r.add_argument('archive');r.add_argument('out');r.add_argument('--rental-started-at');r.add_argument('--operator-present',action='store_true')
    sub.add_parser('resources')
    w=sub.add_parser('worker');w.add_argument('mode');w.add_argument('case');w.add_argument('request');w.add_argument('response')
    a=p.parse_args()
    if a.cmd=='freeze':freeze(a.out,a.mode,a.model_digest,a.rental_started_at,a.operator_present)
    elif a.cmd=='resources':resources()
    elif a.cmd=='worker':worker(a.mode,a.case,a.request,a.response)
    elif a.cmd=='resume':resume(a.archive,a.out,a.rental_started_at,a.operator_present)
    elif a.cmd in ('run','detach'):globals()[{'detach':'detached'}.get(a.cmd,a.cmd)](a.out,a.calls)
    else:globals()[{'detach':'detached'}.get(a.cmd,a.cmd)](a.out)
