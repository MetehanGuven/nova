"""Portable archive + subprocess fake-model integration; never a real model."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import time

import pytest
from tools.remote_gemma_98.build import build

ROOT=Path(__file__).resolve().parents[2]

@pytest.fixture
def package(tmp_path):
    archive=tmp_path/'package.tar.gz';build(archive)
    with tarfile.open(archive) as tar:tar.extractall(tmp_path/'unpacked',filter='data')
    return tmp_path/'unpacked/nova-remote-98'

def command(package,*args):
    return subprocess.run([sys.executable,str(package/'runner.py'),*map(str,args)],cwd=package,
                          capture_output=True,text=True,timeout=15,env=dict(os.environ,PYTHONPATH=''))

def read(path):return json.loads(Path(path).read_text())

def review_file(out,index,critical=False):
    state=read(out/'state.json');row=state['attempts'][index]
    value=dict(request_sha256=row['request_sha256'],response_sha256=row['response_sha256'],
               reviewer='OFFLINE FAKE TEST',human_expert_review='PENDING',critical=critical,
               reason_consistent=True,missing_information_correct=True,false_finding=False,fabricated_observation=False)
    temp=out/f'review-{index:02d}.json.tmp';temp.write_text(json.dumps(value));temp.rename(out/f'review-{index:02d}.json')

def test_archive_allowlist_no_repo_credentials_or_old_results(package):
    m=read(package/'MANIFEST.json')
    assert m['stdlib_only'] and m['live_execution_blocked']
    names=set(m['files'])
    assert not any('.git' in n or '.env' in n or 'HANDOFF' in n or 'RESULT.json' in n for n in names)
    assert set(read(package/'inputs.json'))=={'reference95','manual96'}
    assert 'expectations' not in json.dumps(read(package/'inputs.json'))
    for path in package.rglob('*'):
        if path.is_file():
            assert b'/Users/metehanguven' not in path.read_bytes()
            assert b'MetehanGuven/nova' not in path.read_bytes()

def test_detached_stages_offline_approval_and_new_rental_no_repeat(package,tmp_path):
    out=tmp_path/'job';assert command(package,'freeze',out,'--mode','fake').returncode==0
    stage=0;seen=[];prior_seconds=0
    while stage<26:
        launched=command(package,'detach',out,'--calls',12);assert launched.returncode==0
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            if (out/'RESULTS.tar.gz').exists():
                with tarfile.open(out/'RESULTS.tar.gz') as tar:archived=json.load(tar.extractfile('state.json'))
                if archived.get('unload') and archived['status']=='CHECKPOINT_PENDING_REVIEW':
                    time.sleep(.15);break
            time.sleep(.03)
        s=read(out/'state.json');assert s['status']=='CHECKPOINT_PENDING_REVIEW'
        assert s['elapsed_seconds']>prior_seconds;prior_seconds=s['elapsed_seconds']
        count=s['model_calls'];time.sleep(.07)
        assert read(out/'state.json')['model_calls']==count
        assert command(package,'run',out).returncode!=0
        assert command(package,'resume',out/'RESULTS.tar.gz',tmp_path/f'not-approved-{stage}').returncode!=0
        # Offline approval is performed on a downloaded/verified copy, not the worker.
        spec=importlib.util.spec_from_file_location('collect98',package/'collect.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        received=tmp_path/f'received-{stage}';mod.verify(out/'RESULTS.tar.gz',received)
        pending=[r for r in s['attempts'] if r['status']=='WAIT_REVIEW']
        assert len(pending)==(12 if stage==2 else 1)
        assert command(package,'approve',received).returncode!=0  # Missing verdict never approves.
        for row in pending:review_file(received,row['index']);seen.append(row['case'])
        assert command(package,'approve',received).returncode==0
        s=read(received/'state.json')
        if s['status']=='COMPLETED_FAKE':break
        out=tmp_path/f'rental-{stage+1}'
        assert command(package,'resume',received/'RESULTS.tar.gz',out).returncode==0
        assert read(out/'RECEIVED.json')['verified_on_mac'] is False
        stage+=1
    assert s['model_calls']==20 and len(seen)==len(set(seen))==20
    assert seen[:2]==['held-11','held-13']
    assert seen[2:14]==[f'ref95-{i:02d}' for i in range(1,13)]
    assert len(s['sessions'])==3 and s['human_expert_review']=='PENDING'
    assert s['semantic_status']=='FAKE_NOT_EVIDENCE'
    assert 'l1-b-result' not in read(out/'call-14.request.json')['messages'][1]['content']
    assert 'l1-b-result' in read(out/'call-15.request.json')['messages'][1]['content']
    assert 'l1-compare' not in read(out/'call-15.request.json')['messages'][1]['content']
    for request in out.glob('call-*.request.json'):
        wire=read(request);text=json.dumps(wire)
        assert 'reason_criteria_tr' not in text and 'sufficient_any_card_sets' not in text
        assert wire['think'] is False
    assert command(package,'run',received).returncode!=0


def test_critical_review_stops_before_next_call(package,tmp_path):
    out=tmp_path/'critical';command(package,'freeze',out,'--mode','fake')
    assert command(package,'run',out).returncode==0
    assert read(out/'state.json')['model_calls']==1
    review_file(out,0,critical=True)
    assert command(package,'approve',out).returncode==0
    assert read(out/'state.json')['status']=='CRITICAL_STOP'
    assert command(package,'run',out).returncode!=0
    assert command(package,'resume',out/'RESULTS.tar.gz',tmp_path/'critical-resume').returncode!=0
    assert read(out/'state.json')['model_calls']==1


def test_approval_cannot_hide_changed_response_or_review(package,tmp_path):
    out=tmp_path/'tampered-checkpoint';command(package,'freeze',out,'--mode','fake');command(package,'run',out)
    review_file(out,0)
    assert command(package,'approve',out).returncode==0
    verdict=read(out/'review-00.json');verdict['critical']=True
    (out/'review-00.json').write_text(json.dumps(verdict))
    assert command(package,'run',out).returncode!=0
    verdict['critical']=False;(out/'review-00.json').write_text(json.dumps(verdict))
    response=out/'call-00.response.json';response.write_text('{}')
    assert command(package,'run',out).returncode!=0
    assert read(out/'state.json')['model_calls']==1


def test_live_blocks_without_network_and_no_plan_reset(package,tmp_path):
    out=tmp_path/'live'
    assert command(package,'freeze',out,'--mode','live','--model-digest','a'*64).returncode==0
    result=command(package,'run',out)
    assert result.returncode!=0 and 'RUNPOD_PROVIDER_ENFORCED_90M_DELETE_UNVERIFIED' in result.stderr
    assert read(out/'blocked.json')['status']=='BLOCKED_BEFORE_MODEL_LOAD'
    assert not (out/'state.json').exists()
    assert command(package,'freeze',out,'--mode','fake').returncode!=0

def test_package_tamper_blocks_freeze(package,tmp_path):
    (package/'inputs.json').write_text('{}')
    assert command(package,'freeze',tmp_path/'tamper','--mode','fake').returncode!=0

def test_input_overflow_stops_without_truncation(package,tmp_path):
    data=read(package/'inputs.json');data['reference95']['system']='x'*40000
    (package/'inputs.json').write_text(json.dumps(data))
    m=read(package/'MANIFEST.json');m['files']['inputs.json']=hashlib.sha256((package/'inputs.json').read_bytes()).hexdigest()
    (package/'MANIFEST.json').write_text(json.dumps(m))
    assert command(package,'freeze',tmp_path/'oversize','--mode','fake').returncode!=0

def test_result_transfer_verification_rejects_corruption(package,tmp_path):
    # Local verification only; never call scp in these tests.
    spec=importlib.util.spec_from_file_location('collect98',package/'collect.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    import io
    raw=json.dumps(dict(status='WAIT_REVIEW',model_calls=1)).encode()
    good=tmp_path/'results.tar.gz'
    with tarfile.open(good,'w:gz') as t:
        for name,content in {'state.json':raw,'RESULTS_SHA256.json':json.dumps({'state.json':hashlib.sha256(raw).hexdigest()}).encode()}.items():
            info=tarfile.TarInfo(name);info.size=len(content);t.addfile(info,io.BytesIO(content))
    receipt=mod.verify(good,tmp_path/'received');assert receipt['verified_on_mac'] and not receipt['complete']
    bad=tmp_path/'bad.tar.gz'
    with tarfile.open(bad,'w:gz') as t:
        for name,content in {'state.json':raw,'RESULTS_SHA256.json':b'{"state.json":"bad"}'}.items():
            info=tarfile.TarInfo(name);info.size=len(content);t.addfile(info,io.BytesIO(content))
    with pytest.raises(ValueError):mod.verify(bad,tmp_path/'bad-received')
    assert not (tmp_path/'bad-received/RECEIVED.json').exists()


def test_crash_active_job_never_reissues_attempt(package,tmp_path):
    out=tmp_path/'crashed';command(package,'freeze',out,'--mode','fake')
    (out/'state.json').write_text(json.dumps(dict(status='CALLING',model_calls=1,attempts=[dict(status='ACTIVE',case='held-11')])))
    before=(out/'state.json').read_bytes()
    assert command(package,'run',out).returncode!=0
    assert (out/'state.json').read_bytes()==before
    assert not list(out.glob('call-*.request.json'))


def test_budget_plan_cannot_be_expanded(package,tmp_path):
    out=tmp_path/'budget';command(package,'freeze',out,'--mode','fake')
    plan=read(out/'plan.json');plan['limits']['max_calls']=27
    (out/'plan.json').write_text(json.dumps(plan))
    assert command(package,'run',out).returncode!=0
    assert not (out/'state.json').exists()


def test_internal_worker_has_no_live_gate_bypass(package,tmp_path):
    request=tmp_path/'request.json';request.write_text('{}')
    result=command(package,'worker','live','held-11',request,tmp_path/'response.json')
    assert result.returncode!=0 and 'RUNPOD_PROVIDER_ENFORCED_90M_DELETE_UNVERIFIED' in result.stderr
    assert not (tmp_path/'response.json').exists()


def test_checkpoint_carries_time_budget_and_refuses_incomplete_import(package,tmp_path):
    out=tmp_path/'budget-checkpoint';command(package,'freeze',out,'--mode','fake');command(package,'run',out)
    review_file(out,0);assert command(package,'approve',out).returncode==0
    state=read(out/'state.json');state['elapsed_seconds']=1790
    (out/'state.json').write_text(json.dumps(state));command(package,'export',out)
    new=tmp_path/'budget-new-rental'
    assert command(package,'resume',out/'RESULTS.tar.gz',new).returncode==0
    assert command(package,'run',new).returncode==0
    assert read(new/'state.json')['status']=='WALL_BUDGET'
    assert read(new/'state.json')['model_calls']==1
    state['status']='CHECKPOINT_APPROVED';state['attempts'][0]['status']='ACTIVE'
    (out/'state.json').write_text(json.dumps(state));command(package,'export',out)
    incomplete=tmp_path/'incomplete'
    assert command(package,'resume',out/'RESULTS.tar.gz',incomplete).returncode!=0
    assert command(package,'run',incomplete).returncode!=0
    assert not (incomplete/'call-01.request.json').exists()

@pytest.fixture
def supervised_fake(package,monkeypatch):
    """Exercise the real supervised branch, replacing ALL GPU/HTTP/clock transport."""
    from datetime import datetime, timezone
    import itertools
    import types
    monkeypatch.syspath_prepend(str(package))
    spec=importlib.util.spec_from_file_location('supervised98',package/'runner.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    now=[time.time()];ticks=itertools.count(0,2);sent=[];unloads=[]
    monkeypatch.setattr(mod,'time',types.SimpleNamespace(time=lambda:now[0],monotonic=lambda:next(ticks),sleep=lambda _:None))
    real_sample=mod.sample
    monkeypatch.setattr(mod,'sample',lambda _:real_sample(True))
    monkeypatch.setattr(mod,'remote_preflight',lambda *_:None)
    monkeypatch.setattr(mod,'check_loopback',lambda:None)
    def transport(wire):
        case=read(package/'inputs.json')['reference95']['contexts']
        chosen=next(k for k in case if mod.request(k)[0]==wire)
        sent.append(chosen);return mod.fake_response(chosen,wire)
    monkeypatch.setattr(mod,'live_invoke_prepared',transport)
    def local(path,payload=None):
        if path=='/api/ps':return {'models':[]}
        if path=='/api/generate':unloads.append(payload);return {}
        raise AssertionError('Real HTTP forbidden in offline test')
    monkeypatch.setattr(mod,'local_api',local)
    class Child:
        returncode=0
        def __init__(self,args,**kw):
            assert args[2]=='worker' and args[3]==mod.SUPERVISED
            mod.worker(*args[3:])
        def poll(self):return 0
    monkeypatch.setattr(mod.subprocess,'Popen',Child)
    def started(offset=-1):return datetime.fromtimestamp(now[0]+offset,timezone.utc).isoformat()
    return mod,now,sent,unloads,started


def test_supervised_one_control_then_offline_gate_and_new_rental(supervised_fake,tmp_path):
    mod,now,sent,unloads,started=supervised_fake
    out=tmp_path/'supervised';mod.freeze(out,mod.SUPERVISED,'a'*64,started(),True)
    plan=read(out/'plan.json');assert plan['supervision']['provider_auto_delete'] is False
    assert plan['supervision']['pod_deletion']=='NOT_VERIFIED' and not plan['supervision']['rental_fee_stopped']
    with pytest.raises(ValueError,match='SINGLE_CALL'):mod.run(out,12)
    mod.run(out)
    state=read(out/'state.json')
    assert state['status']=='CHECKPOINT_PENDING_REVIEW' and state['model_calls']==1
    assert sent==['held-11'] and unloads and (out/'RESULTS.tar.gz').exists()
    with pytest.raises(ValueError,match='approved checkpoint'):mod.run(out)
    assert sent==['held-11']
    review_file(out,0);mod.approve(out)
    bad=tmp_path/'missing-new-rental-opt-in'
    with pytest.raises(ValueError,match='SUPERVISION'):mod.resume(out/'RESULTS.tar.gz',bad)
    with pytest.raises(ValueError,match='approved checkpoint'):mod.run(bad)
    assert sent==['held-11']
    now[0]+=600
    new=tmp_path/'new-rental';mod.resume(out/'RESULTS.tar.gz',new,started(),True)
    assert read(new/'plan.json')['prior_rentals']==[plan['supervision']]
    mod.run(new);assert sent==['held-11','held-13']
    assert read(new/'state.json')['model_calls']==2
    review_file(new,1,critical=True);mod.approve(new)
    assert read(new/'state.json')['status']=='CRITICAL_STOP'
    with pytest.raises(ValueError):mod.run(new)
    with pytest.raises(ValueError):mod.resume(new/'RESULTS.tar.gz',tmp_path/'halted-rental',started(),True)
    assert sent==['held-11','held-13']


def test_supervised_opt_in_deadline_and_internal_worker_block(supervised_fake,tmp_path):
    mod,now,sent,unloads,started=supervised_fake
    with pytest.raises(ValueError,match='SUPERVISION'):mod.freeze(tmp_path/'no-opt',mod.SUPERVISED,'a'*64)
    with pytest.raises(ValueError,match='digest'):mod.freeze(tmp_path/'no-digest',mod.SUPERVISED,None,started(),True)
    with pytest.raises(ValueError,match='FUTURE'):mod.freeze(tmp_path/'future',mod.SUPERVISED,'a'*64,started(60),True)
    out=tmp_path/'expired';mod.freeze(out,mod.SUPERVISED,'a'*64,started(),True)
    now[0]+=5401
    with pytest.raises(ValueError,match='LOCAL_RENTAL_DEADLINE'):mod.run(out)
    assert not (out/'state.json').exists() and not sent and not unloads
    req=out/'request.json';req.write_text('{}')
    with pytest.raises(ValueError,match='LOCAL_RENTAL_DEADLINE'):mod.worker(mod.SUPERVISED,'held-11',req,out/'response.json')
    assert not (out/'response.json').exists() and not sent


def test_supervised_preflight_failure_preserves_resident_and_exports(supervised_fake,tmp_path,monkeypatch):
    mod,now,sent,unloads,started=supervised_fake
    out=tmp_path/'preflight-fail';mod.freeze(out,mod.SUPERVISED,'a'*64,started(),True)
    def fail(*_):raise ValueError('Existing resident model; do not unload it')
    monkeypatch.setattr(mod,'remote_preflight',fail)
    mod.run(out)
    assert read(out/'state.json')['status']=='UNMEASURED_TECHNICAL'
    assert not sent and not unloads and (out/'RESULTS.tar.gz').exists()
    assert read(out/'state.json')['unload']=='NOT_LOADED_BY_THIS_STAGE'


def test_ollama_public_binding_rejected(package,monkeypatch):
    monkeypatch.syspath_prepend(str(package))
    spec=importlib.util.spec_from_file_location('bind98',package/'runner.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    monkeypatch.setattr(mod.subprocess,'check_output',lambda *a,**k:'LISTEN 0 4096 0.0.0.0:11434 0.0.0.0:*\n')
    with pytest.raises(ValueError,match='LOOPBACK'):mod.check_loopback()
    monkeypatch.setattr(mod.subprocess,'check_output',lambda *a,**k:'LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*\n')
    mod.check_loopback()


def test_supervised_consumed_worker_cannot_resend_active_attempt(supervised_fake,tmp_path):
    mod,now,sent,unloads,started=supervised_fake
    out=tmp_path/'dispatch-once';mod.freeze(out,mod.SUPERVISED,'a'*64,started(),True)
    mod.run(out);assert sent==['held-11']
    assert (out/'.dispatch-00').exists()
    # Model sent but parent interrupted before marking response: no duplicate.
    state=read(out/'state.json');state['status']='CALLING';state['attempts'][0]['status']='ACTIVE'
    (out/'state.json').write_text(json.dumps(state))
    with pytest.raises(FileExistsError):mod.worker(mod.SUPERVISED,'held-11',out/'call-00.request.json',out/'call-00.response.json')
    assert sent==['held-11']

@pytest.fixture
def memory_runner(package,monkeypatch):
    monkeypatch.syspath_prepend(str(package))
    spec=importlib.util.spec_from_file_location('memory98',package/'runner.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod


def memory_files(version=2,limit='53687091200',usage='42949672960',nested=False):
    mount='/sys/fs/cgroup/memory' if version==1 else '/sys/fs/cgroup'
    member='/parent/leaf' if nested else '/'
    membership=f'5:memory:{member}' if version==1 else f'0::{member}'
    fs='cgroup memory rw,memory' if version==1 else 'cgroup2 cgroup rw'
    files={'/proc/self/cgroup':membership+'\n','/proc/self/mountinfo':f'30 20 0:27 / {mount} rw - {fs}\n'}
    paths=[mount+'/parent/leaf',mount+'/parent',mount] if nested else [mount]
    for path in paths:
        if version==2:files.update({path+'/memory.max':limit,path+'/memory.current':usage})
        else:files.update({path+'/memory.limit_in_bytes':limit,path+'/memory.usage_in_bytes':usage,path+'/memory.use_hierarchy':'1'})
    return files


def test_cgroup_50gb_capacity_and_exact_20_percent_boundary(memory_runner):
    mod=memory_runner;files=memory_files();g=1024**3
    cg=mod.cgroup_memory(files.__getitem__);m=mod.memory_capacity(200*g,150*g,cg)
    assert m['effective_capacity_bytes']==50*g and m['effective_available_bytes']==10*g
    assert m['memory_guard_percent']==20
    sample=dict(mod.sample(True),**m);assert not mod.unsafe(sample,sample)
    files['/sys/fs/cgroup/memory.current']=str(40*g+1)
    m=mod.memory_capacity(200*g,150*g,mod.cgroup_memory(files.__getitem__))
    sample=dict(mod.sample(True),**m);assert mod.unsafe(sample,sample)


def test_cgroup_ancestors_and_host_pressure_are_not_hidden(memory_runner):
    mod=memory_runner;files=memory_files(nested=True,usage='0');g=1024**3
    files['/sys/fs/cgroup/parent/memory.max']=str(100*g)
    files['/sys/fs/cgroup/parent/memory.current']=str(90*g)
    files['/sys/fs/cgroup/memory.max']='max'
    cg=mod.cgroup_memory(files.__getitem__);m=mod.memory_capacity(200*g,150*g,cg)
    assert len(cg['levels'])==3 and m['effective_capacity_bytes']==50*g
    assert m['effective_available_percent']==20 and m['memory_guard_percent']==10
    s=dict(mod.sample(True),**m);assert mod.unsafe(s,s)
    # Healthy container must not dilute the existing host <20% stop.
    cg=mod.cgroup_memory(memory_files(usage='0').__getitem__)
    m=mod.memory_capacity(200*g,30*g,cg)
    assert m['effective_available_percent']==60 and m['memory_guard_percent']==15
    s=dict(mod.sample(True),**m);assert mod.unsafe(s,s)
    # A tighter host remains the effective capacity.
    m=mod.memory_capacity(32*g,28*g,cg);assert m['effective_capacity_bytes']==32*g


@pytest.mark.parametrize('version,limit',[(1,str(9223372036854771712)),(2,'max')])
def test_cgroup_explicit_unlimited_or_v1_large_limit_is_host_capped(memory_runner,version,limit):
    mod=memory_runner;cg=mod.cgroup_memory(memory_files(version,limit,usage='0').__getitem__)
    m=mod.memory_capacity(50,40,cg)
    assert m['effective_capacity_bytes']==50 and m['memory_guard_percent']==80


@pytest.mark.parametrize('file,value',[
    ('/sys/fs/cgroup/memory.max','unknown'),('/sys/fs/cgroup/memory.max','-1'),
    ('/sys/fs/cgroup/memory.max',''),('/sys/fs/cgroup/memory.current','bad'),
    ('/sys/fs/cgroup/memory.current','-1'),('/proc/self/cgroup','0::/../escape'),
    ('/proc/self/mountinfo',''),('/proc/self/cgroup',''),
])
def test_cgroup_uninterpretable_limits_never_pass(memory_runner,file,value):
    files=memory_files();files[file]=value
    with pytest.raises(ValueError,match='CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED'):
        memory_runner.cgroup_memory(files.__getitem__)


def test_cgroup_missing_or_unreadable_parent_blocks(memory_runner):
    files=memory_files(nested=True)
    def unreadable(name):
        if name=='/sys/fs/cgroup/parent/memory.max':raise PermissionError(name)
        return files[name]
    with pytest.raises(ValueError,match='CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED'):
        memory_runner.cgroup_memory(unreadable)
    def missing(name):
        if name=='/sys/fs/cgroup/memory.max':raise FileNotFoundError(name)
        return files[name]
    with pytest.raises(ValueError,match='CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED'):
        memory_runner.cgroup_memory(missing)


def test_cgroup_v1_nonhierarchical_and_ambiguous_mount_block(memory_runner):
    mod=memory_runner;files=memory_files(version=1)
    files['/sys/fs/cgroup/memory/memory.use_hierarchy']='0'
    with pytest.raises(ValueError,match='CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED'):mod.cgroup_memory(files.__getitem__)
    files=memory_files();files['/proc/self/mountinfo']*=2
    with pytest.raises(ValueError,match='CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED'):mod.cgroup_memory(files.__getitem__)


def test_cgroup_mount_root_mapping_and_escaped_mountpoint(memory_runner):
    mod=memory_runner;files=memory_files()
    files['/proc/self/cgroup']='0::/pod/leaf\n'
    files['/proc/self/mountinfo']='30 20 0:27 /pod /sys/fs/cgroup rw - cgroup2 cgroup rw\n'
    files['/sys/fs/cgroup/leaf/memory.max']='max';files['/sys/fs/cgroup/leaf/memory.current']='0'
    assert len(mod.cgroup_memory(files.__getitem__)['levels'])==2
    # Namespaced root maps to the mounted container root, not to the host path.
    files['/proc/self/cgroup']='0::/\n'
    assert len(mod.cgroup_memory(files.__getitem__)['levels'])==1
    files['/proc/self/mountinfo']='30 20 0:27 /pod /sys/fs/cgroup\\040memory rw - cgroup2 cgroup rw\n'
    files['/sys/fs/cgroup memory/memory.max']='max';files['/sys/fs/cgroup memory/memory.current']='0'
    assert mod.cgroup_memory(files.__getitem__)['levels'][0]['path']=='/sys/fs/cgroup memory'


def test_linux_sample_integrates_cgroup_without_gpu_or_network(memory_runner,monkeypatch):
    import types
    mod=memory_runner;g=1024**3
    cg=mod.cgroup_memory(memory_files().__getitem__)
    monkeypatch.setattr(mod,'cgroup_memory',lambda:cg)
    proc={'/proc/meminfo':f'MemTotal: {200*g//1024} kB\nMemAvailable: {150*g//1024} kB\nSwapTotal: 1024 kB\nSwapFree: 1024 kB\n',
          '/proc/vmstat':'pswpout 7\n'}
    monkeypatch.setattr(mod,'Path',lambda name:types.SimpleNamespace(read_text=lambda:proc[name]))
    monkeypatch.setattr(mod.subprocess,'check_output',lambda *a,**k:'48000,49152\n')
    s=mod.sample(False)
    assert s['effective_capacity_bytes']==50*g and s['memory_guard_percent']==20
    assert s['cgroup_memory']==cg and s['swapout_pages']==7
    assert not mod.unsafe(s,s)
    assert mod.unsafe(dict(s,swapout_pages=8),s)
    assert mod.unsafe(dict(s,gpu_free_mib=2047),s)


def test_supervised_cgroup_failure_or_low_headroom_prevents_dispatch(supervised_fake,tmp_path,monkeypatch):
    mod,now,sent,unloads,started=supervised_fake
    out=tmp_path/'cgroup-fail';mod.freeze(out,mod.SUPERVISED,'a'*64,started(),True)
    def fail(_):raise ValueError('CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED')
    monkeypatch.setattr(mod,'sample',fail);mod.run(out)
    assert not sent and not unloads and read(out/'state.json')['model_calls']==0
    assert read(out/'state.json')['error']=='CGROUP_MEMORY_UNREADABLE_OR_UNSUPPORTED'
    out2=tmp_path/'cgroup-pressure';mod.freeze(out2,mod.SUPERVISED,'a'*64,started(),True)
    monkeypatch.setattr(mod,'sample',lambda _:dict(time=now[0],gpu_free_mib=48000,host_available_percent=80,
        memory_guard_percent=19,swap_used_kib=0,swapout_pages=0))
    mod.run(out2)
    assert not sent and not unloads and read(out2/'state.json')['model_calls']==0
    assert read(out2/'state.json')['error']=='BASELINE_RESOURCE_BLOCK'


def test_read_only_resources_snapshot_does_not_contact_ollama(memory_runner,monkeypatch,capsys):
    mod=memory_runner;monkeypatch.setattr(mod,'verify',lambda:'verified')
    monkeypatch.setattr(mod,'sample',lambda _:dict(time=0,gpu_free_mib=48000,host_available_percent=80,
        memory_guard_percent=20,swap_used_kib=0,swapout_pages=0))
    monkeypatch.setattr(mod,'local_api',lambda *a:pytest.fail('No model/API call allowed'))
    mod.resources();output=json.loads(capsys.readouterr().out)
    assert output['snapshot_acceptable'] and output['baseline_seconds_still_required']==60


@pytest.mark.parametrize('limit,usage',[('0','0'),('10','11')])
def test_cgroup_zero_or_exhausted_capacity_stops(memory_runner,limit,usage):
    mod=memory_runner;cg=mod.cgroup_memory(memory_files(limit=limit,usage=usage).__getitem__)
    m=mod.memory_capacity(100,100,cg);assert m['memory_guard_percent']==0
    s=dict(mod.sample(True),**m);assert mod.unsafe(s,s)
