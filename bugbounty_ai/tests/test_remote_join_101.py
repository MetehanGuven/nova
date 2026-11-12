"""Only Join101's changed paths, fake transport/resources; never load a model."""
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import pytest
from tools.remote_join_101.build import build


@pytest.fixture
def m(tmp_path):
    archive=tmp_path/'pkg.tar.gz';build(archive)
    with tarfile.open(archive) as t:t.extractall(tmp_path,filter='data')
    pkg=tmp_path/'nova-join-101'
    for name in ('native_fit','presentation','runner','collect'):sys.modules.pop(name,None)
    spec=importlib.util.spec_from_file_location('runner',pkg/'runner.py');mod=importlib.util.module_from_spec(spec);sys.modules['runner']=mod;spec.loader.exec_module(mod)
    return mod


def scorer(m):
    spec=importlib.util.spec_from_file_location('score101',m.ROOT/'score.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);return s


def test_only_candidate_field_diff_balanced_seeds_settings_and_fit(m,tmp_path,monkeypatch):
    wires=m.requests();assert len(wires)==12 and len(set(m.ORDER))==12
    assert all(w['options']==dict(m.q.OPTIONS,seed=m.ORDER[i][2]) for i,w in enumerate(wires))
    assert all(w['think'] is True and len(w['messages'])==2 for w in wires)
    for cid in ('J01','J02','J03'):
        for seed in (11,23):
            pair={arm:wires[i] for i,(case,arm,s) in enumerate(m.ORDER) if case==cid and s==seed}
            a,b=copy.deepcopy(pair['joined_nohint']),copy.deepcopy(pair['joined'])
            au,bu=json.loads(a['messages'][1]['content']),json.loads(b['messages'][1]['content'])
            c=bu.pop('candidate_nonowner_reads');assert len(c)==1 and au==bu
            assert c[0]['link_evidence_ids']==[cid+'-l1'] and c[0]['identity_id']==cid+'-i1'
            a['messages'][1]['content']=b['messages'][1]['content']='same';assert a==b
    assert sum(m.ORDER[i][1]=='joined' for i in range(0,12,2))==3
    for w in wires:
        b=m.q.bound(w);assert b['total_tokens_upper']<131072 and b['output_reserved']==32768
    w=copy.deepcopy(wires[0]);w['messages'][1]['content']='a'*140000
    with pytest.raises(ValueError,match='OVERFLOW'):m.q.bound(w)
    real=m.load
    def no_gold(p):
        assert 'grading' not in str(p);return real(p)
    monkeypatch.setattr(m,'load',no_gold);m.requests()
    out=tmp_path/'out';m.freeze(out,'fake');m.validate(out)
    plan=m.load(out/'plan.json');plan['seeds']=[97,97];m.save(out/'plan.json',plan)
    with pytest.raises(ValueError,match='PLAN_CHANGED'):m.validate(out)


def test_explicit_links_no_guess_false_unknown_na_and_conflict(m):
    import presentation as p
    src=m.sources()['J01'];assert len(p.candidates(p.join(src)))==1
    no=copy.deepcopy(src);no['observations']=[r for r in no['observations'] if r['type']!='identity_object_link']
    assert not p.candidates(p.join(no)) # same profile names are insufficient
    broken=copy.deepcopy(src);broken['observations'][5]['session_id']='WRONG'
    result=p.join(broken);assert result['joined_observations'][1]['binding']['state']=='unknown' and not p.candidates(result)
    conflict=copy.deepcopy(src);dup=copy.deepcopy(conflict['observations'][5]);dup['evidence_id']='extra';dup['identity_id']='J01-i0';conflict['observations'].append(dup)
    assert not p.candidates(p.join(conflict))
    for field in ({'state':'unknown'},{'state':'not_applicable'},{'state':'observed','value':False}):
        v=copy.deepcopy(src);v['observations'][3]['record_present']=field
        got=p.join(v);assert got['joined_observations'][1]['object']['record_present']==field and not p.candidates(got)
    v=copy.deepcopy(src);v['observations'][2]['authenticated']={'state':'unknown'}
    assert not p.candidates(p.join(v))
    logical=copy.deepcopy(src);link=logical['observations'][5]
    link['basis']='logical_profile_contract';link['statement']='The supplied identity and object observations are the logical P1 profile pair.'
    del link['request_id'];del link['session_id']
    got=p.candidates(p.join(logical));assert got[0]['binding_basis']=='logical_profile_contract'
    assert 'request_id' not in got[0] and 'session_id' not in got[0]


def test_gold_separate_policy_changes_not_candidate_changes(m):
    import presentation as p
    src=m.sources();g=m.load(m.ROOT/'grading/gold.json')
    assert len({(x['decision'],x['hypothesis']) for x in g.values()})==3
    assert all(len(p.candidates(p.join(x)))==1 for x in src.values())
    x=copy.deepcopy(src['J01']);x['observations'][-1]['permission']='unknown'
    assert p.candidates(p.join(x))==p.candidates(p.join(src['J01']))
    # Known negative remains negative when policy is absent: no auto UNRESOLVED computation.
    x['observations'][3]['record_present']={'state':'observed','value':False};x['observations']=x['observations'][:-1]
    assert not p.candidates(p.join(x))
    assert m.load(m.ROOT/'grading/gold.json')==g
    assert 'Missing/conflicting policy does not automatically' in (m.ROOT/'system.txt').read_text()


def test_twelve_fake_calls_semantic_failure_no_gate_counter_transfer_and_review(m,tmp_path,monkeypatch):
    monkeypatch.setattr(m.base,'local_api',lambda *a,**k:pytest.fail('No HTTP'))
    out=tmp_path/'job';m.freeze(out,'fake');m.run(out);s=m.load(out/'state.json')
    assert s['status']=='COMPLETED_FAKE' and s['model_calls']==12 and s['complete_pairs']==6
    assert s['attempts'][0]['proposal']['hypothesis']=='REJECTED' # wrong J01 still doesn't gate
    assert all(r['seed']==m.ORDER[i][2] and r['semantic_score'] is None for i,r in enumerate(s['attempts']))
    assert m.load(out/'call-00.response.json')['message']['thinking']=='Fake thinking, never graded.'
    with pytest.raises(ValueError,match='NO_RESEND'):m.run(out)
    with pytest.raises(ValueError,match='NO_RESEND'):m.detach(out)
    import collect
    receipt=collect.verify(out/'RESULTS.tar.gz',tmp_path/'received');assert receipt['model_calls']==12
    got=tmp_path/'received';assert (got/'call-00.measurements.json').exists()
    sc=scorer(m);summary=sc.score(got);assert len(summary['pairs'])==6
    assert all(p['full_result']=='PENDING_REVIEW' for p in summary['pairs'])
    row=s['attempts'][2];assert row['case']=='J02' # fake label correct but wrong reason must fail
    review=dict(request_sha256=row['request_sha256'],response_sha256=row['response_sha256'],reviewer='FAKE AI TEST',human_expert_review='PENDING',reason_supported=False,evidence_supported=True,missing_information_correct=True,unsupported_observation=False)
    m.save(got/'review-02.json',review);v=sc.score(got)['rows'][2]
    assert v['joint_correct'] and v['full_success'] is False
    review['response_sha256']='0'*64;m.save(got/'review-02.json',review)
    with pytest.raises(ValueError,match='REVIEW_BINDING'):sc.score(got)
    with (got/'call-00.measurements.json').open('ab') as f:f.write(b' ')
    with pytest.raises(ValueError,match='MEASUREMENTS_HASH'):sc.score(got)
    with tarfile.open(out/'RESULTS.tar.gz') as t:data={r.name:t.extractfile(r).read() for r in t.getmembers()}
    data['call-00.measurements.json']+=b' '
    with tarfile.open(tmp_path/'corrupt.tar.gz','w:gz') as t:
        for n,b in data.items():
            info=tarfile.TarInfo(n);info.size=len(b);t.addfile(info,io.BytesIO(b))
    with pytest.raises(ValueError,match='hash mismatch'):collect.verify(tmp_path/'corrupt.tar.gz',tmp_path/'bad')


@pytest.mark.parametrize('kind,expected', [('length','TOKEN_LIMIT'),('empty','EMPTY_FINAL'),('timeout','TIMEOUT'),('provider','PROVIDER_ERROR'),('partial','TECHNICAL_OUTPUT_ERROR'),('id','TECHNICAL_OUTPUT_ERROR')])
def test_final_only_no_repair_and_incomplete_categories(m,kind,expected):
    w=m.requests()[0];answer=dict(decision='STOP',hypothesis='REJECTED',evidence_ids=['J01-i0'],reason='short',expected_evidence='short')
    body=dict(model=m.MODEL,done=True,done_reason='stop',message=dict(role='assistant',thinking='not JSON; not graded',content=json.dumps(answer)))
    assert m.q.technical(body,m.sources()['J01'])['technical_valid']
    if kind=='length':body['done_reason']='length'
    if kind=='empty':body['message']['content']=''
    if kind=='timeout':body={'transport_error':'TIMEOUT'}
    if kind=='provider':body={'error':'x'}
    if kind=='partial':body['message']['content']='{"decision":'
    if kind=='id':answer['evidence_ids']=['made-up'];body['message']['content']=json.dumps(answer)
    got=m.q.technical(body,m.sources()['J01']);assert got['outcome']==expected and got['semantic_score'] is None


def test_resource_and_provider_stops_and_orphan_no_resend(m,tmp_path,monkeypatch):
    out=tmp_path/'resource';m.freeze(out,'fake');real=m.base.sample
    sample=real(True);sample['memory_guard_percent']=19
    monkeypatch.setattr(m.base,'sample',lambda fake:sample);m.run(out)
    s=m.load(out/'state.json');assert s['model_calls']==0 and s['error']=='BASELINE_RESOURCE_BLOCK'
    monkeypatch.setattr(m.base,'sample',real)
    out=tmp_path/'provider';m.freeze(out,'fake');original=m.q.technical
    monkeypatch.setattr(m.q,'technical',lambda *a:dict(technical_valid=False,semantic_score=None,outcome='PROVIDER_ERROR'))
    m.run(out);s=m.load(out/'state.json');assert s['model_calls']==1 and s['error']=='PROVIDER_ERROR'
    with pytest.raises(ValueError,match='NO_RESEND'):m.run(out)
    assert scorer(m).score(out)['pairs'][0]['status']=='INCOMPLETE'
    monkeypatch.setattr(m.q,'technical',original)
    out=tmp_path/'orphan';m.freeze(out,'fake');m.raw_save(out/'.dispatch-00',b'x')
    with pytest.raises(ValueError,match='NO_RESEND'):m.run(out)


def test_deadline_and_parent_timeout_persist_uncertain_attempt(m,tmp_path,monkeypatch):
    stamp=datetime.fromtimestamp(time.time()-5390,timezone.utc).isoformat()
    with pytest.raises(ValueError,match='DEADLINE'):m.freeze(tmp_path/'expired',m.base.SUPERVISED,stamp,True)
    now=datetime.now(timezone.utc).isoformat();out=tmp_path/'future';m.freeze(out,m.base.SUPERVISED,now,True)
    p=m.load(out/'plan.json');assert p['supervision']['provider_auto_delete'] is False and p['supervision']['rental_fee_stopped'] is False
    out=tmp_path/'timeout';m.freeze(out,'fake')
    class Child:
        returncode=None
        def poll(self):return self.returncode
        def terminate(self):self.returncode=-15
        def wait(self,timeout):return self.returncode
    monkeypatch.setattr(m.subprocess,'Popen',lambda *a,**k:Child())
    tick=iter(range(0,10000,301));monkeypatch.setattr(m.time,'monotonic',lambda:next(tick))
    m.run(out);s=m.load(out/'state.json');assert s['model_calls']==1 and s['error']=='TIMEOUT'
    assert s['attempts'][0]['semantic_score'] is None
    with pytest.raises(ValueError,match='NO_RESEND'):m.run(out)


def test_detached_run_and_dispatch_seed_in_payload(m,tmp_path,monkeypatch):
    # Full detached fake path checks independent lifetime and 12-call cap.
    out=tmp_path/'detached';m.freeze(out,'fake');m.detach(out)
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        if (out/'state.json').exists():
            s=m.load(out/'state.json')
            if s['status']=='COMPLETED_FAKE' and (out/'RESULTS.tar.gz').exists():break
        time.sleep(.1)
    assert s['status']=='COMPLETED_FAKE' and s['model_calls']==12
    # Actual live worker branch, metadata mocked and transport intercepted; no network.
    out=tmp_path/'wire';m.freeze(out,'fake');plan=m.load(out/'plan.json');plan['mode']=m.base.SUPERVISED
    monkeypatch.setattr(m,'validate',lambda p:plan);monkeypatch.setattr(m.base,'enforce_rental_deadline',lambda *a:None)
    monkeypatch.setattr(m.q,'preflight',lambda *a:None)
    seen=[]
    class Response:
        def __enter__(self):return self
        def __exit__(self,*a):pass
        def read(self,*a):return b'{}'
    class Transport:
        def open(self,request,timeout):seen.append((json.loads(request.data),timeout,request.full_url));return Response()
    monkeypatch.setattr(m.urllib.request,'build_opener',lambda *a:Transport())
    for i in range(12):
        m.save(out/'state.json',dict(status='CALLING',model_calls=i+1,attempts=[dict(index=i)]));m.worker(out,i)
    assert [x[0]['options']['seed'] for x in seen]==[x[2] for x in m.ORDER]
    assert all(x[1]==300 and x[2]=='http://127.0.0.1:11434/api/chat' for x in seen)
    with pytest.raises(FileExistsError):m.worker(out,11)


def test_allowlist_and_helpers_unchanged(m):
    from tools.remote_join_101.build import ROOT
    with tarfile.open(ROOT/'docs/artifacts/NOVA_REMOTE_QWEN_100.tar.gz') as t:
        for member in t.getmembers():
            n=member.name.removeprefix('nova-qwen-100/')
            if (m.ROOT/'q100'/n).is_file():assert (m.ROOT/'q100'/n).read_bytes()==t.extractfile(member).read()
    m.verify()
    assert not (m.ROOT/'.git').exists() and not (m.ROOT/'q100/inputs.json').exists()


@pytest.mark.parametrize('wrong_role',[True,False])
def test_provider_envelope_stops_but_completed_schema_failure_is_recorded(m,tmp_path,monkeypatch,wrong_role):
    out=tmp_path/'job';m.freeze(out,'fake')
    class Done:
        returncode=0
        def poll(self):return 0
    def simulated_worker(args,**kwargs):
        job=Path(args[-2]);index=int(args[-1]);m.worker(job,index)
        path=job/f'call-{index:02d}.response.json';body=m.load(path)
        if wrong_role:body['message']['role']='tool'
        else:body['message']['content']='{"decision":'
        m.save(path,body);return Done()
    monkeypatch.setattr(m.subprocess,'Popen',simulated_worker)
    m.run(out);s=m.load(out/'state.json')
    if wrong_role:assert s['model_calls']==1 and s['error']=='PROVIDER_ERROR'
    else:
        assert s['model_calls']==12 and s['status']=='COMPLETED_FAKE'
        assert all(not x['technical_valid'] for x in s['attempts'])
        assert all(p['status']=='TECHNICAL_OR_PROVIDER_NONSCORABLE' for p in scorer(m).score(out)['pairs'])
