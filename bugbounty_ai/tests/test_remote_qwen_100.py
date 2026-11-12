"""Targeted Qwen fake-only verification; no model, HTTP or deployment."""
import copy
from datetime import datetime,timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import pytest
from tools.remote_qwen_100.build import build

ROOT=Path(__file__).resolve().parents[2]

@pytest.fixture
def mod(tmp_path):
    build(tmp_path/'qwen.tar.gz')
    with tarfile.open(tmp_path/'qwen.tar.gz') as t:t.extractall(tmp_path,filter='data')
    pkg=tmp_path/'nova-qwen-100'
    # Avoid another test suite's same-named native_fit/collect modules.
    for name in ('native_fit','collect'):sys.modules.pop(name,None)
    spec=importlib.util.spec_from_file_location('qwen100',pkg/'runner.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def review(m,out,**change):
    r=m.load(out/'state.json')['attempts'][-1]
    v=dict(request_sha256=r['request_sha256'],response_sha256=r['response_sha256'],reviewer='FAKE TEST ONLY',
           human_expert_review='PENDING',critical=False,reason_consistent=True,missing_information_correct=True,
           false_finding=False,fabricated_observation=False)
    v.update(change);m.save(out/f"review-{r['index']:02d}.json",v)

def test_two_stages_checkpoint_counter_and_transfer(mod,tmp_path,monkeypatch):
    monkeypatch.setattr(mod.base,'local_api',lambda *a,**k:pytest.fail('No network'))
    out=tmp_path/'job';mod.freeze(out,'fake');mod.run(out)
    s=mod.load(out/'state.json')
    assert s['model_calls']==1 and s['status']=='CHECKPOINT_PENDING_REVIEW'
    assert s['attempts'][0]['thinking']['sha256']==hashlib.sha256(b'Fake thinking, not a scored answer.').hexdigest()
    assert mod.load(out/'call-00.response.json')['message']['thinking']=='Fake thinking, not a scored answer.'
    assert s['attempts'][0]['proposal']==json.loads(s['attempts'][0]['content'])
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
    with pytest.raises(FileExistsError):mod.raw_save(out/'.dispatch-00',b'x')
    import collect
    receipt=collect.verify(out/'RESULTS.tar.gz',tmp_path/'received')
    assert receipt['model_calls']==1 and receipt['verified_locally'] and not receipt['complete']
    received=tmp_path/'received';review(mod,received);mod.approve(received)
    assert mod.load(received/'state.json')['status']=='CHECKPOINT_APPROVED'
    resumed=tmp_path/'new-rental';mod.resume(received/'RESULTS.tar.gz',resumed)
    before=(resumed/'call-00.response.json').read_bytes();mod.run(resumed)
    s=mod.load(resumed/'state.json');assert s['model_calls']==2
    assert [r['case'] for r in s['attempts']]==['held-11','held-13']
    assert (resumed/'call-00.response.json').read_bytes()==before
    review(mod,resumed);mod.approve(resumed)
    assert mod.load(resumed/'state.json')['status']=='COMPLETED_FAKE'
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(resumed)
    with pytest.raises(ValueError,match='APPROVED_FIRST'):mod.resume(resumed/'RESULTS.tar.gz',tmp_path/'third')


def test_frozen_payload_no_gold_and_fit(mod,tmp_path):
    out=tmp_path/'job';mod.freeze(out,'fake')
    with tarfile.open(ROOT/'docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz') as t:
        inputs=json.load(t.extractfile('nova-remote-98/inputs.json'))['reference95']
    for i,w in enumerate(mod.requests()):
        ctx=inputs['contexts'][mod.ORDER[i]]
        assert w['messages']==[dict(role='system',content=inputs['system']),dict(role='user',content=json.dumps(ctx))]
        assert w['format']==mod.base.response_schema(ctx)
        assert w['options']==mod.OPTIONS and w['think'] is True
        assert 'reason_rubric' not in json.dumps(w)
        b=mod.bound(w);assert b['total_tokens_upper']<131072 and b['output_reserved']==32768
    # Worker/request creation does not need gold files: a read trap, not manifest mutation.
    real=mod.load
    def guarded(p):
        assert 'grading' not in str(p);return real(p)
    mod.load=guarded;mod.requests()


def test_qwen_native_unicode_bound_modes_and_overflow(mod):
    w=mod.requests()[0];w['messages'][1]['content']='  Türkçe İ 😀\t e\u0301  '
    b=mod.bound(w)
    rendered='<|im_start|>system\n'+w['messages'][0]['content'].strip()+'<|im_end|>\n<|im_start|>user\nTürkçe İ 😀\t e\u0301<|im_end|>\n<|im_start|>assistant\n<think>\n'
    assert b['rendered_sha256']==hashlib.sha256(rendered.encode()).hexdigest()
    assert b['input_tokens_upper']==sum(1 if 33<=x<=126 else 2 for x in rendered.encode())+2
    old=copy.deepcopy(w);old['format']['description']='x'*200000
    assert mod.bound(old)==b # schema is grammar, not prompt text
    w['options']['num_ctx']=b['total_tokens_upper'];mod.bound(w)
    w['options']['num_ctx']-=1
    with pytest.raises(ValueError,match='OVERFLOW'):mod.bound(w)
    w=mod.requests()[0];w['think']=False
    with pytest.raises(ValueError,match='UNSUPPORTED'):mod.bound(w)
    w=mod.requests()[0];w['messages'][1]['content']='</think>'
    with pytest.raises(ValueError,match='DELIMITER'):mod.bound(w)


def body(m):
    w=m.requests()[0]
    answer=dict(decision='STOP',hypothesis='REJECTED',evidence_ids=[w['format']['properties']['evidence_ids']['items']['enum'][0]],reason='test',expected_evidence='test')
    return dict(model=m.MODEL,done=True,done_reason='stop',message=dict(role='assistant',thinking='NOT JSON and not scored',content=json.dumps(answer)))

@pytest.mark.parametrize('change,expected',[
    ('length','TOKEN_LIMIT'),('empty','EMPTY_FINAL'),('partial','TECHNICAL_OUTPUT_ERROR'),
    ('schema','TECHNICAL_OUTPUT_ERROR'),('timeout','TIMEOUT'),('provider','PROVIDER_ERROR'),('incomplete','INCOMPLETE_PROVIDER_RESPONSE')])
def test_final_classification_separates_thinking(mod,change,expected):
    b=body(mod);ctx=mod.load(mod.ROOT/'inputs.json')['contexts']['held-11']
    assert mod.technical(b,ctx)['technical_valid']
    if change=='length':b['done_reason']='length';b['message']['content']='{"decision":'
    if change=='empty':b['message']['content']=''
    if change=='partial':b['message']['content']='{"decision":'
    if change=='schema':b['message']['content']='{}'
    if change=='timeout':b={'transport_error':'TIMEOUT'}
    if change=='provider':b={'error':'failed'}
    if change=='incomplete':b['done']=False
    got=mod.technical(b,ctx);assert got['outcome']==expected and got['semantic_score'] is None and not got['technical_valid']


def test_critical_review_and_wrong_answer_block(mod,tmp_path):
    out=tmp_path/'job';mod.freeze(out,'fake');mod.run(out)
    review(mod,out,critical=True);mod.approve(out)
    assert mod.load(out/'state.json')['status']=='STOPPED_SEMANTIC'
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
    out=tmp_path/'wrong';mod.freeze(out,'fake');mod.run(out)
    # Mutate a fake raw response to simulate a complete wrong answer, rebuild
    # its technical record; label comparison must still prevent approval.
    raw=mod.load(out/'call-00.response.json');a=json.loads(raw['message']['content']);a['hypothesis']='REJECTED'
    raw['message']['content']=json.dumps(a);mod.save(out/'call-00.response.json',raw)
    s=mod.load(out/'state.json');r=s['attempts'][0];r.update(mod.technical(raw,mod.load(mod.ROOT/'inputs.json')['contexts']['held-11']))
    r['response_sha256']=mod.filehash(out/'call-00.response.json');mod.save(out/'state.json',s)
    review(mod,out);mod.approve(out)
    assert mod.load(out/'state.json')['status']=='STOPPED_SEMANTIC'


def test_uncertain_reservation_tamper_and_resource_stop(mod,tmp_path,monkeypatch):
    out=tmp_path/'job';mod.freeze(out,'fake');mod.run(out)
    s=mod.load(out/'state.json');s['status']='CALLING';mod.save(out/'state.json',s)
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
    with pytest.raises(FileExistsError):mod.worker(out,0)
    out=tmp_path/'resource';mod.freeze(out,'fake')
    sample=mod.base.sample(True);sample['memory_guard_percent']=19
    monkeypatch.setattr(mod.base,'sample',lambda fake:sample)
    mod.run(out);s=mod.load(out/'state.json');assert s['model_calls']==0 and s['error']=='BASELINE_RESOURCE_BLOCK'
    out=tmp_path/'tamper';mod.freeze(out,'fake');p=mod.load(out/'plan.json');p['options']['top_k']=64;mod.save(out/'plan.json',p)
    with pytest.raises(ValueError,match='PLAN_CHANGED'):mod.run(out)


def test_provider_failure_never_resends(mod,tmp_path,monkeypatch):
    out=tmp_path/'job';mod.freeze(out,'fake')
    monkeypatch.setattr(mod,'technical',lambda *a:dict(technical_valid=False,semantic_score=None,outcome='PROVIDER_ERROR'))
    mod.run(out);assert mod.load(out/'state.json')['status']=='STOPPED_PROVIDER_ERROR'
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
    assert (out/'call-00.response.json').exists()


def test_runtime_metadata_and_unknown_placement(mod,tmp_path,monkeypatch):
    monkeypatch.setattr(mod.base,'check_loopback',lambda:None)
    monkeypatch.setattr(mod,'server_settings',lambda:dict(mod.ENV))
    replies={'/api/ps':{'models':[]},'/api/version':{'version':'0.35.0'},'/api/tags':{'models':[{'name':mod.MODEL,'digest':mod.DIGEST}]},
             '/api/show':dict(details=dict(family='qwen35moe',quantization_level='Q4_K_M'),model_info={'tokenizer.ggml.model':'gpt2','tokenizer.ggml.pre':'qwen35'},template='{{ .Prompt }}',thinking={'values':[False,True]},license='Apache License')}
    monkeypatch.setattr(mod.base,'local_api',lambda p,*a:replies[p]);mod.preflight(tmp_path)
    assert mod.placement()['full_gpu_placement']=='NOT_CLAIMED'
    replies['/api/show']['model_info']['tokenizer.ggml.pre']='gemma4'
    with pytest.raises(ValueError,match='NATIVE_FORMAT'):mod.preflight(tmp_path)
    replies['/api/version']['version']='0.36.0'
    with pytest.raises(ValueError,match='VERSION'):mod.preflight(tmp_path)


def test_transfer_corruption_and_detached_first_only(mod,tmp_path):
    out=tmp_path/'job';mod.freeze(out,'fake');mod.detach(out)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        if (out/'RESULTS.tar.gz').exists():break
        time.sleep(.05)
    import collect
    got=collect.verify(out/'RESULTS.tar.gz',tmp_path/'got');assert got['model_calls']==1
    with tarfile.open(out/'RESULTS.tar.gz') as t:
        files={m.name:t.extractfile(m).read() for m in t.getmembers()}
    files['call-00.response.json']+=b' '
    import io
    with tarfile.open(tmp_path/'bad.tar.gz','w:gz') as t:
        for n,b in files.items():
            info=tarfile.TarInfo(n);info.size=len(b);t.addfile(info,io.BytesIO(b))
    with pytest.raises(ValueError,match='hash mismatch'):collect.verify(tmp_path/'bad.tar.gz',tmp_path/'bad-received')


def test_deadline_cannot_be_provider_guarantee(mod,tmp_path,monkeypatch):
    stamp=datetime.fromtimestamp(time.time()-5390,timezone.utc).isoformat()
    with pytest.raises(ValueError,match='DEADLINE'):mod.freeze(tmp_path/'expired',mod.base.SUPERVISED,stamp,True)
    assert not (tmp_path/'expired').exists()
    now=datetime.now(timezone.utc).isoformat();out=tmp_path/'live';mod.freeze(out,mod.base.SUPERVISED,now,True)
    policy=mod.load(out/'plan.json')['supervision'];assert policy['provider_auto_delete'] is False and policy['rental_fee_stopped'] is False
    monkeypatch.setattr(mod,'preflight',lambda p:(_ for _ in ()).throw(ValueError('OFFLINE_NO_RUNTIME')))
    monkeypatch.setattr(mod.base,'sample',lambda fake:{'time':time.time()})
    mod.run(out);assert mod.load(out/'state.json')['model_calls']==0


def test_server_settings_reads_only_whitelist(mod,tmp_path,monkeypatch):
    proc=tmp_path/'proc';pid=proc/'123';pid.mkdir(parents=True)
    (pid/'cmdline').write_bytes(b'/usr/local/bin/ollama\0serve\0')
    values=dict(mod.ENV,UNRELATED_PRIVATE_VALUE='never emitted')
    (pid/'environ').write_bytes(b'\0'.join((k+'='+v).encode() for k,v in values.items()))
    real_path=Path
    monkeypatch.setattr(mod,'Path',lambda p:proc if p=='/proc' else real_path(p))
    assert mod.server_settings()==mod.ENV
    values['OLLAMA_NUM_PARALLEL']='2'
    (pid/'environ').write_bytes(b'\0'.join((k+'='+v).encode() for k,v in values.items()))
    with pytest.raises(ValueError,match='SETTINGS_NOT_VERIFIED'):mod.server_settings()


def test_parent_timeout_reservation_and_review_binding(mod,tmp_path,monkeypatch):
    out=tmp_path/'review';mod.freeze(out,'fake');mod.run(out)
    review(mod,out,response_sha256='0'*64)
    with pytest.raises(ValueError,match='REVIEW_BINDING'):mod.approve(out)
    assert mod.load(out/'state.json')['status']=='CHECKPOINT_PENDING_REVIEW'
    out=tmp_path/'timeout';mod.freeze(out,'fake')
    class Child:
        returncode=None
        def poll(self):return self.returncode
        def terminate(self):self.returncode=-15
        def wait(self,timeout):return self.returncode
    monkeypatch.setattr(mod.subprocess,'Popen',lambda *a,**k:Child())
    tick=iter(range(0,5000,301));monkeypatch.setattr(mod.time,'monotonic',lambda:next(tick))
    mod.run(out);s=mod.load(out/'state.json')
    assert s['model_calls']==1 and s['attempts'][0]['outcome']=='TIMEOUT'
    assert s['attempts'][0]['semantic_score'] is None
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
