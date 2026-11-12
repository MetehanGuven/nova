"""Only portable comparison fake tests; no network or model."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
import time

import pytest
from tools.remote_presentation_99.build import build

ROOT=Path(__file__).resolve().parents[2]

@pytest.fixture
def package(tmp_path):
    build(tmp_path/'package.tar.gz')
    with tarfile.open(tmp_path/'package.tar.gz') as tar:
        tar.extractall(tmp_path,filter='data')
    return tmp_path/'nova-presentation-99'


def module(package):
    spec=importlib.util.spec_from_file_location('comparison99',package/'runner.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod


def test_full_fake_preserves_order_independent_inputs_and_no_semantic_gate(package,tmp_path):
    mod=module(package);out=tmp_path/'job';mod.freeze(out,'fake');mod.run(out)
    state=mod.load(out/'state.json')
    assert state['status']=='COMPLETED_FAKE' and state['model_calls']==12 and state['complete_pairs']==6
    assert [r['case'] for r in state['attempts']]==mod.ORDER
    assert all(r['proposal']['hypothesis']=='REJECTED' for r in state['attempts'])
    assert all(r['technical_valid'] for r in state['attempts'])
    assert len(list(out.glob('.dispatch-*')))==12
    original=json.loads((ROOT/'tools/presentation_99/comparison.inputs.json').read_text())
    cases={c['id']:c for c in original['cases']}
    for i,name in enumerate(mod.ORDER):
        wire=mod.load(out/f'call-{i:02d}.request.json');cid,arm=name.split('-')
        assert len(wire['messages'])==2
        assert json.loads(wire['messages'][1]['content'])==cases[cid]['flat_context' if arm=='F' else 'typed_context']
        assert wire['format']==cases[cid]['response_schema'] and wire['options']==mod.base.OPTIONS
        assert wire['think'] is False and wire['truncate'] is False
        assert 'reason_criteria_tr' not in json.dumps(wire)
    before=state['model_calls']
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
    assert mod.load(out/'state.json')['model_calls']==before
    spec=importlib.util.spec_from_file_location('collect99',package/'collect.py')
    collect=importlib.util.module_from_spec(spec);spec.loader.exec_module(collect)
    receipt=collect.verify(out/'RESULTS.tar.gz',tmp_path/'received')
    assert receipt['verified_locally'] and receipt['model_calls']==12
    with pytest.raises(ValueError):collect.verify(out/'RESULTS.tar.gz',tmp_path/'received')


def test_complete_schema_failure_does_not_gate_other_arm(package,tmp_path,monkeypatch):
    mod=module(package);out=tmp_path/'job';mod.freeze(out,'fake')
    monkeypatch.setattr(mod,'technical',lambda body,ctx:dict(technical_valid=False,error='COMPLETE_OUTPUT_SCHEMA_FAILURE'))
    mod.run(out);s=mod.load(out/'state.json')
    assert s['model_calls']==12 and s['status']=='COMPLETED_FAKE'
    assert all(r['technical_valid'] is False for r in s['attempts'])


def test_resource_failure_stops_before_reservation(package,tmp_path,monkeypatch):
    mod=module(package);out=tmp_path/'job';mod.freeze(out,'fake')
    sample=mod.base.sample(True);sample['memory_guard_percent']=19
    monkeypatch.setattr(mod.base,'sample',lambda fake:sample)
    mod.run(out);s=mod.load(out/'state.json')
    assert s['status']=='STOPPED_INCOMPLETE' and s['model_calls']==0
    assert s['complete_pairs']==0 and not list(out.glob('.dispatch-*'))
    assert (out/'RESULTS.tar.gz').exists()


def test_provider_failure_preserves_raw_and_blocks_resend(package,tmp_path,monkeypatch):
    mod=module(package);out=tmp_path/'job';mod.freeze(out,'fake')
    def incomplete(body,ctx):raise ValueError('INCOMPLETE_OR_WRONG_PROVIDER_RESULT')
    monkeypatch.setattr(mod,'technical',incomplete)
    mod.run(out);s=mod.load(out/'state.json')
    assert s['model_calls']==1 and s['complete_pairs']==0
    assert s['status']=='STOPPED_INCOMPLETE'
    assert (out/'call-00.response.json').exists()
    with pytest.raises(ValueError,match='NO_RESEND'):mod.run(out)
    # Simulate a stale CALLING snapshot after an uncertain worker completion.
    response_hash=mod.filehash(out/'call-00.response.json')
    s['status']='CALLING';mod.save(out/'state.json',s)
    with pytest.raises(FileExistsError):mod.worker(out,0)
    assert mod.filehash(out/'call-00.response.json')==response_hash


def test_live_fit_passes_but_runtime_failure_has_no_send(package,tmp_path,monkeypatch):
    mod=module(package);out=tmp_path/'job'
    mod.freeze(out,mod.base.SUPERVISED,datetime.now(timezone.utc).isoformat(),True)
    def forbidden(*args,**kwargs):raise AssertionError('No provider access allowed')
    monkeypatch.setattr(mod.base,'local_api',forbidden)
    def unavailable(*args):raise ValueError('RUNTIME_UNAVAILABLE_TEST')
    monkeypatch.setattr(mod.base,'remote_preflight',unavailable)
    assert len(mod.require_native_fit())==12
    mod.run(out);s=mod.load(out/'state.json')
    assert s['error']=='RUNTIME_UNAVAILABLE_TEST' and s['model_calls']==0
    assert s['native_fit_status']=='SOURCE_BOUND_VERIFIED'
    assert s['unload']=='NOT_LOADED_BY_THIS_JOB'


def test_request_or_package_tampering_fails_closed(package,tmp_path):
    mod=module(package);out=tmp_path/'job';mod.freeze(out,'fake')
    path=out/'call-00.request.json';w=mod.load(path);w['options']['temperature']=0;mod.save(path,w)
    with pytest.raises(ValueError,match='REQUEST_CHANGED'):mod.run(out)
    with (package/'system.txt').open('a') as f:f.write('tampered')
    with pytest.raises(ValueError,match='PACKAGE_HASH_CHANGED'):mod.verify()


def test_byte_identical_remote98_guards_and_separate_expectations(package):
    mod=module(package)
    with tarfile.open(ROOT/'docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz') as tar:
        for n in ('runner.py','collect.py'):
            assert (package/'base98'/n).read_bytes()==tar.extractfile('nova-remote-98/'+n).read()
    assert (package/'grading/expectations.json').read_bytes()==(ROOT/'tools/presentation_99/comparison.expectations.json').read_bytes()
    assert mod.base.unsafe(dict(gpu_free_mib=3000,host_available_percent=50,memory_guard_percent=19,swap_used_kib=0,swapout_pages=0),dict(swap_used_kib=0,swapout_pages=0))
    assert not any(p.name.startswith('.env') or '.git' in p.parts for p in package.rglob('*'))
    assert len(mod.requests())==12


def test_detached_subprocess_finishes_and_duplicate_worker_refused(package,tmp_path):
    out=tmp_path/'job'
    subprocess.run([sys.executable,str(package/'runner.py'),'freeze',str(out),'--mode','fake'],check=True,capture_output=True)
    subprocess.run([sys.executable,str(package/'runner.py'),'detach',str(out)],check=True,capture_output=True)
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        if (out/'RESULTS.tar.gz').exists():break
        time.sleep(.1)
    state=json.loads((out/'state.json').read_text())
    assert state['status']=='COMPLETED_FAKE' and state['model_calls']==12
    worker=subprocess.run([sys.executable,str(package/'runner.py'),'worker',str(out),'0'],capture_output=True)
    assert worker.returncode!=0
    assert json.loads((out/'state.json').read_text())['model_calls']==12


def test_all_twelve_source_bounds_and_exact_large_renderer(package):
    mod=module(package);bounds=mod.require_native_fit()
    for wire,b in zip(mod.requests(),bounds):
        assert b['input_tokens_upper'] == b['rendered_utf8_bytes'] + b['escaped_space_extra_bytes'] + 2
        assert b['total_tokens_upper'] <= 32768 and b['output_reserved']==2048
        assert b['schema_prompt_tokens']==0 and b['exact_token_count'] is False
    import native_fit
    expected='<bos><|turn>system\nS<turn|>\n<|turn>user\nU<turn|>\n<|turn>model\n<|channel>thought\n<channel|>'
    wire=mod.requests()[0]
    wire['messages'][0]['content']=' \nS\t';wire['messages'][1]['content']='\u3000U\n'
    b=mod.native_bound(wire)
    assert b['rendered_sha256']==hashlib.sha256(expected.encode()).hexdigest()


def test_bound_spaces_unicode_no_arbitrary_padding_and_overflow(package):
    from copy import deepcopy
    mod=module(package);w=mod.requests()[0]
    w['messages'][1]['content']='Türkçe 😀 漢字  e\u0301'
    b=mod.native_bound(w)
    # Replacing each input ASCII space by three-byte metaspace is mandatory.
    assert b['escaped_space_extra_bytes']==2*(w['messages'][0]['content'].strip().count(' ')+w['messages'][1]['content'].count(' '))
    assert b['input_tokens_upper']==b['rendered_utf8_bytes']+b['escaped_space_extra_bytes']+2
    changed=deepcopy(w);changed['format']['description']='schema only '*10000
    assert mod.native_bound(changed)==b
    changed=deepcopy(w);changed['options']['num_ctx']=b['total_tokens_upper']
    assert mod.native_bound(changed)['total_tokens_upper']==changed['options']['num_ctx']
    changed['options']['num_ctx']-=1
    with pytest.raises(ValueError,match='OVERFLOW'):mod.native_bound(changed)
    changed=deepcopy(w);changed['messages'][1]['content']=' '*10000+'X '*20000
    with pytest.raises(ValueError,match='OVERFLOW'):mod.native_bound(changed)
    changed=deepcopy(w);changed['messages'][1]['images']=['not allowed']
    with pytest.raises(ValueError,match='UNSUPPORTED'):mod.native_bound(changed)


@pytest.mark.parametrize('bad',['tokenizer','messages','version','digest','template'])
def test_native_runtime_mismatch_blocks(package,monkeypatch,bad):
    mod=module(package)
    responses={
        '/api/version':{'version':'0.35.0'},
        '/api/tags':{'models':[{'name':mod.MODEL,'digest':mod.DIGEST}]},
        '/api/show':{'template':'{{ .Prompt }}','details':{'family':'gemma4'},'model_info':{'tokenizer.ggml.model':'gemma4'}}}
    if bad=='tokenizer':responses['/api/show']['model_info']['tokenizer.ggml.model']='llama'
    if bad=='messages':responses['/api/show']['messages']=[{'role':'assistant','content':'hidden history'}]
    if bad=='version':responses['/api/version']['version']='0.35.1'
    if bad=='digest':responses['/api/tags']['models'][0]['digest']='0'*64
    if bad=='template':responses['/api/show']['template']='other'
    monkeypatch.setattr(mod.base,'local_api',lambda path,*args:responses[path])
    with pytest.raises(ValueError,match='UNSUPPORTED_NATIVE_RUNTIME'):mod.runtime_format_check()
