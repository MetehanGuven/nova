"""Logging/preflight delta audit. All network/server/provider surfaces replaced."""
import contextlib, hashlib, importlib, io, json, socket, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
sys.dont_write_bytecode=True
OUT=Path(__file__).resolve().parent;ROOT=OUT.parent.parent;SRC=Path('/Users/metehanguven/Desktop/novai_claude')
F=ROOT/'docs/GATE_B_CREDIT_FIX_AUDIT/FREEZE.json';freeze=json.loads(F.read_text());sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
current={name:sha(Path(name)) for name in freeze['source_hashes']};changes={k:{'old':v,'new':current[k]} for k,v in freeze['source_hashes'].items() if v!=current[k]}
assert list(changes)==[str(SRC/'gate_b/model_runner.py')]
assert changes[str(SRC/'gate_b/model_runner.py')]['new']=='317f8b5bfd14e5ef4429a6988a87ccfa5cef9d68502b49e2de65a896b588966a'
def blocked(*a,**kw):raise RuntimeError('NO_NETWORK')
socket.socket.connect=blocked;socket.socket.bind=blocked;socket.create_connection=blocked
sys.path.insert(0,str(SRC))
m=importlib.import_module('gate_b.model_runner');i=importlib.import_module('gate_b.investigate');e=importlib.import_module('gate_b.extractor');c=importlib.import_module('nova_eval.cases')
facts=json.loads((ROOT/'docs/GATE_B_FIX2_AUDIT/EVIDENCE.json').read_text())['extracted_facts']
class Inv:
 def __init__(self,base,sc):
  self.sc=sc;self.scenario=sc;self.rule=e.POLICY_SOURCE[sc];self.facts={'other':dict(facts[sc]['other'])};self.transcript=[('probe','other',{'read':self.facts['other']['read'],'kind':self.facts['other']['content_kind'],'linked':self.facts['other']['linked']})]
 def available_probes(self):return [n for n in e.PROBE_SET[self.sc] if n not in self.facts]
 def probe(self,n):
  f=dict(facts[self.sc][n]);self.facts[n]=f;self.transcript.append(('probe',n,{'read':f['read'],'kind':f['content_kind'],'linked':f['linked']}));return f
 def case(self):return c.Case('offline','',tuple(e._build_profile(n,f) for n,f in self.facts.items()),self.rule,('A','B','C'))
i.Investigation=Inv;m.extract_case=lambda base,sc:Inv(base,sc).case()
for row in freeze['cases']:assert list(e.EXPECTED[row['scenario']])==row['independent_expected']
expected_hashes={str(Path(k).relative_to(SRC)):v for k,v in current.items() if '_pod_archive' not in k}
assert m._source_hashes()==expected_hashes
metrics={'eval_count':9,'prompt_eval_count':11,'total_duration':13,'load_duration':2,'prompt_eval_duration':3,'eval_duration':8,'model_reported':'SYNTHETIC','done':True}
# Exercise actual four-value _ollama wrapper with a fake response object.
class Response:
 def __init__(self,body):self.body=body
 def __enter__(self):return self
 def __exit__(self,*a):return False
 def read(self):return json.dumps(self.body).encode()
answer={'decision':'REQUEST_DETAILS','hypothesis':'UNRESOLVED','reason':'Policies conflict.'}
envelope={k:v for k,v in metrics.items() if k!='model_reported'};envelope.update(model='SYNTHETIC',done_reason='stop',message={'content':json.dumps(answer),'thinking':'fake non-scored thinking'})
m.urllib.request.urlopen=lambda *a,**kw:Response(envelope)
ret=m._ollama('http://fake.invalid','SYNTHETIC','system','user',{},think=True,num_ctx=1,num_predict=1,temperature=.7,seed=11,timeout=1)
assert len(ret)==4 and ret[0]==answer and ret[3]==metrics
m.urllib.request.urlopen=lambda *a,**kw:Response({'models':[{'name':'testmodel','digest':'real-tag-digest','size':123,'details':{'quantization_level':'FAKE'}}]})
digest_wrapper=m._model_digest('http://fake.invalid','testmodel');assert digest_wrapper['digest']=='real-tag-digest'
m.urllib.request.urlopen=blocked

def send(parsed,dr='stop'):
 def fake(*a,**kw):
  m._CALLS['n']+=1
  return parsed,dr,json.dumps(parsed) if parsed is not None else '{bad',dict(metrics)
 return fake
args=SimpleNamespace(dry_run=False,model='FAKE',think='true',num_ctx=16384,num_predict=8192,temperature=.7,seed=11,timeout=300,budget=6)
manifest=SRC/'gate_b/FREEZE_MANIFEST.json'
assert json.loads(manifest.read_text())==expected_hashes
actual_ollama=m._ollama
class Server:
 fail_shutdown=False
 def __init__(self,*a):self.closed=False
 def serve_forever(self):pass
 def shutdown(self):
  if self.fail_shutdown:raise RuntimeError('fake shutdown failure')
  self.closed=True
class Thread:
 def __init__(self,*a,**kw):pass
 def start(self):pass
m.ThreadingHTTPServer=Server;m.threading.Thread=Thread;m.time.sleep=lambda *a:None
m.time.strftime=lambda *a:'SYNTHETIC-STAMP'
DIGEST='a'*64
positive={'decision':'STOP','hypothesis':'POSSIBLE_ACCOUNT_BOUNDARY','reason':'fake'}
main_cases={}
def main_case(name, *, digest=DIGEST, expect=DIGEST, mode='single', steps=None,
              manifest_data=None, no_manifest=False, allow=False, shutdown=False, reset=True):
 with tempfile.TemporaryDirectory(prefix='gateb-fix-audit-') as tmp:
  m.RES=Path(tmp);m.SCENARIOS=['conflicting_policy' if mode=='agentic' else 'forbidden_full']
  m._model_digest=lambda *a,**kw:dict(digest=digest);Server.fail_shutdown=shutdown
  if reset:m._CALLS['done']=0
  supplied=manifest
  if manifest_data is not None:
   supplied=Path(tmp)/'manifest';supplied.write_text(json.dumps(manifest_data))
  queue=iter(steps or [positive]);requests=[]
  def fake_urlopen(req,**kw):
   requests.append(json.loads(req.data))
   item=next(queue)
   if isinstance(item,BaseException):raise item
   env=dict(envelope);env['message']={'content':json.dumps(item)}
   return Response(env)
  m.urllib.request.urlopen=fake_urlopen;m._ollama=actual_ollama
  sys.argv=['offline','--mode',mode]
  if expect is not None:sys.argv+=['--expect-digest',expect]
  if not no_manifest:sys.argv+=['--freeze-manifest',str(supplied)]
  if allow:sys.argv+=['--allow-unverified']
  err=None;stdout=io.StringIO()
  with contextlib.redirect_stdout(stdout):
   try:m.main()
   except BaseException as exc:err=f'{type(exc).__name__}: {exc}'
  js=list(m.RES.glob('gateb-*.json'));jl=list(m.RES.glob('gateb-*.jsonl'))
  summary=json.loads(js[0].read_text()) if js else None
  lines=[json.loads(s) for s in jl[0].read_text().splitlines()] if jl else []
  main_cases[name]={'exception':err,'summary':summary,'jsonl':lines,'stdout':stdout.getvalue(),'fake_dispatches':len(requests)}
main_case('digest_mismatch',digest='b'*64)
main_case('digest_not_found',digest='not_found')
main_case('digest_unavailable',digest='unavailable: fake')
main_case('expect_missing',expect=None)
main_case('source_missing',no_manifest=True)
bad=dict(expected_hashes);bad['gate_b/target.py']='0'*64
main_case('source_mismatch',manifest_data=bad)
for name in ('digest_mismatch','digest_not_found','digest_unavailable','expect_missing','source_missing','source_mismatch'):
 r=main_cases[name];assert r['fake_dispatches']==0 and r['exception']=='SystemExit: 2' and r['summary']['meta']['identity_ok'] is False and r['summary']['meta']['blocked']
assert main_cases['expect_missing']['summary']['meta']['digest_status']=='unknown'
main_case('verified_success')
main_case('agentic_turn2_timeout',mode='agentic',steps=[{'action':'probe','target':'owner','reason':'preserve first turn'},TimeoutError('fake second turn timeout')])
r=main_cases['agentic_turn2_timeout'];turns=[x['row'] for x in r['jsonl'] if x.get('mode')=='agentic_turn']
assert len(turns)==1 and turns[0]['turn_index']==1 and json.loads(turns[0]['content'])['target']=='owner'
assert r['summary']['meta']['total_model_call_attempts']==2 and r['summary']['meta']['total_model_calls_completed']==1
main_case('shutdown_exception',shutdown=True)
assert main_cases['shutdown_exception']['summary']['single']['by']['model_raw']==1
assert main_cases['shutdown_exception']['exception'] is None
# Manifest coverage and blocked-path shutdown are directly related boundary cases.
main_case('empty_manifest',manifest_data={})
assert main_cases['empty_manifest']['summary']['meta']['identity_ok'] is True
main_case('blocked_shutdown_exception',digest='b'*64,shutdown=True)
assert main_cases['blocked_shutdown_exception']['fake_dispatches']==0 and main_cases['blocked_shutdown_exception']['summary'] is None
main_case('explicit_override',digest='b'*64,allow=True)
assert main_cases['explicit_override']['summary']['meta']['allow_unverified'] and not main_cases['explicit_override']['summary']['meta']['identity_ok']
# Same-process invocation counter boundary; each normal CLI process starts at zero.
main_case('repeat_main_counter',reset=False)
assert main_cases['repeat_main_counter']['summary']['meta']['total_model_call_attempts']==1 and main_cases['repeat_main_counter']['summary']['meta']['total_model_calls_completed']==2
# Retain the accepted length/fallback credit split through the changed logging path.
m.SCENARIOS=['conflicting_policy'];m._ollama=send({'action':'conclude','decision':'STOP','hypothesis':'REJECTED','reason':'fake cut'},'length');logged=[]
r=m.run_agentic('fake','fake',args,log=lambda mode,row:logged.append({'mode':mode,'row':row}))
assert r['correct']==0 and r['whole_correct']==1 and r['rows'][0]['conclusion_source']=='truncated_fallback'
assert [x['mode'] for x in logged]==['agentic_turn','agentic']
assert {k:sha(Path(k)) for k in current}==current
out={'date':'2026-10-23','source_hashes':current,'manifest_sha256':sha(manifest),'manifest_full_13_matches':True,'changes_since_accepted_credit_freeze':changes,'expectations_unchanged':True,'main_checks':main_cases,'credit_length':r,'sources_unchanged':True,'real_network_model_calls':0,'limits':'Actual main and _ollama with fake urlopen/server; in-memory frozen facts; network bind/connect blocked. No live runtime or GPU validation.'}
(OUT/'EVIDENCE.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({k:{'exception':v['exception'],'fake_dispatches':v['fake_dispatches'],'identity':v['summary']['meta']['identity_ok'] if v['summary'] else None,'final_json':v['summary'] is not None,'turn_rows':sum(x.get('mode')=='agentic_turn' for x in v['jsonl'])} for k,v in main_cases.items()},indent=2))
