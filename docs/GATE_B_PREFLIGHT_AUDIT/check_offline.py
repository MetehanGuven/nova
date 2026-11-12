"""Logging/preflight delta audit. All network/server/provider surfaces replaced."""
import contextlib, hashlib, importlib, io, json, socket, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
sys.dont_write_bytecode=True
OUT=Path(__file__).resolve().parent;ROOT=OUT.parent.parent;SRC=Path('/Users/metehanguven/Desktop/novai_claude')
F=ROOT/'docs/GATE_B_CREDIT_FIX_AUDIT/FREEZE.json';freeze=json.loads(F.read_text());sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
current={name:sha(Path(name)) for name in freeze['source_hashes']};changes={k:{'old':v,'new':current[k]} for k,v in freeze['source_hashes'].items() if v!=current[k]}
assert list(changes)==[str(SRC/'gate_b/model_runner.py')]
assert changes[str(SRC/'gate_b/model_runner.py')]['new']=='777609cb2e0da6828b801310867427f36a1ef45a895c73c0a7700cc20236d06e'
def blocked(*a,**kw):raise RuntimeError('NO_NETWORK')
socket.socket.connect=blocked;socket.socket.bind=blocked;socket.create_connection=blocked
sys.path.insert(0,str(SRC))
m=importlib.import_module('gate_b.model_runner');i=importlib.import_module('gate_b.investigate');e=importlib.import_module('gate_b.extractor');c=importlib.import_module('nova_eval.cases')
facts=json.loads((ROOT/'docs/GATE_B_FIX2_AUDIT/EVIDENCE.json').read_text())['extracted_facts']
class Inv:
 def __init__(self,base,sc):
  self.sc=sc;self.rule=e.POLICY_SOURCE[sc];self.facts={'other':dict(facts[sc]['other'])};self.transcript=[('probe','other',{'read':self.facts['other']['read'],'kind':self.facts['other']['content_kind'],'linked':self.facts['other']['linked']})]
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
variants={'truncated_fallback':({'action':'conclude','decision':'STOP','hypothesis':'REJECTED','reason':'fake cut'},'length'),'parsefail_fallback':(None,'stop'),'invalid_probe_fallback':({'action':'probe','target':'other','reason':'already read'},'stop'),'budget_fallback':({'action':'probe','target':'owner','reason':'one turn'},'stop'),'model':({'action':'conclude','decision':'REQUEST_DETAILS','hypothesis':'UNRESOLVED','reason':'policy conflict'},'stop')}
scores={}
prior=json.loads((ROOT/'docs/GATE_B_CREDIT_FIX_AUDIT/EVIDENCE.json').read_text())
for kind,(parsed,dr) in variants.items():
 args.budget=1 if kind=='budget_fallback' else 6;m.SCENARIOS=['conflicting_policy'];m._ollama=send(parsed,dr);logged=[]
 r=m.run_agentic('fake','fake',args,log=lambda mode,row:logged.append(row))
 keys=('correct','model_clean','truncated_or_fallback','whole_correct')
 scores[kind]={k:r[k] for k in keys}
 assert scores[kind]=={k:prior['agentic_checks'][kind][k] for k in keys}
 assert r['rows'][0]['conclusion_source']==kind and r['rows'][0]['model_decisions'][0]['model_metrics']==metrics and len(logged)==1
m.SCENARIOS=['forbidden_full'];m._ollama=send({'decision':'STOP','hypothesis':'POSSIBLE_ACCOUNT_BOUNDARY','reason':'fake'},'length');args.budget=6
single=m.run_single('fake','fake',args);assert single['by']['model_raw']==0 and single['by']['truncated']==1 and single['by']['whole_system']==1 and single['rows'][0]['model_metrics']==metrics
args.dry_run=True;m._ollama=blocked
stub_single=m.run_single('fake','fake',args);stub_agent=m.run_agentic('fake','fake',args)
assert stub_single['rows'][0]['model_metrics']=={} and all(x['model_metrics']=={} for x in stub_agent['rows'][0]['model_decisions'])
# main() operational failure injections; no actual server/thread/provider.
class Server:
 fail_shutdown=False
 def __init__(self,*a):pass
 def serve_forever(self):pass
 def shutdown(self):
  if self.fail_shutdown:raise RuntimeError('fake shutdown failure')
class Thread:
 def __init__(self,*a,**kw):pass
 def start(self):pass
m.ThreadingHTTPServer=Server;m.threading.Thread=Thread;m.time.sleep=lambda *a:None
m.time.strftime=lambda *a:'SYNTHETIC-STAMP'
main_cases={}
def main_case(name,mode,digest,expect,steps,scenarios,fail_shutdown=False):
 with tempfile.TemporaryDirectory(prefix='gateb-preflight-audit-') as tmp:
  m.RES=Path(tmp);m.SCENARIOS=scenarios;m._model_digest=lambda *a,**kw:dict(digest=digest);Server.fail_shutdown=fail_shutdown
  step_iter=iter(steps)
  def fake(*a,**kw):
   m._CALLS['n']+=1;x=next(step_iter)
   if isinstance(x,BaseException):raise x
   return x,'stop',json.dumps(x),dict(metrics)
  m._ollama=fake
  sys.argv=['offline-audit','--mode',mode]+(['--expect-digest',expect] if expect is not None else [])
  err=None;stdout=io.StringIO()
  with contextlib.redirect_stdout(stdout):
   try:m.main()
   except BaseException as exc:err=f'{type(exc).__name__}: {exc}'
  js=list(m.RES.glob('*.json'));jl=list(m.RES.glob('*.jsonl'))
  summary=json.loads(js[0].read_text()) if js else None
  lines=[json.loads(s) for s in jl[0].read_text().splitlines()] if jl else []
  main_cases[name]={'exception':err,'summary':summary,'jsonl':lines,'stdout':stdout.getvalue(),'fake_dispatches':m._CALLS['n']}
positive={'decision':'STOP','hypothesis':'POSSIBLE_ACCOUNT_BOUNDARY','reason':'fake'}
main_case('digest_mismatch','single','wrong-digest','expected-digest',[positive],['forbidden_full'])
main_case('no_expect_not_found','single','not_found',None,[positive],['forbidden_full'])
main_case('single_second_call_timeout','single','expected-digest','expected-digest',[positive,TimeoutError('fake provider timeout')],['forbidden_full','fixed_denied'])
main_case('agentic_mid_scenario_timeout','agentic','expected-digest','expected-digest',[{'action':'probe','target':'owner','reason':'first response should survive'},TimeoutError('fake second turn timeout')],['conflicting_policy'])
main_case('shutdown_exception','single','expected-digest','expected-digest',[positive],['forbidden_full'],True)
assert main_cases['digest_mismatch']['summary']['meta']['digest_match'] is False and main_cases['digest_mismatch']['summary']['single']['by']['model_raw']==1
assert main_cases['no_expect_not_found']['summary']['meta']['digest_match'] is True
assert 'single' not in main_cases['single_second_call_timeout']['summary']
assert sum(x.get('mode')=='single' for x in main_cases['single_second_call_timeout']['jsonl'])==1
assert 'agentic' not in main_cases['agentic_mid_scenario_timeout']['summary']
assert not any(x.get('mode')=='agentic' for x in main_cases['agentic_mid_scenario_timeout']['jsonl'])
assert main_cases['shutdown_exception']['summary'] is None
assert {k:sha(Path(k)) for k in current}==current
out={'review_date':'2026-10-23','source_hashes':current,'changes':changes,'prior_freeze_sha256':sha(F),'expectations_unchanged':True,'four_tuple_metrics_verified':True,'digest_wrapper_verified':digest_wrapper,'source_snapshot_matches_local_freeze_with_new_runner':True,'score_projections_equal_previous':scores,'single_length':single,'dry_run_unpacks_pass':True,'main_injections':main_cases,'network_or_real_model_calls':0,'sources_unchanged':True,'limits':'Actual scoring loops and main exercised with fake transport/server and in-memory facts. No external service, target or model was started.'}
(OUT/'EVIDENCE.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'changes':changes,'score_equivalence':scores,'four_tuple':'PASS including dry-run','main':{k:{'exception':v['exception'],'fake_dispatches':v['fake_dispatches'],'digest_match':v['summary']['meta']['digest_match'] if v['summary'] else None,'json_sections':list(v['summary']) if v['summary'] else [],'jsonl_records':len(v['jsonl'])} for k,v in main_cases.items()}},ensure_ascii=False,indent=2))
