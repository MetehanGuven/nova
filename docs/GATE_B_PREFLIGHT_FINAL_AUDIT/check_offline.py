"""Logging/preflight delta audit. All network/server/provider surfaces replaced."""
import contextlib, hashlib, importlib, io, json, socket, sys, tempfile
from pathlib import Path
from types import SimpleNamespace
sys.dont_write_bytecode=True
OUT=Path(__file__).resolve().parent;ROOT=OUT.parent.parent;SRC=Path('/Users/metehanguven/Desktop/novai_claude')
F=ROOT/'docs/GATE_B_CREDIT_FIX_AUDIT/FREEZE.json';freeze=json.loads(F.read_text());sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
current={name:sha(Path(name)) for name in freeze['source_hashes']};changes={k:{'old':v,'new':current[k]} for k,v in freeze['source_hashes'].items() if v!=current[k]}
assert list(changes)==[str(SRC/'gate_b/model_runner.py')]
assert changes[str(SRC/'gate_b/model_runner.py')]['new']=='60d9203cfb57f175e227876e274c0f3de47cb1e25a30c5965009a723fc89e4be'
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
  queue=iter(steps or [positive]);requests=[];counter_at_dispatch=[]
  def fake_urlopen(req,**kw):
   counter_at_dispatch.append(dict(m._CALLS));requests.append(json.loads(req.data))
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
  main_cases[name]={'exception':err,'summary':summary,'jsonl':lines,'stdout':stdout.getvalue(),'fake_dispatches':len(requests),'counter_at_dispatch':counter_at_dispatch}
assert sha(manifest)=='fea123ace66fe0bc5a7877b705fd4dcc2d5970a884ad158b57d82e38ed475ad1'
main_case('empty_manifest',manifest_data={})
r=main_cases['empty_manifest'];assert r['summary']['meta']['source_status']=='mismatch'
assert len(r['summary']['meta']['source_diffs'])==13
assert all(x.startswith('missing_in_manifest:') for x in r['summary']['meta']['source_diffs'])
main_case('short_digest',expect=DIGEST[:12])
assert main_cases['short_digest']['summary']['meta']['digest_status']=='mismatch'
main_case('blocked_shutdown_exception',digest='b'*64,shutdown=True)
for k in ('empty_manifest','short_digest','blocked_shutdown_exception'):
 r=main_cases[k];assert r['fake_dispatches']==0 and r['exception']=='SystemExit: 2' and r['summary']['meta']['blocked'] and r['summary']['meta']['identity_ok'] is False
main_case('first_main')
main_case('second_main',reset=False)
for k in ('first_main','second_main'):
 r=main_cases[k];assert r['exception'] is None and r['summary']['meta']['identity_ok'] is True and not r['summary']['meta']['allow_unverified']
 assert r['summary']['meta']['total_model_call_attempts']==1 and r['summary']['meta']['total_model_calls_completed']==1
 assert r['counter_at_dispatch'][0]['done']==0
# Narrow coverage checks for newly changed helper branches.
with tempfile.TemporaryDirectory(prefix='gateb-final-helpers-') as tmp:
 p=Path(tmp)/'manifest';missing=dict(expected_hashes);del missing['gate_b/target.py'];p.write_text(json.dumps(missing))
 missing_status=m._source_status(expected_hashes,str(p));assert missing_status==('mismatch',['missing_in_manifest:gate_b/target.py'])
 extra=dict(expected_hashes);extra['unknown.py']='f'*64;p.write_text(json.dumps(extra))
 extra_status=m._source_status(expected_hashes,str(p));assert extra_status==('mismatch',['unexpected_in_manifest:unknown.py'])
assert m._digest_status(DIGEST,'')=='unknown'
assert m._digest_status('not_found',DIGEST)=='unknown'
assert m._digest_status('unavailable: fake',DIGEST)=='unknown'
# Note the exact boundary: equality + minimum length, not strict hex format validation.
format_limits={'equal_nonhex_64':m._digest_status('z'*64,'z'*64),'equal_hex_65':m._digest_status('a'*65,'a'*65)}
assert format_limits=={'equal_nonhex_64':'match','equal_hex_65':'match'}
prior_path=ROOT/'docs/GATE_B_PREFLIGHT_FIX_AUDIT/EVIDENCE.json';prior=json.loads(prior_path.read_text())
changes_prev={k:{'old':v,'new':current[k]} for k,v in prior['source_hashes'].items() if v!=current[k]}
assert list(changes_prev)==[str(SRC/'gate_b/model_runner.py')]
assert {k:sha(Path(k)) for k in current}==current
out={'date':'2026-10-23','source_hashes':current,'manifest_sha256':sha(manifest),'manifest_full_13_matches':True,'changes_since_prior_audit':changes_prev,'prior_evidence_sha256':sha(prior_path),'expectations_unchanged':True,'main_checks':main_cases,'missing_status':missing_status,'extra_status':extra_status,'digest_format_limit':format_limits,'real_network_model_calls':0,'sources_unchanged':True,'status':'OFFLINE_REQUESTED_EDGE_GATE_PASS_WITH_VERIFIED_FULL_MANIFEST_AND_VALID_FULL_DIGEST_NO_OVERRIDE','limits':'Actual main/_ollama, fake server/urlopen and frozen in-memory facts. No live GPU/runtime assertion. Digest syntax is not strictly validated.'}
(OUT/'EVIDENCE.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'checks':{k:{'exception':v['exception'],'fake_dispatches':v['fake_dispatches'],'identity':v['summary']['meta']['identity_ok'],'completed':v['summary']['meta'].get('total_model_calls_completed')} for k,v in main_cases.items()},'digest_format_limit':format_limits,'sources_unchanged':True},indent=2))
