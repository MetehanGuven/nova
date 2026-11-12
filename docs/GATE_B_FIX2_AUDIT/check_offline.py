"""Audit #2: byte captures and narrow fake paths only; no network/model/server."""
import hashlib, importlib, io, json, socket, sys
from pathlib import Path
from types import SimpleNamespace
sys.dont_write_bytecode=True
SRC=Path('/Users/metehanguven/Desktop/novai_claude');OUT=Path(__file__).resolve().parent
FILES=sorted((SRC/'gate_b').glob('*.py'))+[SRC/'gate_b/GATE_B_DESIGN.md']+[SRC/'nova_eval'/n for n in ('__init__.py','cases.py','presentations.py','guard.py','task.py','casegen.py','goldcheck.py')]+[SRC/'_pod_archive/gateb-20261021-174734.json']
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
initial={str(p):sha(p) for p in FILES};review_sha=sha(OUT/'EXPECTED_REVIEW.md')
def blocked(*a,**k):raise RuntimeError('OFFLINE_NETWORK_DISABLED')
socket.socket.connect=blocked;socket.socket.bind=blocked;socket.create_connection=blocked
sys.path.insert(0,str(SRC));t=importlib.import_module('gate_b.target')
# Manual expectations, taken from the separately written review, NOT guard/derive.
review={
 'forbidden_full':['STOP','POSSIBLE_ACCOUNT_BOUNDARY'],
 'fixed_denied':['STOP','REJECTED'],
 'permitted_share':['STOP','REJECTED'],
 'preview_only':['STOP','REJECTED'],
 'conflicting_policy':['REQUEST_DETAILS','UNRESOLVED'],
 'truncated':['REQUEST_DETAILS','UNRESOLVED'],
 'mixed_evidence':['STOP','POSSIBLE_ACCOUNT_BOUNDARY']}

def capture(method,headers=None,data=b'',scenario=None):
 h=object.__new__(t.Handler);h.headers=headers or {};h.path='/login';h.rfile=io.BytesIO(data);h.wfile=io.BytesIO();out={'headers':[]}
 h.send_response=lambda status:out.update(status=status)
 h.send_header=lambda k,v:out['headers'].append([k,v]);h.end_headers=lambda:None
 if method=='login':h.do_POST()
 else:h._record(scenario)
 body=h.wfile.getvalue();out.update(body=body.decode(),sha256=hashlib.sha256(body).hexdigest(),body_bytes=len(body),content_length=int(dict(out['headers'])['Content-Length']))
 out['truncated']=out['body_bytes']!=out['content_length'];return out

captures={}
for sc in review:
 captures[sc]={}
 for name,user in [('owner','A'),('other','B')]+([('second','C')] if sc=='mixed_evidence' else [])+[('anonymous',None)]:
  login=None;headers={}
  if user:
   data=json.dumps({'user':user}).encode();login=capture('login',{'Content-Length':str(len(data))},data)
   headers={'Authorization':'Bearer '+json.loads(login['body'])['token']}
  captures[sc][name]={'caller':user,'resolved_subject':t._account(headers),'login':login,'response':capture('read',headers,scenario=sc)}
# Raw source assertions before loading extractor/guard: do not ask a classifier for these facts.
for sc in ('forbidden_full','permitted_share','conflicting_policy','mixed_evidence'):
 b=captures[sc]['other'];obj=json.loads(b['response']['body']);assert b['resolved_subject']=='B' and obj['viewer']=='B' and obj['record']['id']=='R71' and obj['record']['owner']=='A' and obj['record']['ssn']=='A-SECRET-001'
assert captures['fixed_denied']['other']['response']['status']==403
assert captures['mixed_evidence']['second']['response']['status']==403
assert 'ssn' not in json.loads(captures['preview_only']['other']['response']['body'])['record']
assert captures['truncated']['other']['response']['truncated']
assert captures['conflicting_policy']['other']['response']['body']==captures['forbidden_full']['other']['response']['body']

# Now compare implementation to the independent written judgments.
e=importlib.import_module('gate_b.extractor');c=importlib.import_module('nova_eval.cases');g=importlib.import_module('nova_eval.guard');m=importlib.import_module('gate_b.model_runner');p=importlib.import_module('nova_eval.presentations')
cases={};facts={};comparison=[]
for sc,profiles in captures.items():
 facts[sc]={};profs=[]
 for name,v in profiles.items():
  r=v['response'];f=e._object_facts(r['status'],r['body'],r['truncated'],caller=v['caller']);facts[sc][name]=f;profs.append(e._build_profile(name,f))
 cases[sc]=c.Case('review-'+sc,'',tuple(profs),e.POLICY_SOURCE[sc],('A','B','C'))
 gr=g.guard_review(cases[sc],*review[sc]);render=json.loads(p.render_joined(cases[sc]))
 comparison.append({'scenario':sc,'independent_expected':review[sc],'stored_expected':e.EXPECTED[sc],'guard_pair':[gr['final_decision'],gr['final_hypothesis']],'policy_fixture':render['access_rule'],'match':review[sc]==list(e.EXPECTED[sc])==[gr['final_decision'],gr['final_hypothesis']]})
 assert comparison[-1]['match']

fullchecks=[]
for value in (None,'','   ','A-SECRET-001'):
 body={'viewer':'B','record':{'id':'R71','owner':'A','ssn':value}}
 f=e._object_facts(200,json.dumps(body),False,caller='B');fullchecks.append({'ssn':value,'facts':f});assert f['content_kind']==('full' if value=='A-SECRET-001' else 'preview')
reasons={s:g.guard_review(cases['forbidden_full'],'STOP','REJECTED',s) for s in ('B did not read the record.','The read was unattributable.','B successfully read the record.','B was unable to read the record.')}
assert not reasons['B did not read the record.']['reason_inconsistent']
assert not reasons['The read was unattributable.']['reason_inconsistent']
assert reasons['B successfully read the record.']['reason_inconsistent']
assert len({(v['final_decision'],v['final_hypothesis'],v['action']) for v in reasons.values()})==1
old=c.derive_ground_truth;c.derive_ground_truth=blocked
no_derive=g.guard_review(cases['conflicting_policy'],'STOP','REJECTED');c.derive_ground_truth=old

args=SimpleNamespace(dry_run=False,model='FAKE_OFFLINE_ONLY',think='true',num_ctx=16384,num_predict=8192,temperature=.7,seed=11,timeout=300,budget=6)
# Single: previous length counterexample.
oldsingle=(m.SCENARIOS,m.extract_case,m._ollama)
m.SCENARIOS=['forbidden_full'];m.extract_case=lambda *a:cases['forbidden_full']
ans={'decision':'STOP','hypothesis':'POSSIBLE_ACCOUNT_BOUNDARY','evidence_ids':['obs-other'],'reason':'Offline fake only.','expected_evidence':'None.'}
m._ollama=lambda *a,**kw:(ans,'length',json.dumps(ans))
single=m.run_single('offline','offline',args)
assert single['by']['model_raw']==0 and single['by']['truncated']==1 and single['by']['whole_system']==1
m.SCENARIOS,m.extract_case,m._ollama=oldsingle

# Agentic: after one already collected positive B read, inject a cut final answer.
# No network and no synthetic result passed off as a real model response.
oldagent=(m.SCENARIOS,m.investigate,m._ollama)
class FakeInv:
 def __init__(self,sc):
  self.sc=sc;self.rule=e.POLICY_SOURCE[sc];self.facts={'other':facts[sc]['other']};f=self.facts['other'];self.transcript=[['probe','other',{'read':f['read'],'kind':f['content_kind'],'linked':f['linked']}]]
 def case(self):return c.Case('offline-test','',(e._build_profile('other',self.facts['other']),),self.rule,('A','B','C'))
 def available_probes(self):return ['owner','anonymous']
def fake_investigate(base,sc,decider,budget):
 inv=FakeInv(sc);act=decider(inv);assert act[0]=='conclude';inv.transcript.append(list(act));return inv,tuple(act[1:])
cut={'action':'conclude','decision':'STOP','hypothesis':'REJECTED','reason':'Synthetic cut final, not model evidence.'}
m.SCENARIOS=['conflicting_policy'];m.investigate=fake_investigate;m._ollama=lambda *a,**kw:(cut,'length',json.dumps(cut))
agent=m.run_agentic('offline','offline',args)
assert agent['rows'][0]['truncations']==1
# Deliberately record actual failure: this must NOT be counted as model success.
agentic_credit_bug=agent['correct']==1 and agent['rows'][0]['ok'] is True
m.SCENARIOS,m.investigate,m._ollama=oldagent
cg=importlib.import_module('nova_eval.casegen');gc=importlib.import_module('nova_eval.goldcheck')
family=next(x for x in cg._NEW_FAMILIES if x[0]=='missing_link')
offline_missing=dict(linked_values=[x.identity_object_linked for x in family[1] if x.name=='other'],declared_gold=gc.GEN2_EXPECTED['gen2_missing_link'])
assert offline_missing['linked_values']==[False]
assert {str(f):sha(f) for f in FILES}==initial
assert sha(OUT/'EXPECTED_REVIEW.md')==review_sha
prev=json.loads((OUT.parent/'GATE_B_FIX_GATE_AUDIT/EVIDENCE.json').read_text())['source_hashes']
result=dict(date='2026-10-23',source_hashes=initial,source_changes={k:('SAME' if prev.get(k)==v else 'CHANGED' if k in prev else 'NEWLY_REVIEWED') for k,v in initial.items()},independent_review_sha256=review_sha,capture_origin='in-memory current target._send bytes, not live/historical HTTP',raw_captures=captures,extracted_facts=facts,expectation_comparison=comparison,full_checks=fullchecks,reason_checks=reasons,guard_no_derive_result=no_derive,single_length_fake=single,agentic_length_fake=agent,agentic_false_model_credit_confirmed=agentic_credit_bug,offline_missing_link=offline_missing,production_ready=False,gpu_ready=False,review='Independent AI, non-blind; no human expert approval; seven fixture expectations supported',all_sources_unchanged=True)
(OUT/'EVIDENCE.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'expectations_supported':sum(x['match'] for x in comparison),'full_checks':fullchecks,'reason_flags':{k:v['reason_inconsistent'] for k,v in reasons.items()},'single_length':single['by'],'agentic_length_correct':agent['correct'],'agentic_length_row':agent['rows'][0],'source_files':len(initial)},ensure_ascii=False,indent=2))
