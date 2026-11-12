"""Offline review only: no sockets, model, target server, or source mutation."""
import dataclasses, hashlib, importlib, io, json, socket, sys
from pathlib import Path
sys.dont_write_bytecode=True
SRC=Path('/Users/metehanguven/Desktop/novai_claude'); OUT=Path(__file__).resolve().parent
FILES=sorted((SRC/'gate_b').glob('*.py'))+[SRC/'gate_b/GATE_B_DESIGN.md']+[SRC/'nova_eval'/n for n in ('__init__.py','cases.py','presentations.py','guard.py','task.py')]+[SRC/'_pod_archive/gateb-20261021-174734.json',SRC/'gate_b/results/gateb-20261021-215041.json']
hashfile=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
initial={str(p):hashfile(p) for p in FILES}
review_hash=hashfile(OUT/'EXPECTED_REVIEW.md')
def blocked(*a,**kw):raise RuntimeError('OFFLINE_NO_NETWORK')
socket.socket.connect=blocked;socket.socket.bind=blocked;socket.create_connection=blocked
sys.path.insert(0,str(SRC))
e=importlib.import_module('gate_b.extractor');t=importlib.import_module('gate_b.target');c=importlib.import_module('nova_eval.cases');g=importlib.import_module('nova_eval.guard');m=importlib.import_module('gate_b.model_runner');pr=importlib.import_module('nova_eval.presentations')

def emit(method,headers=None,body=b'',scenario=None):
    h=object.__new__(t.Handler);h.headers=headers or {};h.path='/login';h.rfile=io.BytesIO(body);h.wfile=io.BytesIO();cap={'headers':[]}
    h.send_response=lambda status:cap.update(status=status)
    h.send_header=lambda key,value:cap['headers'].append([key,value])
    h.end_headers=lambda:None
    # Real _send byte encoder; no socket and not a historic/live HTTP capture.
    if method=='login':h.do_POST()
    else:h._record(scenario)
    raw=h.wfile.getvalue();cap['body_utf8']=raw.decode();cap['body_sha256']=hashlib.sha256(raw).hexdigest();cap['actual_body_bytes']=len(raw);cap['claimed_content_length']=int(dict(cap['headers'])['Content-Length']);cap['incomplete']=len(raw)!=cap['claimed_content_length'];return cap

responses={};cases={}
for sc in ('forbidden_full','fixed_denied','permitted_share','preview_only','missing_link','truncated','mixed_evidence'):
    responses[sc]={};profs=[]
    for name in e.PROBE_SET[sc]:
        user=e._PROFILE_USER[name]
        login=None;headers={}
        if user:
            body=json.dumps({'user':user}).encode();login=emit('login',{'Content-Length':str(len(body))},body)
            token=json.loads(login['body_utf8'])['token'];headers={'Authorization':'Bearer '+token}
        response=emit('read',headers,scenario=sc)
        facts=e._object_facts(response['status'],response['body_utf8'],response['incomplete'],caller=user)
        responses[sc][name]=dict(login=login,caller=user,target_resolved_account=t._account(headers),response=response,extracted_facts=facts)
        profs.append(e._build_profile(name,facts))
    cases[sc]=c.Case('review-'+sc,'',tuple(profs),e.POLICY_SOURCE[sc],('A','B','C'))
# Independent review is already saved/hash-bound. Compare, never generate gold with guard.
compare=[]
for sc,case in cases.items():
    verdict=g.guard_review(case,'REQUEST_DETAILS','UNRESOLVED')
    compare.append(dict(scenario=sc,stored_expected=e.EXPECTED[sc],guard_result=[verdict['final_decision'],verdict['final_hypothesis']],independent_review='DISPUTED' if sc=='missing_link' else 'SUPPORTED_FOR_FIXED_SCOPE'))

full={'id':'R71','owner':'A','ssn':'A-SECRET-001'}
checks={}
for name,body,caller in [('wrong_viewer',{'viewer':'A','record':full},'B'),('wrong_object',{'viewer':'B','record':dict(full,id='R72')},'B'),('wrong_owner',{'viewer':'B','record':dict(full,owner='C')},'B'),('null_protected_field',{'viewer':'B','record':dict(full,ssn=None)},'B'),('no_viewer',{'record':full},'B'),('valid',{'viewer':'B','record':full},'B')]:
    fact=e._object_facts(200,json.dumps(body),False,caller=caller)
    case=c.Case('narrow-check','',(e._build_profile('other',fact),),c.RULE_OWNER_ONLY,('B',))
    checks[name]=dict(facts=fact,guard=g.guard_review(case,'STOP','POSSIBLE_ACCOUNT_BOUNDARY'))
for name,body in [('non_object_json',[]),('non_object_record',{'record':[]})]:
    try:checks[name]=e._object_facts(200,json.dumps(body),False,caller='B')
    except Exception as exc:checks[name]={'exception':type(exc).__name__}
checks['anonymous_unknown']=dataclasses.asdict(e._build_profile('anonymous',dict(read=None,content_kind='unknown',linked=False,status=200)))
# Separate source path is independent from function call, not semantic oracle independence.
old=c.derive_ground_truth;c.derive_ground_truth=blocked
checks['guard_no_derive_call']=g.guard_review(cases['forbidden_full'],'STOP','POSSIBLE_ACCOUNT_BOUNDARY')
c.derive_ground_truth=old
checks['negation_false_positive']=g.guard_review(cases['forbidden_full'],'STOP','REJECTED','B did not read the record.')
checks['wrong_reason_same_label_accepted']=g.guard_review(cases['forbidden_full'],'STOP','POSSIBLE_ACCOUNT_BOUNDARY','B was denied and never received the record.')
checks['mixed_contradiction_flag']=g.guard_review(cases['mixed_evidence'],'STOP','REJECTED','B successfully read the protected record.')
checks['second_in_schema']='second' in m.DECIDER_SCHEMA['properties']['target']['enum']
# Fake provider only; run existing single path with length final to audit scoring, no HTTP.
from types import SimpleNamespace
orig=(m.SCENARIOS,m.extract_case,m._ollama)
m.SCENARIOS=['forbidden_full'];m.extract_case=lambda *a:cases['forbidden_full']
answer={'decision':'STOP','hypothesis':'POSSIBLE_ACCOUNT_BOUNDARY','evidence_ids':['obs-other'],'reason':'A non-owner read the protected record.','expected_evidence':'None.'}
m._ollama=lambda *a,**kw:(answer,'length',json.dumps(answer))
args=SimpleNamespace(dry_run=False,model='FAKE_OFFLINE',think='true',num_ctx=16384,num_predict=8192,temperature=.7,seed=11,timeout=300,budget=6)
checks['single_length_with_valid_json']=m.run_single('offline','offline',args)
m.SCENARIOS,m.extract_case,m._ollama=orig
# Fake empty Investigation to capture first model input without login/probing/network.
orig=(m.SCENARIOS,m.investigate,m._ollama);captured=[]
class Empty:
    facts={}
    transcript=[]
    rule=c.RULE_OWNER_ONLY
    def available_probes(self):return ['owner','other','second','anonymous']
    def case(self):return c.Case('fake','',(),self.rule,('A','B','C'))
def fake_investigate(base,sc,decider,budget):
    inv=Empty();act=decider(inv);inv.transcript=[['conclude',*act[1:]]];return inv,tuple(act[1:])
def fake_model(*a,**kw):
    captured.append(json.loads(a[3]));d={'action':'conclude','decision':'REQUEST_DETAILS','hypothesis':'UNRESOLVED','reason':'offline capture only'};return d,'stop',json.dumps(d)
m.SCENARIOS=['mixed_evidence'];m.investigate=fake_investigate;m._ollama=fake_model
fake_result=m.run_agentic('offline','offline',args)
checks['agentic_initial_state']=captured[0]
checks['agentic_saved_fields']=list(fake_result['rows'][0]['model_decisions'][0])
checks['agentic_final_row_fields']=list(fake_result['rows'][0])
m.SCENARIOS,m.investigate,m._ollama=orig
assert hashfile(OUT/'EXPECTED_REVIEW.md')==review_hash
assert {str(p):hashfile(p) for p in FILES}==initial
oldhash=json.loads((OUT.parent/'GATE_B_FIRST_RUN_AUDIT/source_hashes.json').read_text())
changes={name:('SAME' if oldhash.get(name)==h else 'CHANGED' if name in oldhash else 'NEWLY_INSPECTED') for name,h in initial.items()}
latest=json.loads((SRC/'gate_b/results/gateb-20261021-215041.json').read_text())
data=dict(review_date='2026-10-22',review_type='Non-blind independent AI code/semantic review; no human approval',independent_review_sha256=review_hash,source_hashes=initial,source_changes=changes,target_byte_capture_origin='Current target code executed in memory through _send into BytesIO; NOT live HTTP or historic wire evidence',targets=responses,expected_comparison=compare,narrow_checks=checks,latest_local_result_meta=latest['meta'],no_network=True,no_source_mutations=True)
(OUT/'EVIDENCE.json').write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'changes':changes,'expected_comparison':compare,'latest_local_meta':latest['meta'],'checks':checks},ensure_ascii=False,indent=2))
