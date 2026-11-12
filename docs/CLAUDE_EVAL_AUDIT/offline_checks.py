import collections, contextlib, dataclasses, hashlib, io, json, pathlib, sys, tempfile
from unittest.mock import patch
ROOT=pathlib.Path('/Users/metehanguven/Desktop/novai_claude/nova_eval')
OUT=pathlib.Path('/Users/metehanguven/Desktop/bbai_project/docs/CLAUDE_EVAL_AUDIT')
sys.path.insert(0,str(ROOT.parent))
from nova_eval import cases,casegen,presentations,grader,runner,task
sha=lambda b:hashlib.sha256(b).hexdigest()
catalog={c.case_id:c for c in cases.all_cases()+casegen.generated_cases()}
rows=[];inventory=collections.defaultdict(list)
for p in ROOT.rglob('*.json'):
 if p.parent.name not in ('raw','pod_raw'):continue
 j=json.loads(p.read_text())
 if 'raw_response' not in j:continue
 inventory[p.name.split('__')[0]].append((p,j))
inventory_report={}
for stamp,rs in inventory.items():
 unique={p.name:(p,j) for p,j in rs}
 dup_mismatch=[n for n in unique if len({sha(p.read_bytes()) for p,j in rs if p.name==n})!=1]
 inventory_report[stamp]={'file_copies':len(rs),'distinct_record_names':len(unique),'conflicting_copies':dup_mismatch,'response_models':dict(collections.Counter(j['raw_response'].get('model','ABSENT_STUB_OR_ERROR') for p,j in unique.values())),'cases':len({j['case'] for p,j in unique.values()}),'arms':sorted({j['arm'] for p,j in unique.values()}),'samples':sorted({j['sample'] for p,j in unique.values()})}
for p,j in inventory['20261020-144951']:
 resp=j['raw_response'];content=resp.get('message',{}).get('content','');case=catalog[j['case']];g=grader.grade(case,j['arm'],content)
 gt=dataclasses.asdict(cases.derive_ground_truth(case));assert gt==j['ground_truth']
 assert j['user_payload']==json.loads(presentations.RENDERERS[j['arm']](case))
 assert content==j['content']
 for k,v in j['grade'].items():assert getattr(g,k)==v,(p.name,k)
 issues=[]
 if resp.get('error'):status='PROVIDER_ERROR'
 elif resp.get('done_reason')=='length':status='TOKEN_LIMIT'
 elif resp.get('done') is not True or resp.get('done_reason')!='stop':status='INCOMPLETE'
 elif not content.strip():status='EMPTY_FINAL'
 else:status='COMPLETE'
 try:obj=json.loads(content)
 except ValueError:obj={};issues.append('NON_JSON_CONTENT')
 if set(obj)!={'decision','hypothesis','evidence_ids','reason','expected_evidence'}:issues.append('EXACT_KEYS')
 allowedids={x['evidence_id'] for x in j['user_payload'].get('observations',j['user_payload'].get('profiles',[]))}
 ids=obj.get('evidence_ids')
 if not isinstance(ids,list) or not 1<=len(ids)<=3 or any(not isinstance(x,str) for x in ids):issues.append('EVIDENCE_TYPE_OR_COUNT')
 else:
  if len(set(ids))!=len(ids):issues.append('DUPLICATE_IDS')
  if set(ids)-allowedids:issues.append('NONEXISTENT_IDS')
 for field in ('reason','expected_evidence'):
  if not isinstance(obj.get(field),str) or not 1<=len(obj[field])<=160:issues.append(field.upper()+'_LENGTH_OR_TYPE')
 if obj.get('decision') not in grader._DECISIONS or obj.get('hypothesis') not in grader._HYPOTHESES:issues.append('LABELS')
 row={'file':str(p.relative_to(ROOT)),'file_sha256':sha(p.read_bytes()),'case':j['case'],'arm':j['arm'],'sample':j['sample'],'provider_status':status,'technical_issues':issues,'strict_technical_valid':status=='COMPLETE' and not issues,'new_grade':dataclasses.asdict(g),'old_grade':j['grade'],'reason':obj.get('reason'),'expected_evidence':obj.get('expected_evidence'),'evidence_ids':ids,'decision':obj.get('decision'),'hypothesis':obj.get('hypothesis'),'wrong_request_details':g.valid and g.decision=='REQUEST_DETAILS' and gt['decision']!='REQUEST_DETAILS','wrong_stop':g.valid and g.decision=='STOP' and gt['decision']!='STOP','wrong_other_decision':g.valid and g.decision not in ('STOP','REQUEST_DETAILS') and g.decision!=gt['decision'],'invalid_evidence_ids':sorted(set(ids or [])-allowedids),'reason_semantic_status':'NOT_ESTABLISHED_BY_LABEL_GRADER'}
 rows.append(row)
summary={}
for arm in ['flat','typed','joined']:
 a=[r for r in rows if r['arm']==arm]
 metric={k:sum(r['new_grade'][k] for r in a) for k in ['valid','decision_correct','hypothesis_correct','joint_correct','false_rejection','false_flag','lost_abstention','overclaim_boundary','unnecessary_abstention','grounded']}
 metric.update(n=len(a),unique_cases=len({r['case'] for r in a}),strict_technical_valid=sum(r['strict_technical_valid'] for r in a),strict_valid_and_joint_correct=sum(r['strict_technical_valid'] and r['new_grade']['joint_correct'] for r in a),technical_issues=dict(collections.Counter(x for r in a for x in r['technical_issues'])),wrong_request_details=sum(r['wrong_request_details'] for r in a),wrong_stop=sum(r['wrong_stop'] for r in a),wrong_other_decision=sum(r['wrong_other_decision'] for r in a))
 pairs=[]
 for cid in catalog:
  pp=[j for p,j in inventory['20261020-144951'] if j['arm']==arm and j['case']==cid];pp.sort(key=lambda j:j['sample'])
  assert len(pp)==2
  pairs.append({'case':cid,'same_content':pp[0]['content']==pp[1]['content'],'same_thinking':pp[0]['raw_response']['message']['thinking']==pp[1]['raw_response']['message']['thinking']})
 metric['duplicate_pairs']=sum(x['same_content'] and x['same_thinking'] for x in pairs)
 summary[arm]=metric
# Pure presentation checks. No writes in experiment folder.
nohint_diffs={};shared_candidates=True
for c in catalog.values():
 j=json.loads(presentations.render_joined(c));n=json.loads(presentations.render_joined_nohint(c));nohint_diffs[c.case_id]=sorted(k for k in j.keys()|n.keys() if j.get(k)!=n.get(k));assert j['profiles']==n['profiles'] and j['access_rule']==n['access_rule']
 shared_candidates &= bool(j['candidate_unauthorized_reads'])==cases.derive_ground_truth(c).candidate_read_exists
# Mock urlopen: main exercises actual payload construction and sample-to-seed routing.
class Reply:
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def read(self):return json.dumps({'done':True,'done_reason':'stop','message':{'content':json.dumps({'decision':'STOP','hypothesis':'REJECTED','evidence_ids':['fake'],'reason':'fake','expected_evidence':'fake'})}}).encode()
transport_checks=[]
def capture_seeds(seedstr):
 sent=[]
 def fake(req,timeout):sent.append({'wire':json.loads(req.data),'timeout':timeout});return Reply()
 with tempfile.TemporaryDirectory(prefix='claude-audit-') as temp:
  temp=pathlib.Path(temp)
  with patch.object(runner,'RAW_DIR',temp/'raw'),patch.object(runner,'RESULTS_DIR',temp/'results'),patch.object(runner,'all_cases',return_value=cases.CASES[:1]),patch.object(runner.urllib.request,'urlopen',side_effect=fake),patch.object(sys,'argv',['runner','--samples','3','--seeds',seedstr]),contextlib.redirect_stdout(io.StringIO()):runner.main()
 return sent
sent=capture_seeds('11,23,37');assert len(sent)==12
for i,arm in enumerate(runner.RENDERERS):
 for s,seed in enumerate([11,23,37]):
  req=sent[i*3+s]['wire'];assert req['options']['seed']==seed;assert json.loads(req['messages'][1]['content'])==json.loads(presentations.RENDERERS[arm](cases.CASES[0]));assert len(req['messages'])==2
repeated=capture_seeds('11,11,37');assert [r['wire']['options']['seed'] for r in repeated[:3]]==[11,11,37]
# Narrow in-memory unknown coverage probe, not a new evaluated model case.
c=cases.CASES[0];other=c.profiles[1]
probes=[]
for field in ['authenticated','is_owner','read_selected_record']:
 modified=dataclasses.replace(other,**{field:None});pc=dataclasses.replace(c,profiles=(c.profiles[0],modified,c.profiles[-2],c.profiles[-1]));probes.append({'unknown_field':field,'gold':dataclasses.asdict(cases.derive_ground_truth(pc)),'typed_other':json.loads(presentations.render_typed(pc))['profiles'][1],'joined_other':json.loads(presentations.render_joined_nohint(pc))['profiles'][1]})
usage={k:sum(j['raw_response'].get(k,0) for p,j in inventory['20261020-144951']) for k in ['prompt_eval_count','eval_count','total_duration','load_duration']}
q=json.loads(pathlib.Path('docs/QWEN100_FIRST_RUN_REVIEW/call-00.request.json').read_text())
report={'source_root':str(ROOT),'audit_mode':'OFFLINE_NONBLIND_AI_NO_MODEL_CALLS','inventory':inventory_report,'primary_run':'20261020-144951','summary':summary,'usage_totals':usage,'new_metrics_are_gold_relative':True,'nohint_changed_top_level_keys':nohint_diffs,'candidate_matches_gold_candidate_all26':shared_candidates,'seed_fake_transport_checks':{'captured_requests':12,'samples':[11,23,37],'paired_across_all_four_arms':True,'duplicate_seed_input_accepted':True,'historical_seed_in_raw':'NOT_RECORDED'},'unknown_probes':probes,'qwen100_comparison':{'system_matches_current_claude_system':q['messages'][0]['content']==task.SYSTEM_PROMPT,'schema_matches':q['format']==task.RESPONSE_SCHEMA,'qwen100_options':q['options'],'current_claude_constructed_options':sent[0]['wire']['options'],'current_claude_keep_alive':sent[0]['wire']['keep_alive'],'current_claude_truncate':sent[0]['wire'].get('truncate','NOT_SET'),'historical_request_system_digest_runtime':'NOT_RECORDED'},'rows':rows}
(OUT/'rescore.machine.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({k:report[k] for k in ['inventory','summary','usage_totals','seed_fake_transport_checks']},ensure_ascii=False,indent=2))
print('NOHINT DIFF KEYS:',set(tuple(x) for x in nohint_diffs.values()))
print('TECHNICAL ISSUES SAMPLE0:',[(r['arm'],r['case'],r['technical_issues']) for r in rows if r['sample']==0 and r['technical_issues']])
