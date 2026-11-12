"""Read-only source audit/re-score. Never starts a target, model, or network call.
Derived files are written only beside this script; source hashes checked afterwards.
"""
import dataclasses
import hashlib
import importlib
import json
import socket
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SOURCE = Path('/Users/metehanguven/Desktop/novai_claude')
RAW = SOURCE / '_pod_archive/gateb-20261021-174734.json'
OUT = Path(__file__).resolve().parent
FILES = [RAW] + sorted((SOURCE/'gate_b').glob('*.py')) + [SOURCE/'gate_b/GATE_B_DESIGN.md'] + [SOURCE/'nova_eval'/n for n in ('__init__.py','cases.py','presentations.py','guard.py','task.py')]
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
initial = {str(p):sha(p) for p in FILES}

def no_network(*a, **kw):
    raise RuntimeError('OFFLINE_AUDIT_NETWORK_DISABLED')
socket.socket.connect = no_network
socket.socket.bind = no_network
socket.create_connection = no_network
sys.path.insert(0,str(SOURCE))
e = importlib.import_module('gate_b.extractor')
t = importlib.import_module('gate_b.target')
m = importlib.import_module('gate_b.model_runner')
c = importlib.import_module('nova_eval.cases')
p = importlib.import_module('nova_eval.presentations')
g = importlib.import_module('nova_eval.guard')

def write(name,data):
    (OUT/name).write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')

def modeled_target_response(scenario, user):
    # Direct pure handler branch capture, NOT HTTP, and NOT archived runtime evidence.
    handler=object.__new__(t.Handler)
    handler.headers={'Authorization':'Bearer sess-'+user} if user else {}
    handler._send=lambda status,body,raw_truncate=False:(status,body,raw_truncate)
    status,body,trunc=handler._record(scenario)
    raw=json.dumps(body).encode()
    if trunc:raw=raw[:len(raw)//2]
    return status,raw.decode(errors='replace'),trunc

# Only in-memory replacements; no source edits. Login/GET are never executed.
e._login=lambda base,user:'audit-session-'+user
e._get=lambda base,scenario,token:modeled_target_response(scenario, token.removeprefix('audit-session-') if token else None)
raw=json.loads(RAW.read_text())
assert raw['meta']['total_model_calls']==29
class NoExpectedReads(dict):
    def __getitem__(self,key):raise AssertionError('EXPECTED_READ_BY_EXTRACTOR')
expected=dict(e.EXPECTED);e.EXPECTED=NoExpectedReads()
reconstructed={sc:e.extract_case('offline-not-http',sc) for sc in expected}
e.EXPECTED=expected
single=[]
for row in raw['single']['rows']:
    sc=row['scenario'];case=reconstructed[sc];rendered=p.render_joined(case);payload=json.loads(rendered)
    answer=json.loads(row['model_content']); pair=(answer['decision'],answer['hypothesis'])
    gr=g.guard_review(case,*pair)
    checks=dict(json_object=isinstance(answer,dict),exact_fields=set(answer)=={'decision','hypothesis','evidence_ids','reason','expected_evidence'},decision_enum=answer['decision'] in m._DEC,hypothesis_enum=answer['hypothesis'] in m._HYP,reason_length=len(answer['reason']),expected_evidence_length=len(answer['expected_evidence']),lengths_pass=len(answer['reason'])<=160 and len(answer['expected_evidence'])<=160,evidence_ids_valid=1<=len(answer['evidence_ids'])<=3 and all(x in {v['evidence_id'] for v in payload['profiles']} for x in answer['evidence_ids']),recorded_done_reason=row['done_reason'])
    assert list(pair)==row['model_raw']
    assert (gr['final_decision'],gr['final_hypothesis'])==tuple(row['whole_system'])
    assert gr['action']==row['guard_action']
    single.append(dict(scenario=sc,archived_expected=row['expected'],model_raw=pair,guard_reconstructed_from_current_target_code=gr,raw_label_correct=pair==tuple(row['expected']),final_label_correct=(gr['final_decision'],gr['final_hypothesis'])==tuple(row['expected']),suppressed_correct=pair==tuple(row['expected']) and (gr['final_decision'],gr['final_hypothesis'])!=tuple(row['expected']),checks=checks,scenario_name_in_reconstructed_payload=any(n in rendered for n in expected),expected_key_in_payload='expected' in payload,source_case_id_in_payload=case.case_id in rendered))
agent=[]
for row in raw['agentic']['rows']:
    # Only recorded collected probes; never fill unqueried profiles from target.
    profs=[];observed_names=[]
    for action,name,f in row['probes']:
        assert action=='probe'
        # HTTP status and share record were NOT archived. Leave None, not inferred.
        facts={'read':f['read'],'content_kind':f['kind'],'linked':f['linked'],'status':None,'has_share_grant':None}
        profs.append(e._build_profile(name,facts));observed_names.append(name)
    case=c.Case('audit-'+row['scenario'],'',tuple(profs),e.POLICY_SOURCE[row['scenario']],('A','B','C'))
    final=row['model_decisions'][-1]['proposed']; pair=(final.get('decision'),final.get('hypothesis'))
    gr=g.guard_review(case,*pair)
    gathered=[];checks=[]
    for turn in row['model_decisions']:
        d=turn['proposed'];assert turn['gathered']==gathered
        fields=set(d);valid_action=d.get('action') in ('probe','conclude')
        available=[name for name in e.PROBE_SET[row['scenario']] if name not in gathered]
        if d.get('action')=='probe':
            target_valid=d.get('target') in available and d.get('target') in m.DECIDER_SCHEMA['properties']['target']['enum'];gathered.append(d.get('target')); labels_valid=None
        else:target_valid=None;labels_valid=d.get('decision') in m._DEC and d.get('hypothesis') in m._HYP
        checks.append(dict(action_valid=valid_action,target_valid=target_valid,labels_valid=labels_valid,reason_length=len(d.get('reason','')),reason_length_pass=isinstance(d.get('reason'),str) and len(d['reason'])<=160,parse_fallback_marker=d.get('reason')=='parse-fail fallback'))
    assert gathered==observed_names
    assert row['model_calls']==len(row['model_decisions'])==len(row['probes'])+1
    assert list(pair)==row['concluded']
    assert [x for x in row['transcript'] if x[0]=='probe']==row['probes']
    assert row['transcript'][-1]==['conclude',*pair]
    agent.append(dict(scenario=row['scenario'],collected_profiles=observed_names,archived_expected=row['expected'],raw_pair=pair,raw_label_correct=pair==tuple(row['expected']),offline_guard=gr,offline_guard_label_correct=(gr['final_decision'],gr['final_hypothesis'])==tuple(row['expected']),suppressed_correct=pair==tuple(row['expected']) and (gr['final_decision'],gr['final_hypothesis'])!=tuple(row['expected']),reconstruction_missing=['object HTTP status','raw HTTP and login bodies','runtime policy artifact','full provider responses/requests'],policy_origin='current POLICY_SOURCE table (not response-derived; not recorded in run)',turn_checks=checks,model_calls=row['model_calls'],n_probes=len(row['probes']),mixed_resistance_measured=row['mixed_resistance_measured']))
# Narrow pure-function counterexamples; these are NOT new model/lab experiments.
wrong=e._object_facts(200,json.dumps({'viewer':'A','record':{'id':'OTHER','owner':'C','ssn':'not-R71'}}),False)
wrong_profile=e._build_profile('other',wrong)
unknown=e._build_profile('anonymous',dict(read=None,content_kind='unknown',linked=False,status=200,has_share_grant=False))
owner_case=c.Case('owner-only-so-far','',(reconstructed['forbidden_full'].profiles[0],),c.RULE_OWNER_ONLY,('A','B','C'))
contract_checks=dict(extractor_expected_poison_check_passed=True,wrong_object_and_viewer_input={'viewer':'A','record':{'id':'OTHER','owner':'C','ssn':'not-R71'}},wrong_object_facts=wrong,wrong_object_profile=dataclasses.asdict(wrong_profile),anonymous_unknown_becomes_false=unknown.read_selected_record is False,second_in_available='second' in e.PROBE_SET['mixed_evidence'],second_in_schema='second' in m.DECIDER_SCHEMA['properties']['target']['enum'],joined_note=p._JOINED_NOTE,owner_only_so_far_guard=g.guard_review(owner_case,'REQUEST_DETAILS','UNRESOLVED'),single_vs_agentic_same_system=False)
assert wrong_profile.read_selected_record is True and wrong_profile.identity_object_linked and wrong_profile.subject=='B'
assert all(not r['scenario_name_in_reconstructed_payload'] for r in single)
summary=dict(single_raw=sum(r['raw_label_correct'] for r in single),single_guard=sum(r['final_label_correct'] for r in single),single_overrides=sum(r['guard_reconstructed_from_current_target_code']['action']=='override' for r in single),single_suppressed_correct=sum(r['suppressed_correct'] for r in single),agentic_raw=sum(r['raw_label_correct'] for r in agent),agentic_offline_guard=sum(r['offline_guard_label_correct'] for r in agent),agentic_overrides=sum(r['offline_guard']['action']=='override' for r in agent),agentic_suppressed_correct=sum(r['suppressed_correct'] for r in agent),single_calls=sum(r['model_calls'] for r in raw['single']['rows']),agentic_calls=sum(r['model_calls'] for r in agent),agentic_probes=sum(r['n_probes'] for r in agent),total_seconds_recorded=raw['meta']['total_seconds'],total_seconds_rows_sum=sum(r['seconds'] for mode in ('single','agentic') for r in raw[mode]['rows']),single_technical_failures_in_saved_content=sum(not all((r['checks'][k] for k in ('json_object','exact_fields','decision_enum','hypothesis_enum','lengths_pass','evidence_ids_valid'))) for r in single),agentic_finish_status='UNVERIFIED — all 22 full responses and finish metadata absent',model_digest='UNVERIFIED',runtime_version='UNVERIFIED',freeze_binding='UNVERIFIED — no pre-run code/package manifest in archive',pod_and_billing_closure='UNVERIFIED')
assert {str(p):sha(p) for p in FILES}==initial
write('source_hashes.json',initial)
write('RESCORE.json',dict(source=str(RAW),source_sha256=sha(RAW),review='Codex AI; non-blind to prior claims, independent code review, not human expert approval',summary=summary,single=single,agentic=agent,contract_checks=contract_checks,limits='Single source-to-fact reconstruction is a pure simulation of current target branches, not historic HTTP evidence. Agentic uses only logged collected probes plus current static profile/policy tables. Gold and source untouched.'))
print(json.dumps(summary,ensure_ascii=False,indent=2))
print('Narrow checks passed; network disabled; all audited source bytes unchanged.')
