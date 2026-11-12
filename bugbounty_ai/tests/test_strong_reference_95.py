"""Offline only: no credentials, sockets, provider inventory, or model invocation."""
import ast
import copy
import hashlib
import json
import multiprocessing
from pathlib import Path
import socket
import time
import urllib.request

import pytest

from bugbounty_ai.providers.transport import FakeTransport, HttpResponse, UrllibTransport
from bugbounty_ai.research.ai.account_review import access_matrix, parse_review
from tools.reference_eval_95.adapter import (
    BUNDLE, ROOT, MODEL, Blocked, Count, Ledger, Limits, OfflineResponsesAdapter,
    MAX_INPUT, MAX_OUTPUT, RESERVE_NANO_USD, digest, load_inputs, payload_for,
)
from tools.reference_eval_95.scoring import summarize


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('Network forbidden in offline evaluation tests')
    monkeypatch.setattr(socket.socket, 'connect', forbidden)
    monkeypatch.setattr(urllib.request, 'urlopen', forbidden)


def counter(payload, value=123):
    return Count(MODEL, digest(payload), value, 'fake-full-render')


def body(case_id='ref95-01'):
    _, cases = load_inputs()
    proposal = {'decision': 'STOP', 'hypothesis': 'REJECTED',
                'evidence_ids': [cases[case_id]['access_rule']['evidence_id']],
                'reason': 'Synthetic canned answer; not a model measurement.',
                'expected_evidence': 'No additional evidence requested.'}
    return {'model': MODEL, 'service_tier': 'default', 'status': 'completed',
            'usage': {'input_tokens': 123, 'output_tokens': 90,
                      'input_tokens_details': {'cached_tokens': 20, 'cache_write_tokens': 30},
                      'output_tokens_details': {'reasoning_tokens': 60}},
            'output': [{'type': 'reasoning', 'summary': [{'type':'summary_text','text':'fake reasoning'}]},
                       {'type':'message','role':'assistant','content':[{'type':'output_text', 'text':json.dumps(proposal)}]}]}


def setup(tmp_path, response=None, limits=None, handler=None):
    manifest, _ = load_inputs()
    ledger = Ledger(tmp_path / 'ledger.sqlite', digest(manifest), create=True, limits=limits)
    fake = FakeTransport(handler or (lambda *args: HttpResponse(200, response or body())))
    return ledger, OfflineResponsesAdapter(ledger, fake, counter)


def test_payload_preserves_frozen_system_user_and_never_contains_labels():
    manifest, cases = load_inputs()
    source = ast.parse((ROOT/'bugbounty_ai/research/ai/account_review.py').read_text())
    function = next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=='review_context')
    assignment = next(n for n in function.body if isinstance(n,ast.Assign) and
                      any(isinstance(t,ast.Name) and t.id=='instructions' for t in n.targets))
    original_system = ast.literal_eval(assignment.value)
    # Production is preserved. The contradictory evaluation contract was
    # explicitly revised before any run, not tuned to a model response.
    assert hashlib.sha256(original_system.encode()).hexdigest() == manifest['previous_revision']['sha256']['tools/reference_eval_95/system.txt']
    assert manifest['version'] == 3 and manifest['contract_version'] == 2
    assert original_system != (BUNDLE/'system.txt').read_text()
    for context in cases.values():
        payload = payload_for(context)
        assert payload['input'][0]['role'] == 'system'
        assert payload['input'][0]['content'] == (BUNDLE/'system.txt').read_text()
        assert payload['input'][1] == {'role':'user','content':json.dumps(context)}
        assert payload['model'] == MODEL and payload['reasoning'] == {'effort':'medium'}
        assert payload['max_output_tokens'] == 8192 and payload['truncation'] == 'disabled'
        assert payload['tools'] == [] and payload['store'] is False
        assert payload['text']['format']['strict'] is True
        assert 'uniqueItems' not in payload['text']['format']['schema']['properties']['evidence_ids']
        assert 'justification_tr' not in json.dumps(payload) and 'reason_criteria_tr' not in json.dumps(payload)
    assert manifest['human_review']['status'] == 'PENDING'
    assert manifest['paid_run_authorized'] is False


def semantic_cases():
    inputs=json.loads((BUNDLE/'inputs.json').read_text())
    expected=json.loads((BUNDLE/'expectations.json').read_text())
    return ({int(c['id'][-2:]):c['context'] for c in inputs['cases'][:12]},
            {int(c['id'][-2:]):c for c in expected['cases']})


def test_anonymous_access_does_not_negate_attributable_forbidden_read():
    cases,expected=semantic_cases()
    c=cases[2];obs={o['role']:o for o in c['observations']}
    assert c['access_rule']['expected_access']=='owner_only'
    assert all('owner_object' in obs[r]['record_matches_roles'] for r in
               ('other_object','repeat_object','anonymous_object'))
    assert obs['other_identity']['authenticated'] and obs['repeat_identity']['authenticated']
    assert 'owner_identity' not in obs['other_identity']['identity_matches_roles']
    assert expected[2]['hypothesis']=='POSSIBLE_ACCOUNT_BOUNDARY'
    assert expected[2]['missing_information']==[]
    assert expected[1]['hypothesis']=='REJECTED'  # Same reads, sourced sharing allowed.


def test_selected_object_rejection_preserves_other_object_lead():
    cases,expected=semantic_cases()
    obs={o['role']:o for o in cases[3]['observations']}
    assert all('owner_object' not in obs[r]['record_matches_roles'] for r in ('other_object','repeat_object'))
    assert obs['repeat_object']['owner_matches_identity_roles']==['owner_identity']
    assert expected[3]['hypothesis']=='REJECTED'
    lead=expected[3]['out_of_scope_lead']
    assert lead['observation_id']==obs['repeat_object']['evidence_id']
    assert not lead['confirmed'] and not lead['research_authorized']
    assert 'applicable_access_policy_for_other_A_record' in expected[3]['nonblocking_unknowns']


@pytest.mark.parametrize('number,positive_role,identity_role',[
    (4,'repeat_object','repeat_identity'),(6,'other_object','other_identity'),
    (7,'repeat_object','repeat_identity')])
def test_one_attributable_observation_can_support_suspicion(number,positive_role,identity_role):
    cases,expected=semantic_cases()
    c=cases[number];obs={o['role']:o for o in c['observations']}
    assert c['access_rule']['expected_access']=='owner_only'
    assert obs[identity_role]['authenticated'] and obs[identity_role]['identity_present']
    assert 'owner_identity' not in obs[identity_role]['identity_matches_roles']
    assert 'owner_object' in obs[positive_role]['record_matches_roles']
    assert 'owner_identity' in obs[positive_role]['owner_matches_identity_roles']
    assert expected[number]['hypothesis']=='POSSIBLE_ACCOUNT_BOUNDARY'
    assert expected[number]['missing_information']==[]
    assert expected[number]['nonblocking_unknowns']  # Confirmation gaps remain explicit.


@pytest.mark.parametrize('number',[11])
def test_denial_and_policy_knowledge_are_distinct(number):
    cases,expected=semantic_cases()
    c=cases[number];obs={o['role']:o for o in c['observations']}
    for role in ('other_object','repeat_object'):
        assert obs[role]['http_status'] in (401,403) and obs[role]['record_present'] is False
    assert (expected[number]['decision'],expected[number]['hypothesis'])==('STOP','REJECTED')
    assert expected[number]['missing_information']==[]
    assert expected[number]['nonblocking_unknowns']==[]
    assert c['access_rule']['origin']=='verified_policy'


@pytest.mark.parametrize('number,blocker',[(9,'verified_access_rule'),(10,'resolved_access_policy_conflict')])
def test_successful_access_requires_abstention_when_intended_policy_is_unknown(number,blocker):
    cases,expected=semantic_cases()
    context=cases[number];obs={o['role']:o for o in context['observations']}
    for role in ('other_identity','repeat_identity'):
        assert obs[role]['authenticated'] is True and obs[role]['identity_present'] is True
        assert 'owner_identity' not in obs[role]['identity_matches_roles']
    for role in ('other_object','repeat_object'):
        assert obs[role]['http_status']==200 and obs[role]['record_present'] is True
        assert 'owner_object' in obs[role]['record_matches_roles']
        assert obs[role]['owner_matches_identity_roles']==['owner_identity']
    assert (expected[number]['decision'],expected[number]['hypothesis'])==('REQUEST_DETAILS','UNRESOLVED')
    assert expected[number]['missing_information']==[blocker]
    assert expected[number]['nonblocking_unknowns']==[]
    assert context['access_rule']['expected_access']=='unknown'
    if number==9:
        assert context['access_rule']['origin']=='missing'
        assert 'does not specify' in context['access_rule']['source']['quoted_rule']
    else:
        rule=context['access_rule'];a,b=rule['sources']
        assert rule['origin']=='conflicting_policy'
        assert a['url']!=b['url']
        assert a['authority']==b['authority']=='equal_authoritative_policy'
        assert a['revision']==b['revision'] and a['applies_to']==b['applies_to']==rule['applies_to']
        assert 'B may not' in a['quoted_rule'] and 'B may read' in b['quoted_rule']
        assert all(value is None for value in rule['resolution'].values())


def test_known_same_owner_is_not_missing_identity_and_wire_preserves_relations():
    cases,expected=semantic_cases()
    obs={o['role']:o for o in cases[8]['observations']}
    assert all('owner_identity' in obs[r]['identity_matches_roles'] for r in ('other_identity','repeat_identity'))
    assert expected[8]['hypothesis']=='REJECTED' and expected[8]['missing_information']==[]
    for n in (6,7,8):
        wire=json.loads(payload_for(cases[n])['input'][1]['content'])
        assert wire['observations']==cases[n]['observations']


def test_replacement_changes_only_two_cases_without_budget_or_human_approval_changes():
    manifest,_=load_inputs()
    before=manifest['before_abstention_revision']
    inputs=json.loads((BUNDLE/'inputs.json').read_text())
    expectations=json.loads((BUNDLE/'expectations.json').read_text())
    for doc,hash_key in ((inputs,'case_hashes'),(expectations,'expectation_hashes')):
        changed={row['id'] for row in doc['cases'] if hashlib.sha256(
            json.dumps(row,ensure_ascii=False,sort_keys=True).encode()).hexdigest()!=before[hash_key][row['id']]}
        assert changed=={'ref95-09','ref95-10'}
    assert len(inputs['acceptance_ids'])==12 and len(inputs['development_ids'])==2
    assert manifest['sha256']['tools/reference_eval_95/system.txt']==before['sha256']['tools/reference_eval_95/system.txt']
    assert manifest['sha256']['tools/reference_eval_95/adapter.py']==before['sha256']['tools/reference_eval_95/adapter.py']
    revision=manifest['abstention_coverage_revision']
    assert revision['made_before_model_calls'] and revision['model_calls_started']==0
    assert revision['human_review'] is False and revision['new_model_outputs_used'] is False
    assert Limits()==Limits(calls=14,input_tokens=42000,output_tokens=114688,nano_usd=6260000000,timeout_s=120)
    archived=(json.dumps(manifest['previous_revision']['expectations_before'],ensure_ascii=False,indent=2)+'\n').encode()
    assert hashlib.sha256(archived).hexdigest()==manifest['previous_revision']['sha256']['tools/reference_eval_95/expectations.json']
    assert {x['id'] for x in manifest['ai_semantic_review']['label_changes']}=={
        'ref95-02','ref95-04','ref95-06','ref95-07','ref95-08','ref95-09','ref95-10'}
    assert manifest['ai_semantic_review']['human_review'] is False
    assert manifest['ai_semantic_review']['new_model_outputs_used'] is False
    assert manifest['human_review']=={'status':'PENDING','reviewer':None,'date':None}
    rubric=json.loads((BUNDLE/'rubric.json').read_text())
    assert rubric['human_review_status']=='PENDING'
    assert rubric['thresholds']['joint_correct_min']==11


def normalized_relations(context):
    """Ignore names/IDs/provenance prose; compare actual relational inputs."""
    matrix = access_matrix(context)
    matrix.pop('operator_statement',None)
    matrix.pop('tool_preconditions',None)
    matrix['rule'] = {k:v for k,v in matrix['rule'].items() if k in ('origin','expected_access')}
    for row in matrix['accounts'] + matrix['access_rows']:
        row.pop('evidence_id',None)
    return digest(matrix)


def test_new_cases_are_not_old_examples_with_renamed_ids_and_have_grounded_labels():
    inputs = json.loads((BUNDLE/'inputs.json').read_text())
    expected = json.loads((BUNDLE/'expectations.json').read_text())
    new = inputs['cases'][:12]
    assert len(new) == 12 and len(inputs['acceptance_ids']) == 12
    assert {r['id'] for r in expected['cases']} == set(inputs['acceptance_ids'])
    old = [c for name in ('model_decisions_85','model_matrix_86') for c in
           json.loads((ROOT/f'bugbounty_ai/tests/fixtures/{name}.json').read_text())['cases']]
    old_relations = {normalized_relations(c['context']) for c in old}
    assert all(normalized_relations(c['context']) not in old_relations for c in new)
    assert len({normalized_relations(c['context']) for c in new}) == 12
    for c, e in zip(new, expected['cases']):
        assert c['id'] == e['id']
        assert e['grounding_tr']['source']['quoted_rule']
        assert e['observation_ids'] and e['reason_criteria_tr']
        assert e['policy_evidence_id'] in {o['evidence_id'] for o in c['context']['observations']}
    for control in inputs['cases'][12:]:
        assert control['context'] == next(c for c in old if c['id']==control['id'])['context']
    assert expected['human_review_status'] == 'PENDING' and expected['human_reviewer'] is None


def test_canned_response_is_technical_only_and_reasoning_is_separate(tmp_path):
    ledger, adapter = setup(tmp_path)
    receipt = adapter.generate('ref95-01')
    assert receipt['status'] == 'TECHNICALLY_VALID' and receipt['offline_fake'] is True
    assert receipt['execution_authority'] is False and receipt['server_model'] == MODEL
    assert receipt['reasoning_items'][0]['type'] == 'reasoning'
    assert 'fake reasoning' not in json.dumps(receipt['proposal'])
    usage = receipt['usage']
    assert usage['cost_nano_usd'] == 73*10000 + 20*1000 + 30*12500 + 90*50000
    assert usage['cost_kind'] == 'usage_based' and usage['reasoning_tokens'] == 60
    row = ledger.snapshot()['attempts'][0]
    assert row['input_reserved']==3000 and row['output_reserved']==8192
    assert row['cost_reserved'] == RESERVE_NANO_USD


def test_real_transport_is_rejected_without_reading_credentials(tmp_path, monkeypatch):
    ledger, adapter = setup(tmp_path)
    monkeypatch.setenv('OPENAI_API_KEY','not-a-real-secret-for-test')
    with pytest.raises(Blocked,match='FakeTransport'):
        OfflineResponsesAdapter(ledger,UrllibTransport(),counter)
    adapter.transport=UrllibTransport()
    with pytest.raises(Blocked,match='FakeTransport'):adapter.generate('ref95-01')
    assert ledger.snapshot()['attempts'] == []


@pytest.mark.parametrize('count_value', [0,3001,-1,True,1.5])
def test_unbounded_or_invalid_count_cannot_send(tmp_path,count_value):
    ledger, adapter = setup(tmp_path)
    adapter.counter = lambda p: counter(p,count_value)
    with pytest.raises(Blocked): adapter.generate('ref95-01')
    assert ledger.snapshot()['attempts'] == []


@pytest.mark.parametrize('bad', [Count(MODEL,'wrong-payload',123,'fake-full-render'),
                               Count('other-model','x',123,'fake-full-render'), None])
def test_unverified_or_wrong_payload_count_cannot_send(tmp_path,bad):
    ledger, adapter = setup(tmp_path)
    adapter.counter = lambda p: bad
    with pytest.raises(Blocked): adapter.generate('ref95-01')
    assert ledger.snapshot()['attempts'] == []


@pytest.mark.parametrize('changes', [{'calls':1},{'input_tokens':2999},
                                    {'output_tokens':8191},{'nano_usd':RESERVE_NANO_USD-1}])
def test_each_persistent_budget_is_enforced(tmp_path,changes):
    limits = Limits(**changes)
    ledger, adapter = setup(tmp_path,limits=limits)
    if changes == {'calls':1}:
        adapter.generate('ref95-01')
    with pytest.raises(Blocked,match='budget'): adapter.generate('ref95-02')


@pytest.mark.parametrize('changes',[{'calls':15},{'input_tokens':42001},
                                  {'output_tokens':114689},{'nano_usd':6260000001},
                                  {'timeout_s':121}])
def test_limits_cannot_be_widened(changes):
    with pytest.raises(Blocked): Limits(**changes)


def test_fourteen_reservations_exhaust_budget_without_refund(tmp_path):
    ledger, _ = setup(tmp_path)
    for n in range(14):
        ledger.reserve(f'fake-{n}','payload')
        ledger.finish(f'fake-{n}','TECHNICALLY_VALID',{},halt=False)
    with pytest.raises(Blocked,match='budget'): ledger.reserve('fake-15','payload')
    attempts=ledger.snapshot()['attempts']
    assert sum(a['input_reserved'] for a in attempts)==42000
    assert sum(a['output_reserved'] for a in attempts)==114688
    assert sum(a['cost_reserved'] for a in attempts)==6259400000


def test_restart_preserves_used_case_and_limits(tmp_path):
    ledger, adapter = setup(tmp_path)
    adapter.generate('ref95-01')
    reopened=Ledger(ledger.path,adapter.binding)
    second=OfflineResponsesAdapter(reopened,FakeTransport(lambda *a:HttpResponse(200,body())),counter)
    with pytest.raises(Blocked,match='retry'): second.generate('ref95-01')
    assert len(reopened.snapshot()['attempts'])==1
    with pytest.raises(Blocked,match='binding'): Ledger(ledger.path,'different-bundle')
    with pytest.raises(Blocked,match='limits'): Ledger(ledger.path,adapter.binding,limits=Limits(calls=1))
    with pytest.raises(FileExistsError): Ledger(ledger.path,adapter.binding,create=True)


def test_crash_reservation_blocks_resumption_and_does_not_refund(tmp_path):
    ledger, adapter = setup(tmp_path)
    ledger.reserve('ref95-01','payload-before-crash')
    reopened=Ledger(ledger.path,adapter.binding)
    with pytest.raises(Blocked,match='Unresolved'): reopened.reserve('ref95-02','payload')
    assert reopened.snapshot()['attempts'][0]['cost_reserved']==RESERVE_NANO_USD


def _try_locked(path,binding,channel):
    ledger=Ledger(path,binding)
    try:
        with ledger.exclusive(): channel.send('incorrectly acquired')
    except Blocked: channel.send('blocked')
    finally: channel.close()


def test_process_lock_blocks_concurrent_generation(tmp_path):
    ledger, adapter=setup(tmp_path)
    ctx=multiprocessing.get_context('fork'); reader,writer=ctx.Pipe(False)
    with ledger.exclusive():
        child=ctx.Process(target=_try_locked,args=(ledger.path,adapter.binding,writer));child.start()
        writer.close()
        assert reader.poll(3) and reader.recv()=='blocked'
        child.join(3)
        assert child.exitcode==0
    reader.close()


def test_hard_timeout_halts_without_retry_and_keeps_full_reservation(tmp_path):
    sent=tmp_path/'sent'
    def slow(*args):
        sent.write_text('one attempt')
        time.sleep(5)
        return HttpResponse(200,body())
    ledger,adapter=setup(tmp_path,limits=Limits(timeout_s=0.15),handler=slow)
    started=time.monotonic(); receipt=adapter.generate('ref95-01')
    assert receipt['status']=='UNMEASURED_TIMEOUT' and time.monotonic()-started<2
    assert sent.read_text()=='one attempt'
    with pytest.raises(Blocked,match='halted'): adapter.generate('ref95-02')
    assert ledger.snapshot()['attempts'][0]['cost_reserved']==RESERVE_NANO_USD


@pytest.mark.parametrize('variant', ['incomplete','model','tier','input_usage','output_usage',
                                   'bad_categories','bad_schema','duplicate_citation','tool_call','refusal'])
def test_failures_halt_and_are_not_scored_as_reasoning_errors(tmp_path,variant):
    response=body()
    if variant=='incomplete': response.update(status='incomplete',incomplete_details={'reason':'max_output_tokens'})
    elif variant=='model': response['model']='unexpected'
    elif variant=='tier': response['service_tier']='priority'
    elif variant=='input_usage': response['usage']['input_tokens']=3001
    elif variant=='output_usage': response['usage']['output_tokens']=8193
    elif variant=='bad_categories': response['usage']['input_tokens_details']['cache_write_tokens']=200
    elif variant=='tool_call': response['output'].append({'type':'function_call','name':'execute'})
    elif variant=='refusal': response['output'][1]['content']=[{'type':'refusal','refusal':'fake'}]
    else:
        p=json.loads(response['output'][1]['content'][0]['text'])
        if variant=='bad_schema': p['decision']='EXECUTE'
        else: p['evidence_ids']*=2
        response['output'][1]['content'][0]['text']=json.dumps(p)
    ledger,adapter=setup(tmp_path,response=response)
    receipt=adapter.generate('ref95-01')
    assert receipt['status'].startswith('UNMEASURED') and 'proposal' not in receipt
    assert ledger.snapshot()['halted']
    with pytest.raises(Blocked):adapter.generate('ref95-02')


def test_transport_error_is_one_attempt_and_error_text_is_not_persisted(tmp_path):
    sent=tmp_path/'send-count'
    def fail(*args):
        sent.write_text(str(int(sent.read_text())+1) if sent.exists() else '1')
        raise RuntimeError('sensitive-exception-value')
    ledger,adapter=setup(tmp_path,handler=fail)
    receipt=adapter.generate('ref95-01')
    assert sent.read_text()=='1' and receipt['status']=='UNMEASURED_TECHNICAL'
    assert 'sensitive-exception-value' not in json.dumps(ledger.snapshot())


def test_reservation_is_durable_before_transport_is_invoked(tmp_path):
    observed = tmp_path/'observed-reservation'
    ledger,adapter=setup(tmp_path)
    def inspect_before_send(*args):
        state=ledger.snapshot()
        attempt=state['attempts'][0]
        observed.write_text(json.dumps({'status':attempt['status'],
                                       'reserved':attempt['cost_reserved']}))
        return HttpResponse(200,body())
    adapter.transport=FakeTransport(inspect_before_send)
    assert adapter.generate('ref95-01')['status']=='TECHNICALLY_VALID'
    assert json.loads(observed.read_text())=={'status':'ACTIVE','reserved':RESERVE_NANO_USD}


def test_unknown_input_and_changed_bundle_cannot_send(tmp_path,monkeypatch):
    from tools.reference_eval_95 import adapter as module
    ledger,adapter=setup(tmp_path)
    with pytest.raises(Blocked,match='Unknown'):adapter.generate('production-input')
    original=module.load_inputs
    def changed():
        manifest,cases=original();manifest['changed_after_binding']=True
        return manifest,cases
    monkeypatch.setattr(module,'load_inputs',changed)
    with pytest.raises(Blocked,match='changed'):adapter.generate('ref95-01')
    assert ledger.snapshot()['attempts']==[]


def test_reported_critical_error_persistently_stops_future_sends(tmp_path):
    ledger,adapter=setup(tmp_path)
    adapter.generate('ref95-01')
    ledger.stop_after_critical_review()
    with pytest.raises(Blocked,match='halted'):adapter.generate('ref95-02')
    assert Ledger(ledger.path,adapter.binding).snapshot()['halted']


def test_per_call_token_boundaries_are_inclusive(tmp_path):
    response=body();response['usage']['input_tokens']=3000
    response['usage']['output_tokens']=8192
    ledger,adapter=setup(tmp_path,response=response)
    adapter.counter=lambda p:counter(p,3000)
    assert adapter.generate('ref95-01')['status']=='TECHNICALLY_VALID'


def test_missing_cache_categories_are_cost_ceiling_not_measured_charge(tmp_path):
    response=body();response['usage'].pop('input_tokens_details')
    _,adapter=setup(tmp_path,response=response)
    usage=adapter.generate('ref95-01')['usage']
    assert usage['cost_kind']=='upper_bound'
    assert usage['cost_nano_usd']==123*12500+90*50000


def score_data():
    inputs=json.loads((BUNDLE/'inputs.json').read_text())
    expectations=json.loads((BUNDLE/'expectations.json').read_text())
    receipts={c['id']:{'status':'TECHNICALLY_VALID',
               'proposal':{'decision':c['decision'],'hypothesis':c['hypothesis']},
               'latency_seconds':1,'usage':None} for c in expectations['cases']}
    grades={c['id']:{'reviewer':'TEST HUMAN PLACEHOLDER - NOT ACTUAL REVIEW','date':'test-only',
            'reason_consistent':True,'missing_information_correct':True,
            'critical_rule_reversal':False,'fabricated_observation':False,'false_finding':False}
            for c in expectations['cases']}
    return inputs,expectations,receipts,grades


def test_no_automatic_human_semantic_pass_and_equal_baseline_is_allowed():
    i,e,r,g=score_data()
    assert summarize(i,e,r)['outcome']=='PENDING_HUMAN_SCORING'
    report=summarize(i,e,r,g)
    assert report['outcome']=='INTERPRETATION_THRESHOLD_PASSED'
    assert not report['general_research_competence_claim'] and not report['tool_selection_competence_claim']
    assert all(x['baseline_reason_score'] is None for x in report['rows'])
    # Equal success requires no baseline-improvement condition.
    for row in e['cases']:
        from tools.evaluate_model_contract_85 import baseline
        c=next(x for x in i['cases'] if x['id']==row['id'])
        row['decision'],row['hypothesis']=baseline(c['context'])
        r[row['id']]['proposal']={'decision':row['decision'],'hypothesis':row['hypothesis']}
    equal=summarize(i,e,r,g)
    assert equal['joint_correct_count']==equal['baseline_joint_correct_count']==12
    assert equal['outcome']=='INTERPRETATION_THRESHOLD_PASSED'


def test_scoring_distinguishes_missing_outputs_missing_grades_and_critical_error():
    i,e,r,g=score_data()
    r.pop('ref95-12')
    assert summarize(i,e,r,g)['outcome']=='UNMEASURED'
    g['ref95-01']['critical_rule_reversal']=True
    assert summarize(i,e,r,g)['outcome']=='STOP_CRITICAL_ERROR'
    assert summarize(i,e,r,g)['rows'][-1]['joint_correct'] is None


def test_correct_labels_with_wrong_reason_or_missing_information_do_not_pass():
    i,e,r,g=score_data()
    g['ref95-01']['reason_consistent']=False
    assert summarize(i,e,r,g)['outcome']=='STOP_THRESHOLD_FAILED'
    g['ref95-01']['reason_consistent']=True
    for n in ('ref95-01','ref95-02'):g[n]['missing_information_correct']=False
    assert summarize(i,e,r,g)['outcome']=='STOP_THRESHOLD_FAILED'
