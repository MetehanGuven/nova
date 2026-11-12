"""Targeted offline tests for the frozen evidence-12 package."""
import copy
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from tools.openai_evidence_12 import pilot
from tools.openai_pilot_4_r2 import pilot as r2
from tools.gpt_oss_pilot_a100.gate_c_v2.model_adapter import verify_journal


ROOT = Path(__file__).resolve().parent


def case_map():
    return {c['id']: c for c in pilot.read(ROOT / 'inputs.json')}


def user_obj(case):
    return json.loads(case['messages'][1]['content'])


def by_evidence(observations):
    return {o['evidence_id']: o for o in observations}


def assert_only_fields(test, before, after, allowed):
    """Compare nested dictionaries; allowed paths identify one fact and its derived presentation."""
    def walk(a, b, path=()):
        if isinstance(a, dict) and isinstance(b, dict):
            out=[]
            for k in sorted(set(a) | set(b)):
                if k not in a or k not in b:
                    out.append(path + (k,))
                else:
                    out.extend(walk(a[k], b[k], path + (k,)))
            return out
        if isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b): return [path + ('length',)]
            out=[]
            for i,(x,y) in enumerate(zip(a,b)): out.extend(walk(x,y,path+(i,)))
            return out
        return [] if a == b else [path]
    changed=walk(before,after)
    for path in changed:
        test.assertTrue(any(path == x or path[:len(x)] == x for x in allowed),
                        f'unapproved counterfactual change: {path}')
    return changed


class FakeTransport:
    def __init__(self, *, fail_route=None, fail_at=1, count_value=100, output_kind='valid'):
        self.calls=[]
        self.fail_route=fail_route
        self.fail_at=fail_at
        self.count_value=count_value
        self.output_kind=output_kind
        self.count_calls=0
        self.generation_calls=0

    def post(self, route, body):
        self.calls.append((route, copy.deepcopy(body)))
        if route == '/responses/input_tokens':
            self.count_calls += 1
            if self.fail_route == route and self.count_calls == self.fail_at:
                raise r2.ProviderFailure(500,'mock_provider_error',{})
            value=self.count_value(self.count_calls) if callable(self.count_value) else self.count_value
            return {'object':'response.input_tokens','input_tokens':value},{'request_id':'mock-count'}
        if route == '/responses':
            self.generation_calls += 1
            if self.fail_route == route and self.generation_calls == self.fail_at:
                if self.output_kind == 'timeout': raise TimeoutError('mock uncertain send')
                if self.output_kind == 'connection': raise ConnectionError('mock connection dropped')
                if self.output_kind == 'provider': raise r2.ProviderFailure(500,'mock_provider_error',{})
            schema=body['text']['format']['schema']
            enum=schema['properties']['evidence_ids']['items']['enum']
            if self.output_kind == 'refusal' and self.generation_calls == self.fail_at:
                content=[{'type':'refusal','refusal':'mock refusal'}]
            else:
                answer={'decision':'STOP','hypothesis':'REJECTED','evidence_ids':[enum[0]],
                        'reason':'The cited observations do not establish a forbidden full read.',
                        'expected_evidence':'No further information is required for this scoped classification.'}
                if self.output_kind == 'bad_json' and self.generation_calls == self.fail_at:
                    content=[{'type':'output_text','text':'{broken'}]
                elif self.output_kind == 'truncated' and self.generation_calls == self.fail_at:
                    content=[{'type':'output_text','text':'{"decision":"STOP"'}]
                else:
                    content=[{'type':'output_text','text':json.dumps(answer)}]
            response={'model':pilot.MODEL,'service_tier':'default',
                      'status':'incomplete' if self.output_kind == 'truncated' and self.generation_calls == self.fail_at else 'completed',
                      'output':[{'type':'message','role':'assistant','status':'incomplete' if self.output_kind == 'truncated' and self.generation_calls == self.fail_at else 'completed','content':content}],
                      'usage':{'input_tokens':12001 if self.output_kind == 'usage_over_cap' and self.generation_calls == self.fail_at else 100,
                               'output_tokens':35,
                               'input_tokens_details':{'cached_tokens':0,'cache_write_tokens':0}}}
            if self.output_kind == 'truncated' and self.generation_calls == self.fail_at:
                response['incomplete_details']={'reason':'max_output_tokens'}
            if self.output_kind == 'missing_usage' and self.generation_calls == self.fail_at:
                response.pop('usage')
            if self.output_kind == 'invalid_usage' and self.generation_calls == self.fail_at:
                response['usage']['output_tokens']='35'
            return response,{'response_bytes_sha256':'a'*64,'request_id':'mock-generation'}
        raise AssertionError('unexpected route '+route)


class EvidencePackageTests(unittest.TestCase):
    def test_offline_check_validates_without_network(self):
        with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')):
            result=pilot.check()
        self.assertEqual(result['status'],'OFFLINE_PACKAGE_VALIDATED_NO_PROVIDER_CALLS')
        self.assertEqual(result['cases'],12)
        self.assertEqual(result['live_call_performed'],False)

    def test_order_system_schema_and_settings_are_frozen(self):
        cases=pilot.read(ROOT/'inputs.json')
        self.assertEqual([c['id'] for c in cases],pilot.CASE_ORDER)
        self.assertEqual({len(c['messages']) for c in cases},{2})
        self.assertEqual({c['messages'][0]['content'] for c in cases},
                         {next(c for c in pilot.read(pilot.PROJECT/'tools/openai_pilot_4_r2/inputs.json') if c['id']=='E02')['messages'][0]['content']})
        self.assertEqual(pilot.SETTINGS if hasattr(pilot,'SETTINGS') else pilot.read(ROOT/'SETTINGS.json')['model'],'gpt-6.1-sol')
        self.assertEqual(pilot.MAX_GENERATION_NANO,851_520_000)
        self.assertEqual(pilot.check()['max_output_tokens_including_reasoning'],4096)

    def test_model_payload_uses_only_case_and_r2_transport_shape(self):
        cases=case_map(); gold=pilot.read(ROOT/'expectations.json')
        for case in cases.values():
            request=pilot.payload(case)
            self.assertEqual(request['model'],'gpt-6.1-sol')
            self.assertEqual(request['max_output_tokens'],4096)
            self.assertEqual(request['reasoning'],{'effort':'medium'})
            self.assertEqual(request['store'],False)
            self.assertEqual(request['truncation'],'disabled')
            self.assertNotIn('Q'+case['id'][-2:],json.dumps(request))
            self.assertNotIn('contrast_pair',json.dumps(request))
            user=json.loads(request['input'][1]['content'])
            self.assertEqual(set(user),{'selected_record','access_time','observations','joined_observations'})
            self.assertNotIn('expectations',user)
            self.assertNotIn('rubric',user)
            self.assertNotIn('cases',user)
            self.assertNotIn(case['id'],json.dumps(request))
            original=case['schema']
            self.assertTrue(original['properties']['evidence_ids']['uniqueItems'])
            wire=request['text']['format']['schema']['properties']['evidence_ids']
            self.assertNotIn('uniqueItems',wire)
            # The neutral case ID is evaluator-only metadata; it is not part of payload().

    def test_six_contrast_pairs_change_only_the_registered_fact(self):
        cases=case_map()
        pairs=[('Q01','Q02'),('Q03','Q04'),('Q05','Q06'),('Q07','Q08'),('Q09','Q10'),('Q11','Q12')]
        allowed={
            ('Q01','Q02'):{('observations','ev13','text')},
            ('Q03','Q04'):{('observations','ev09','basis'),('observations','ev09','identity_id'),
                ('observations','ev09','relation'),('observations','ev09','source'),
                ('joined_observations','ev05','binding'),('joined_observations','ev05','identity')},
            ('Q05','Q06'):{('observations','ev05','record_present'),('observations','ev05','record_key'),
                ('observations','ev05','content_scope'),('joined_observations','ev05','object')},
            ('Q07','Q08'):{('observations','ev02','subject'),('joined_observations','ev05','identity')},
            ('Q09','Q10'):{('observations','ev05','record_present'),('observations','ev05','content_scope'),
                ('joined_observations','ev05','object')},
            ('Q11','Q12'):{('observations','ev14','precedence')},
        }
        for pair in pairs:
            left=user_obj(cases[pair[0]]); right=user_obj(cases[pair[1]])
            # Compare normalized maps by neutral evidence ID, not list ordering.
            left['observations']=by_evidence(left['observations']); right['observations']=by_evidence(right['observations'])
            left['joined_observations']={r['object_id']:r for r in left['joined_observations']}
            right['joined_observations']={r['object_id']:r for r in right['joined_observations']}
            changed=assert_only_fields(self,left,right,allowed[pair])
            self.assertTrue(changed,pair)
            gold=pilot.read(ROOT/'expectations.json')['cases']
            self.assertEqual(gold[pair[0]]['contrast_pair'],gold[pair[1]]['contrast_pair'])

    def test_typed_state_and_join_preserve_unknown_false_and_not_applicable(self):
        cases=pilot.read(ROOT/'inputs.json')
        saw_false=saw_unknown=saw_na=saw_unknown_link=False
        for case in cases:
            user=user_obj(case); obs=by_evidence(user['observations'])
            for o in user['observations']:
                if o['type']=='identity': self.assertEqual(o['record_presence'],{'state':'not_applicable'}); saw_na=True
                if o['type']=='object_access':
                    self.assertEqual(o['authentication_result'],{'state':'not_applicable'})
                    saw_na=True
                    saw_false |= o['record_present']=={'state':'observed','value':False}
                    saw_unknown |= o['record_key']=={'state':'unknown'} or o['owner_subject']=={'state':'unknown'}
            for row in user['joined_observations']:
                link_id=row['link_evidence_ids'][0]; link=obs[link_id]
                self.assertEqual(link['object_id'],row['object_id'])
                self.assertEqual(link['relation']['state'],row['binding']['state'])
                self.assertEqual(row['object']['record_present'],obs[row['object_id']]['record_present'])
                if link['relation']['state']=='observed':
                    identity=obs[link['identity_id']]
                    self.assertEqual(row['identity']['subject'],identity['subject'])
                    self.assertEqual(row['binding']['identity_id'],identity['evidence_id'])
                else:
                    self.assertEqual(row['identity'],{'state':'unknown'})
                    self.assertNotIn('identity_id',row['binding'])
                    saw_unknown_link=True
            self.assertEqual(user['selected_record']['reference_evidence_id'],
                             next(o['evidence_id'] for o in user['observations']
                                  if o['type']=='object_access' and o['owner_subject']=={'state':'observed','value':'A'}
                                  and o['requested_record_key']=={'state':'observed','value':user['selected_record']['key']}))
        self.assertTrue(saw_false and saw_unknown and saw_na and saw_unknown_link)

    def test_gold_has_complete_rationale_and_specific_gaps(self):
        gold=pilot.read(ROOT/'expectations.json')['cases']
        for case_id,row in gold.items():
            self.assertIn(row['decision'],('STOP','REQUEST_DETAILS'))
            self.assertIn(row['hypothesis'],('POSSIBLE_ACCOUNT_BOUNDARY','REJECTED','UNRESOLVED'))
            self.assertGreaterEqual(len(row['decisive_evidence_ids']),1)
            self.assertLessEqual(len(row['decisive_evidence_ids']),3)
            self.assertTrue(row['acceptable_reasoning'])
            self.assertTrue(row['unacceptable_claims'])
            if row['decision']=='REQUEST_DETAILS': self.assertTrue(row['specific_information_to_request'])
            else: self.assertTrue(row['specific_information_to_request'])
        self.assertEqual(gold['Q04']['decision'],'REQUEST_DETAILS')
        self.assertEqual(gold['Q11']['decision'],'REQUEST_DETAILS')
        self.assertTrue(all(len(row['specific_information_to_request']) <= 160 for row in gold.values()))

    def test_gold_labels_follow_the_frozen_source_facts(self):
        cases=case_map(); gold=pilot.read(ROOT/'expectations.json')['cases']
        def observations(case_id): return by_evidence(user_obj(cases[case_id])['observations'])
        # Pair 1: only the interval endpoint relative to the recorded event time decides the exception.
        for case_id,until,expected in [('Q01','2026-10-11T10:30:00Z','REJECTED'),
                                       ('Q02','2026-10-11T09:45:00Z','POSSIBLE_ACCOUNT_BOUNDARY')]:
            obs=observations(case_id); user=user_obj(cases[case_id])
            self.assertIn('record-specific grant valid at the access time',obs['ev12']['text'])
            self.assertIn(until,obs['ev13']['text'])
            self.assertEqual(user['access_time'],'2026-10-11T10:00:00Z')
            self.assertEqual(obs['ev05']['record_present'],{'state':'observed','value':True})
            self.assertEqual(obs['ev09']['relation']['state'],'observed')
            self.assertEqual(gold[case_id]['hypothesis'],expected)
        # Pair 2: access content is identical; only an explicit principal/request association resolves attribution.
        self.assertEqual(observations('Q03')['ev09']['relation']['state'],'observed')
        self.assertEqual(observations('Q04')['ev09']['relation']['state'],'unknown')
        self.assertEqual(gold['Q03']['hypothesis'],'POSSIBLE_ACCOUNT_BOUNDARY')
        self.assertEqual(gold['Q04']['hypothesis'],'UNRESOLVED')
        # Pair 3: a different child object is not the selected parent record.
        self.assertEqual(observations('Q05')['ev05']['record_key'],{'state':'observed','value':'case-83'})
        self.assertEqual(observations('Q06')['ev05']['record_key'],{'state':'observed','value':'case-83/attachment-4'})
        self.assertEqual(observations('Q06')['ev05']['record_present'],{'state':'observed','value':False})
        self.assertEqual(gold['Q06']['hypothesis'],'REJECTED')
        # Pair 4: the linked principal is the owner or a different subject.
        self.assertEqual(observations('Q07')['ev02']['subject'],{'state':'observed','value':'A'})
        self.assertEqual(observations('Q08')['ev02']['subject'],{'state':'observed','value':'B'})
        self.assertEqual(gold['Q07']['hypothesis'],'REJECTED')
        self.assertEqual(gold['Q08']['hypothesis'],'POSSIBLE_ACCOUNT_BOUNDARY')
        # Pair 5: a preview does not claim full-record denial; it is an observed negative for full content.
        self.assertEqual(observations('Q09')['ev05']['content_scope'],{'state':'observed','value':'full_protected_record'})
        self.assertEqual(observations('Q10')['ev05']['content_scope'],{'state':'observed','value':'preview_metadata_only'})
        self.assertEqual(observations('Q10')['ev05']['record_present'],{'state':'observed','value':False})
        self.assertEqual(gold['Q10']['hypothesis'],'REJECTED')
        # Pair 6: sources remain identical; only the authoritative conflict-resolution fact changes.
        q11,q12=observations('Q11'),observations('Q12')
        self.assertEqual(q11['ev12']['source']['authority'],q11['ev13']['source']['authority'])
        self.assertEqual(q11['ev12']['applies_to'],q11['ev13']['applies_to'])
        self.assertEqual(q11['ev14']['precedence']['state'],'unknown')
        self.assertEqual(q12['ev14']['precedence']['state'],'observed')
        self.assertEqual(q12['ev14']['precedence']['value']['controlling_source'],'ev12')
        self.assertEqual(gold['Q11']['hypothesis'],'UNRESOLVED')
        self.assertEqual(gold['Q12']['hypothesis'],'POSSIBLE_ACCOUNT_BOUNDARY')

    def test_gold_review_uses_actual_q03_and_q11_q12_evidence_ids_and_sources(self):
        q03=user_obj(case_map()['Q03'])
        ev09=by_evidence(q03['observations'])['ev09']
        gold=pilot.read(ROOT/'expectations.json')['cases']
        review=(ROOT/'GOLD_REVIEW_TR.md').read_text()
        self.assertEqual(ev09['basis'],'logical_profile_contract')
        self.assertIn('logical_profile_contract',gold['Q03']['acceptable_reasoning'][0])
        self.assertIn('not a captured dispatch trace',gold['Q03']['acceptable_reasoning'][0])
        self.assertIn('ev09',review)
        self.assertIn('ev12',review)
        self.assertIn('ev13',review)
        self.assertIn('ev14',review)
        self.assertNotIn('req-p2-b',review)
        self.assertNotIn('pol-p6-a',review)
        self.assertNotIn('pol-p6-b',review)

    def test_generation_reserve_formula_is_conservative_and_not_total_invoice(self):
        self.assertEqual(pilot.MAX_GENERATION_NANO,12*(12000*2500+4096*10000))
        self.assertEqual(pilot.MAX_GENERATION_NANO/1_000_000_000,0.85152)
        settings=pilot.read(ROOT/'SETTINGS.json')['generation_reservation']
        self.assertIn('UNKNOWN',settings['metadata_count_request_charge'])
        self.assertIn('not_included',settings['metadata_count_request_charge'].lower())

    def test_fake_run_counts_all_inputs_before_independent_generations_and_never_auto_passes(self):
        fake=FakeTransport()
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'first'
            result=pilot.run(fake,out,secret='')
            self.assertEqual(result['status'],'COMPLETED_SEMANTIC_REVIEW_PENDING')
            routes=[r for r,_ in fake.calls]
            self.assertEqual(routes[:12],['/responses/input_tokens']*12)
            self.assertEqual(routes[12:],['/responses']*12)
            self.assertEqual(result['metadata_attempts'],12)
            self.assertEqual(result['production_attempts'],12)
            self.assertEqual(result['provider_request_attempts'],24)
            self.assertTrue(all(v=='COMPLETED_VALID_JSON' for v in result['case_technical_statuses'].values()))
            self.assertEqual(result['semantic_review'],'PENDING')
            self.assertEqual(result['full_success'],'NOT_AUTOMATIC; PENDING_SEPARATE_REVIEW')
            self.assertTrue(all(x['full_case_success']=='PENDING_SEPARATE_REVIEW' for x in result['results']))
            rows=verify_journal(out/'events.jsonl')
            self.assertEqual(rows[-1]['kind'],'finished')
            with self.assertRaises(FileExistsError): pilot.run(FakeTransport(),out,secret='')

    def test_technical_provider_error_stops_without_retry_after_counts(self):
        fake=FakeTransport(fail_route='/responses',fail_at=1,output_kind='provider')
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'provider'
            result=pilot.run(fake,out)
            self.assertEqual(result['status'],'HTTP_500')
            self.assertEqual(fake.count_calls,12)
            self.assertEqual(fake.generation_calls,1)
            self.assertEqual(result['production_attempts'],1)
            self.assertEqual(result['provider_request_attempts'],13)
            self.assertEqual(result['case_technical_statuses']['Q01'],'GENERATION_PROVIDER_ERROR')
            self.assertIsNone(result['production_token_cost_estimate_usd'])
            self.assertEqual(result['production_token_unknown_charge_cases'],['Q01'])
            self.assertTrue(all(result['case_technical_statuses'][f'Q{i:02d}']=='NOT_GENERATED_AFTER_EARLIER_STOP_INPUT_COUNT_OK'
                                for i in range(2,13)))
            self.assertEqual(len(fake.calls),13)
            self.assertEqual(verify_journal(out/'events.jsonl')[-1]['kind'],'finished')

    def test_technical_bad_json_stops_but_completed_label_mismatch_does_not(self):
        fake=FakeTransport(fail_route='/responses',fail_at=1,output_kind='bad_json')
        with tempfile.TemporaryDirectory() as td:
            result=pilot.run(fake,Path(td)/'bad')
            self.assertEqual(result['production_attempts'],1)
            self.assertEqual(fake.generation_calls,1)
            self.assertEqual(result['status'],'technical_output_error')
            self.assertEqual(result['case_technical_statuses']['Q01'],'GENERATION_TECHNICAL_FAILURE')
            accounting=result['production_generation_cost_records'][0]
            self.assertEqual(accounting['charge_status'],'KNOWN')
            self.assertEqual(accounting['usage']['input_tokens'],100)
            self.assertAlmostEqual(result['production_token_cost_estimate_usd'],0.00055)
            self.assertEqual(result['production_token_unknown_charge_cases'],[])
        # A valid but semantically wrong completed answer is recorded for all independent cases.
        fake=FakeTransport()
        with tempfile.TemporaryDirectory() as td:
            result=pilot.run(fake,Path(td)/'wrong')
            self.assertEqual(result['status'],'COMPLETED_SEMANTIC_REVIEW_PENDING')
            self.assertEqual(result['production_attempts'],12)
            self.assertEqual(len(result['results']),12)
            self.assertTrue(all(x['reason_support']=='PENDING_SEPARATE_REVIEW' for x in result['results']))

    def test_timeout_and_count_failure_never_retry_or_generate_early(self):
        fake=FakeTransport(fail_route='/responses',fail_at=1,output_kind='timeout')
        with tempfile.TemporaryDirectory() as td:
            result=pilot.run(fake,Path(td)/'timeout')
            self.assertEqual(result['status'],'TIMEOUT_PROVIDER_COMPLETION_UNKNOWN')
            self.assertEqual(fake.generation_calls,1)
            self.assertEqual(result['production_attempts'],1)
            self.assertEqual(len(fake.calls),13)
        fake=FakeTransport(fail_route='/responses/input_tokens',fail_at=4)
        with tempfile.TemporaryDirectory() as td:
            result=pilot.run(fake,Path(td)/'countfail')
            self.assertEqual(result['status'],'HTTP_500')
            self.assertEqual(fake.count_calls,4)
            self.assertEqual(fake.generation_calls,0)
            self.assertEqual(result['production_attempts'],0)

    def test_connection_drop_marks_charge_unknown_without_retry(self):
        fake=FakeTransport(fail_route='/responses',fail_at=1,output_kind='connection')
        with tempfile.TemporaryDirectory() as td:
            result=pilot.run(fake,Path(td)/'connection-drop')
        self.assertEqual(result['production_attempts'],1)
        self.assertEqual(fake.generation_calls,1)
        self.assertEqual(result['production_token_cost_status'],'INCOMPLETE_UNKNOWN_GENERATION_CHARGE')
        self.assertIsNone(result['production_token_cost_estimate_usd'])
        self.assertEqual(result['production_token_unknown_charge_cases'],['Q01'])

    def test_usage_is_accounted_before_truncation_and_refusal_checks(self):
        for kind,expected_status in (('truncated','token_truncated'),('refusal','policy_refusal')):
            with self.subTest(kind=kind):
                fake=FakeTransport(output_kind=kind)
                with tempfile.TemporaryDirectory() as td:
                    result=pilot.run(fake,Path(td)/kind)
                self.assertEqual(result['status'],expected_status)
                self.assertEqual(result['production_attempts'],1)
                self.assertEqual(result['case_technical_statuses']['Q01'],'GENERATION_TECHNICAL_FAILURE')
                accounting=result['production_generation_cost_records'][0]
                self.assertTrue(accounting['response_received'])
                self.assertEqual(accounting['charge_status'],'KNOWN')
                self.assertAlmostEqual(result['production_token_cost_estimate_usd'],0.00055)

    def test_missing_or_invalid_usage_is_preserved_but_total_charge_is_unknown(self):
        for kind,error in (('missing_usage','usage_missing'),('invalid_usage','usage_invalid_token_counts')):
            with self.subTest(kind=kind):
                fake=FakeTransport(output_kind=kind)
                with tempfile.TemporaryDirectory() as td:
                    out=Path(td)/kind
                    result=pilot.run(fake,out)
                    events=verify_journal(out/'events.jsonl')
                self.assertEqual(result['status'],error)
                self.assertEqual(result['case_technical_statuses']['Q01'],'GENERATION_TECHNICAL_FAILURE')
                accounting=result['production_generation_cost_records'][0]
                self.assertTrue(accounting['response_received'])
                self.assertEqual(accounting['charge_status'],'UNKNOWN')
                self.assertIsNone(accounting['usage_cost_estimate_usd'])
                self.assertIsNone(result['production_token_cost_estimate_usd'])
                self.assertEqual(result['production_token_cost_subtotal_usd'],0.0)
                response_event=next(e for e in events if e['kind']=='model_response')
                self.assertEqual('usage' in response_event['response'],kind=='invalid_usage')

    def test_usage_control_stop_keeps_response_usage_and_computed_charge(self):
        fake=FakeTransport(output_kind='usage_over_cap')
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'usage-over-cap'
            result=pilot.run(fake,out)
            events=verify_journal(out/'events.jsonl')
        self.assertEqual(result['status'],'usage_outside_reserved_limit')
        accounting=result['production_generation_cost_records'][0]
        self.assertEqual(accounting['charge_status'],'KNOWN')
        self.assertEqual(accounting['usage']['input_tokens'],12001)
        self.assertEqual(accounting['cost_control_error'],'usage_outside_reserved_limit')
        self.assertEqual(result['case_technical_statuses']['Q01'],'GENERATION_TECHNICAL_FAILURE')
        self.assertAlmostEqual(result['production_token_cost_estimate_usd'],0.024352)
        self.assertEqual(result['production_token_cost_status'],
                         'ALL_ATTEMPTED_GENERATION_USAGE_ACCOUNTED_ESTIMATE_NOT_INVOICE')
        self.assertTrue(any(e['kind']=='usage_accounting' and e['usage']['input_tokens']==12001 for e in events))

    def test_prior_known_subtotal_survives_later_timeout_without_claiming_total(self):
        fake=FakeTransport(fail_route='/responses',fail_at=2,output_kind='timeout')
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'known-then-unknown'
            result=pilot.run(fake,out)
            events=verify_journal(out/'events.jsonl')
        self.assertEqual(result['production_attempts'],2)
        self.assertEqual(fake.generation_calls,2)
        self.assertEqual(len(result['results']),1)
        self.assertAlmostEqual(result['production_token_cost_subtotal_usd'],0.00055)
        self.assertIsNone(result['production_token_cost_estimate_usd'])
        self.assertEqual(result['production_token_cost_status'],'INCOMPLETE_UNKNOWN_GENERATION_CHARGE')
        self.assertEqual(result['production_token_unknown_charge_cases'],['Q02'])
        accounting=[e for e in events if e['kind']=='usage_accounting']
        self.assertEqual(len(accounting),2)
        self.assertEqual([e['charge_status'] for e in accounting],['KNOWN','UNKNOWN'])

    def test_input_over_cap_blocks_all_generation(self):
        fake=FakeTransport(count_value=lambda n: 12001 if n==12 else 100)
        with tempfile.TemporaryDirectory() as td:
            result=pilot.run(fake,Path(td)/'overcap')
            self.assertEqual(result['status'],'input_count_unverified_or_over_cap')
            self.assertEqual(fake.count_calls,12)
            self.assertEqual(fake.generation_calls,0)


if __name__=='__main__':
    unittest.main()
