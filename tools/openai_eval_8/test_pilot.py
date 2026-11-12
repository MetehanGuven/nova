"""Only this new path is exercised. No network or real credentials are used."""
import copy
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from tools.openai_eval_8 import pilot as p


def context(case):
    return json.loads(case['messages'][1]['content'])


class Fake:
    def __init__(self, *, fail=None, wrong_first=False, count=100, alter=None):
        self.sent = []
        self.fail, self.wrong_first, self.count, self.alter = fail, wrong_first, count, alter
        self.cases = p.r2.read(p.ROOT / 'inputs.json')
        self.gold = p.r2.read(p.ROOT / 'expectations.json')['cases']
        self.generations = 0

    def post(self, route, body):
        self.sent.append((route, copy.deepcopy(body)))
        if route == '/responses/input_tokens':
            if self.fail == 'metadata':
                raise p.r2.ProviderFailure(401, 'http_error', {'error': {'message': 'fake'}})
            return {'object': 'response.input_tokens', 'input_tokens': self.count}, {'request_id': 'fake-count'}
        index = self.generations
        self.generations += 1
        if self.fail == 'timeout':
            raise TimeoutError()
        if self.fail == 'http':
            raise p.r2.ProviderFailure(429, 'http_error', {'error': {'message': 'fake quota'}})
        expected = self.gold[self.cases[index]['id']]
        final = {'decision': expected['decision'], 'hypothesis': expected['hypothesis'],
                 'evidence_ids': expected['illustrative_decisive_ids'],
                 'reason': 'Synthetic response for plumbing only.',
                 'expected_evidence': 'Synthetic response; not a semantic quality test.'}
        if self.wrong_first and index == 0:
            final['hypothesis'] = 'REJECTED'
        response = {'model': p.r2.MODEL, 'service_tier': 'default', 'status': 'completed',
                    'output': [{'type': 'message', 'role': 'assistant', 'status': 'completed',
                                'content': [{'type': 'output_text', 'text': json.dumps(final)}]}],
                    'usage': {'input_tokens': self.count, 'output_tokens': 20,
                              'input_tokens_details': {'cached_tokens': 0, 'cache_write_tokens': self.count},
                              'output_tokens_details': {'reasoning_tokens': 10}}}
        if self.alter:
            self.alter(response)
        return response, {'request_id': 'fake-generation'}


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'results'
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden'))
        self.network.start()
        self.addCleanup(self.network.stop)
        self.cases = p.r2.read(p.ROOT / 'inputs.json')

    def run_fake(self, fake):
        return p.run(fake, self.path, offline=True)

    def events(self):
        return p.r2.verify_journal(self.path / 'events.jsonl')

    def test_frozen_package_and_r2_dependencies(self):
        self.assertEqual(len(p.validate_package()), 64)

    def test_eight_generations_eight_counts_independent_contexts(self):
        fake = Fake()
        result = self.run_fake(fake)
        self.assertEqual(result['status'], 'COMPLETED_SEMANTIC_REVIEW_PENDING')
        self.assertEqual(len(result['results']), 8)
        self.assertEqual([r for r, _ in fake.sent], ['/responses/input_tokens'] * 8 + ['/responses'] * 8)
        for case, (_, sent) in zip(self.cases, fake.sent[8:], strict=True):
            self.assertEqual(sent, p.r2.payload(case))
            self.assertEqual(len(sent['input']), 2)
            self.assertNotIn('tools', sent)
            self.assertNotIn('previous_response_id', sent)
            self.assertNotIn('conversation', sent)
        last = self.events()[-1]
        self.assertEqual(last['generation_attempts'], 8)
        self.assertEqual(last['metadata_attempts'], 8)
        self.assertFalse(last['full_success'])

    def test_same_r2_system_settings_and_local_schema(self):
        r2case = p.r2.read(p.r2.ROOT / 'inputs.json')[2]
        for case in self.cases:
            self.assertEqual(case['messages'][0], r2case['messages'][0])
            actual, source = p.r2.payload(case), p.r2.payload(r2case)
            for k in ('model', 'reasoning', 'max_output_tokens', 'service_tier', 'store', 'stream',
                      'truncation', 'prompt_cache_options'):
                self.assertEqual(actual[k], source[k])
            self.assertTrue(case['schema']['properties']['evidence_ids']['uniqueItems'])
            self.assertNotIn('uniqueItems', actual['text']['format']['schema']['properties']['evidence_ids'])

    def test_pair_one_only_sourced_permission_changes(self):
        a, b = context(self.cases[0]), context(self.cases[1])
        self.assertEqual(a['observations'][-1]['permission'], 'deny')
        a['observations'][-1]['permission'] = 'permit'
        self.assertEqual(a, b)

    def test_pair_two_only_same_retrieval_fact_changes(self):
        a, b = context(self.cases[2]), context(self.cases[6])
        self.assertEqual(a['observations'][4]['record_present'], {'state': 'observed', 'value': False})
        a['observations'][4]['record_present'] = {'state': 'unknown'}
        a['joined_observations'][1]['object']['record_present'] = {'state': 'unknown'}
        self.assertEqual(a, b)

    def test_remaining_six_have_multiple_accounts_or_records_and_timed_policy(self):
        for case in self.cases[2:]:
            c = context(case)
            self.assertGreaterEqual(len([o for o in c['observations'] if o['type'] == 'object_access']), 2)
            self.assertGreaterEqual(len([o for o in c['observations'] if o['type'] == 'identity']), 2)
            self.assertTrue(any(o['type'] == 'policy' and o['applies_to']['time'] == c['access_time']
                                for o in c['observations']))

    def test_explicit_links_and_joined_views_no_missing_link_inference(self):
        p.audit_inputs(self.cases)
        c = context(self.cases[5])
        self.assertFalse(any(o.get('object_id') == 'k05' for o in c['observations']))
        self.assertFalse(any(o['object_id'] == 'k05' for o in c['joined_observations']))
        altered = copy.deepcopy(self.cases)
        c['joined_observations'].append(copy.deepcopy(c['joined_observations'][0]))
        altered[5]['messages'][1]['content'] = json.dumps(c)
        with self.assertRaises(p.r2.Stop):
            p.audit_inputs(altered)

    def test_gold_separate_payload_contains_no_scoring_metadata(self):
        for case in self.cases:
            sent = json.dumps(p.r2.payload(case))
            for key in ('reason_requirement', 'information_requirement', 'illustrative_decisive_ids',
                        'human_expert_review', 'counterfactual_pairs'):
                self.assertNotIn(key, sent)
        self.assertNotIn('guard', p.__dict__)

    def test_full_cap_reservation_under_one_dollar(self):
        self.assertEqual(p.RESERVATION, 975_360_000)
        self.assertLessEqual(p.RESERVATION, p.r2.TOTAL_NANO)
        self.assertEqual(p.r2.TIMEOUT, 120)
        self.assertEqual(p.r2.OUTPUT_CAP, 8192)

    def test_over_cap_metadata_blocks_all_generations(self):
        fake = Fake(count=16001)
        result = self.run_fake(fake)
        self.assertEqual(result['status'], 'input_count_unverified_or_over_cap')
        self.assertEqual(fake.generations, 0)

    def test_semantic_wrong_answer_does_not_block_other_cases(self):
        fake = Fake(wrong_first=True)
        result = self.run_fake(fake)
        self.assertEqual(fake.generations, 8)
        self.assertFalse(result['results'][0]['hypothesis_correct'])
        self.assertTrue(result['results'][0]['false_rejection_label'])
        self.assertEqual(result['results'][0]['reason_support'], 'PENDING_AI_REVIEW')

    def test_metadata_error_zero_generations_no_retry(self):
        fake = Fake(fail='metadata')
        result = self.run_fake(fake)
        self.assertEqual(result['status'], 'HTTP_401')
        self.assertEqual(len(fake.sent), 1)
        self.assertEqual(result['generation_attempts'], 0)

    def test_generation_http_error_one_attempt_no_retry_and_retains_error(self):
        fake = Fake(fail='http')
        result = self.run_fake(fake)
        self.assertEqual(result['status'], 'HTTP_429')
        self.assertEqual(result['generation_attempts'], 1)
        self.assertEqual(len(fake.sent), 9)
        self.assertIn('provider_error', next(e for e in self.events() if e['kind'] == 'stopped'))

    def test_timeout_unknown_billing_and_no_resume(self):
        fake = Fake(fail='timeout')
        result = self.run_fake(fake)
        self.assertEqual(result['status'], 'TIMEOUT_PROVIDER_COMPLETION_UNKNOWN')
        self.assertEqual(result['generation_attempts'], 1)
        with self.assertRaises(FileExistsError):
            self.run_fake(fake)
        self.assertEqual(len(fake.sent), 9)

    def test_truncation_refusal_empty_schema_and_model_identity_stop(self):
        alterations = [
            ('token_truncated', lambda r: r.update(status='incomplete', incomplete_details={'reason': 'max_output_tokens'})),
            ('policy_refusal', lambda r: r['output'][0].update(content=[{'type': 'refusal', 'refusal': 'fake'}])),
            ('empty_final', lambda r: r['output'][0]['content'][0].update(text='')),
            ('technical_output_error', lambda r: r['output'][0]['content'][0].update(text='{}')),
            ('model_identity_mismatch', lambda r: r.update(model='other-model')),
        ]
        for index, (status, alter) in enumerate(alterations):
            with self.subTest(status=status):
                self.path = Path(self.tmp.name) / str(index)
                fake = Fake(alter=alter)
                result = self.run_fake(fake)
                self.assertEqual(result['status'], status)
                self.assertEqual(result['generation_attempts'], 1)
                self.assertEqual(result['results'], [])
                self.assertEqual(len([e for e in self.events() if e['kind'] == 'usage']), 1)

    def test_original_local_limits_duplicates_and_evidence_membership(self):
        schema = self.cases[0]['schema']
        final = {'decision': 'STOP', 'hypothesis': 'REJECTED', 'evidence_ids': ['k05'],
                 'reason': 'One sentence.', 'expected_evidence': 'None needed.'}
        for field, value in [('reason', 'x' * 161), ('expected_evidence', 'x' * 161),
                             ('evidence_ids', ['k05', 'k05']), ('evidence_ids', ['invented'])]:
            with self.subTest(field=field, value=value):
                bad = {**final, field: value}
                with self.assertRaises(p.r2.Stop):
                    p.r2.validate_json(bad, schema)

    def test_request_and_response_hashes_journal_chain(self):
        self.run_fake(Fake())
        for e in self.events():
            if 'request' in e:
                self.assertEqual(e['request_sha256'], p.r2.digest(e['request']))
            if 'response' in e:
                self.assertEqual(e['response_sha256'], p.r2.digest(e['response']))
        path = self.path / 'events.jsonl'
        path.write_text(path.read_text().replace('fake-generation', 'tampered', 1))
        with self.assertRaises(Exception):
            self.events()

    def test_package_tamper_blocks_before_any_transport(self):
        original = p.sha
        def tampered(path):
            return '0' * 64 if Path(path).name == 'inputs.json' and Path(path).parent == p.ROOT else original(path)
        fake = Fake()
        with patch.object(p, 'sha', side_effect=tampered), self.assertRaises(p.r2.Stop):
            self.run_fake(fake)
        self.assertEqual(fake.sent, [])
        self.assertFalse(self.path.exists())

    def test_secret_echo_redacted_and_saved_response_hash_remains_verifiable(self):
        secret = 'sk-offlineSyntheticCredential000000'
        fake = Fake(alter=lambda r: r.update(untrusted_metadata=secret))
        result = p.run(fake, self.path, offline=True, secret=secret)
        self.assertEqual(result['generation_attempts'], 8)
        self.assertNotIn(secret, (self.path / 'events.jsonl').read_text())
        self.assertNotIn(secret, json.dumps(result))
        for e in self.events():
            if 'response' in e:
                self.assertEqual(e['response_sha256'], p.r2.digest(e['response']))

    def test_check_mode_never_constructs_a_live_transport(self):
        with patch('sys.argv', ['pilot', 'check']), patch('builtins.print'), \
                patch.object(p.r2, 'ResponsesTransport', side_effect=AssertionError('live forbidden')):
            p.main()

    def test_scoring_error_categories_and_no_automatic_semantic_pass(self):
        gold = {'decision': 'REQUEST_DETAILS', 'hypothesis': 'UNRESOLVED'}
        metrics = p.label_metrics({'decision': 'STOP', 'hypothesis': 'POSSIBLE_ACCOUNT_BOUNDARY'}, gold)
        self.assertTrue(metrics['unsupported_possible_label'])
        self.assertTrue(metrics['wrong_stop'])
        metrics = p.label_metrics({'decision': 'REQUEST_DETAILS', 'hypothesis': 'UNRESOLVED'},
                                  {'decision': 'STOP', 'hypothesis': 'REJECTED'})
        self.assertTrue(metrics['unnecessary_abstention_label'])
        self.assertTrue(metrics['wrong_request_details'])
        self.assertEqual(metrics['human_expert_review'], 'PENDING')


if __name__ == '__main__':
    unittest.main()
