"""Synthetic transport tests. Every socket connection and bind is denied."""
import copy
import io
import json
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch
import urllib.error

from tools.openai_pilot_4_r2 import pilot as p


def envelope(value):
    return {
        'model': p.MODEL, 'service_tier': 'default', 'status': 'completed',
        'usage': {'input_tokens': 100, 'output_tokens': 25,
                  'input_tokens_details': {'cached_tokens': 0, 'cache_write_tokens': 0},
                  'output_tokens_details': {'reasoning_tokens': 10}},
        'output': [
            {'type': 'reasoning', 'summary': []},
            {'type': 'message', 'role': 'assistant', 'status': 'completed',
             'content': [{'type': 'output_text', 'text': json.dumps(value)}]},
        ],
    }


def fake_replies():
    cases = p.read(p.ROOT / 'inputs.json')
    replies = [envelope({'status': 'ok', 'value': 42})]
    for case in cases[1:]:
        prefix = case['id']
        replies.append(envelope({
            'decision': 'STOP' if prefix == 'J01' else 'REQUEST_DETAILS',
            'hypothesis': 'POSSIBLE_ACCOUNT_BOUNDARY' if prefix == 'J01' else 'UNRESOLVED',
            'evidence_ids': [case['schema']['properties']['evidence_ids']['items']['enum'][0]],
            'reason': 'Synthetic plumbing response.', 'expected_evidence': 'Synthetic plumbing response.',
        }))
    return replies


class FakeTransport:
    def __init__(self, replies=None, count=100):
        self.replies = iter(fake_replies() if replies is None else replies)
        self.sent = []
        self.count = count

    def post(self, route, body):
        self.sent.append((route, copy.deepcopy(body)))
        if route == '/responses/input_tokens':
            return {'object': 'response.input_tokens', 'input_tokens': self.count}, {}
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        return reply, {}


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden'))
        self.bind = patch.object(socket.socket, 'bind', side_effect=AssertionError('network forbidden'))
        self.network.start()
        self.bind.start()
        self.addCleanup(self.network.stop)
        self.addCleanup(self.bind.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / 'result'

    def test_four_calls_reservation_before_send_and_no_restart(self):
        transport = FakeTransport()
        post = transport.post
        def checked(route, body):
            if route == '/responses':
                events = [json.loads(line) for line in (self.out/'events.jsonl').read_text().splitlines()]
                self.assertEqual(events[-1]['kind'], 'model_attempt')
                self.assertEqual(events[-1]['request_sha256'], p.digest(body))
            return post(route, body)
        with patch.object(transport, 'post', checked):
            result = p.run(transport, self.out, offline=True)
        self.assertEqual(result['status'], 'COMPLETED_SEMANTIC_REVIEW_PENDING')
        self.assertEqual(len(result['results']), 4)
        self.assertEqual([path for path, _ in transport.sent],
                         ['/responses/input_tokens']*4 + ['/responses']*4)
        self.assertEqual(result['results'][1]['reason_support'], 'PENDING_AI_REVIEW')
        with self.assertRaises(FileExistsError):
            p.run(transport, self.out, offline=True)
        self.assertEqual(len(transport.sent), 8)
        p.verify_journal(self.out/'events.jsonl')

    def test_selected_inputs_roles_and_schema_are_exact_and_gold_is_not_sent(self):
        inputs = p.read(p.ROOT/'inputs.json')
        source = p.read(p.PROJECT/'tools/gpt_oss_pilot_a100/cases.json')
        self.assertEqual([case['id'] for case in inputs], ['technical', 'J01', 'E02', 'E04'])
        for case, index in zip(inputs[1:], (0, 4, 6), strict=True):
            self.assertEqual(case['messages'], source[index]['messages'])
            self.assertEqual(case['schema'], source[index]['schema'])
            request = p.payload(case)
            self.assertEqual([msg['role'] for msg in request['input']], ['developer', 'user'])
            self.assertEqual([msg['content'] for msg in request['input']],
                             [msg['content'] for msg in case['messages']])
            wire_schema = copy.deepcopy(case['schema'])
            wire_schema['properties']['evidence_ids'].pop('uniqueItems')
            self.assertEqual(request['text']['format']['schema'], wire_schema)
            self.assertFalse({'tools', 'previous_response_id', 'conversation', 'gold',
                              'seed', 'temperature', 'top_p', 'include'} & request.keys())
            self.assertEqual(request['model'], p.MODEL)
            self.assertFalse(request['store'])
            self.assertEqual(request['truncation'], 'disabled')
        with patch.object(p, 'read', side_effect=AssertionError('payload read a file')):
            p.payload(inputs[1])

    def test_budget_and_input_count_block_before_generation(self):
        with patch.object(p, 'TOTAL_NANO', 1):
            with self.assertRaisesRegex(p.Stop, 'four-call budget'):
                p.run(FakeTransport(), self.out, offline=True)
        self.assertFalse(self.out.exists())
        transport = FakeTransport(count=p.INPUT_CAP+1)
        result = p.run(transport, self.out, offline=True)
        self.assertEqual(result['status'], 'input_count_unverified_or_over_cap')
        self.assertFalse(any(path == '/responses' for path, _ in transport.sent))
        self.assertLessEqual(4*p.MAX_RESERVATION, 1_000_000_000)

    def test_semantically_wrong_valid_response_does_not_stop_other_cases(self):
        replies = fake_replies()
        wrong = json.loads(replies[1]['output'][1]['content'][0]['text'])
        wrong.update(decision='STOP', hypothesis='REJECTED')
        replies[1] = envelope(wrong)
        result = p.run(FakeTransport(replies), self.out, offline=True)
        self.assertEqual(len(result['results']), 4)
        self.assertFalse(result['results'][1]['hypothesis_correct'])

    def test_timeout_and_http_errors_have_no_retry(self):
        for index, error in enumerate((TimeoutError(), p.ProviderFailure(401, 'auth'),
                                       p.ProviderFailure(429, 'quota'), p.ProviderFailure(403, 'policy'))):
            transport = FakeTransport([error])
            result = p.run(transport, Path(self.tmp.name)/str(index), offline=True)
            self.assertEqual(sum(path == '/responses' for path, _ in transport.sent), 1)
            self.assertEqual(len(result['results']), 0)
            self.assertTrue(result['status'].startswith(('HTTP_', 'TIMEOUT_')))

    def test_real_client_alarm_stops_a_blocking_fake_count_without_generation(self):
        transport = FakeTransport()
        def blocked(route, body):
            transport.sent.append((route, body))
            time.sleep(0.1)
            raise AssertionError('deadline did not interrupt fake I/O')
        with patch.object(p, 'TIMEOUT', 0.01), patch.object(transport, 'post', blocked):
            result = p.run(transport, self.out, offline=True)
        self.assertEqual(result['status'], 'TIMEOUT_PROVIDER_COMPLETION_UNKNOWN')
        self.assertEqual([path for path, _ in transport.sent], ['/responses/input_tokens'])

    def test_policy_refusal_truncation_empty_and_invalid_json_stop(self):
        variants = []
        refused = fake_replies()[0]
        refused['output'][1]['content'] = [{'type': 'refusal', 'refusal': 'Synthetic refusal'}]
        variants.append((refused, 'policy_refusal'))
        truncated = fake_replies()[0]
        truncated.update(status='incomplete', incomplete_details={'reason': 'max_output_tokens'})
        variants.append((truncated, 'token_truncated'))
        empty = fake_replies()[0]
        empty['output'][1]['content'][0]['text'] = ''
        variants.append((empty, 'empty_final'))
        malformed = fake_replies()[0]
        malformed['output'][1]['content'][0]['text'] = '{'
        variants.append((malformed, 'technical_output_error'))
        for index, (reply, expected) in enumerate(variants):
            transport = FakeTransport([reply])
            result = p.run(transport, Path(self.tmp.name)/str(index), offline=True)
            self.assertEqual(result['status'], expected)
            self.assertEqual(sum(path == '/responses' for path, _ in transport.sent), 1)

    def test_technical_control_mismatch_stops(self):
        transport = FakeTransport([envelope({'status': 'wrong', 'value': 42})])
        result = p.run(transport, self.out, offline=True)
        self.assertEqual(result['status'], 'technical_output_error')
        self.assertEqual(len(result['results']), 0)

    def test_reference_ids_lengths_and_duplicate_ids_are_checked(self):
        case = p.read(p.ROOT/'inputs.json')[1]
        valid = json.loads(fake_replies()[1]['output'][1]['content'][0]['text'])
        for bad in (dict(valid, evidence_ids=['unknown']), dict(valid, reason='x'*161),
                    dict(valid, evidence_ids=valid['evidence_ids']*2)):
            with self.assertRaisesRegex(p.Stop, 'technical_output_error'):
                p.final_response(envelope(bad), case['schema'])

    def test_identity_and_observed_token_count_mismatch_stop(self):
        for index, patch_values in enumerate(({'model': 'another-model'},
                                             {'service_tier': 'priority'},
                                             {'usage': {'input_tokens': 101, 'output_tokens': 10}})):
            reply = fake_replies()[0]
            reply.update(patch_values)
            transport = FakeTransport([reply])
            result = p.run(transport, Path(self.tmp.name)/str(index), offline=True)
            self.assertNotEqual(result['status'], 'COMPLETED_SEMANTIC_REVIEW_PENDING')
            self.assertEqual(sum(path == '/responses' for path, _ in transport.sent), 1)

    def test_pricing_is_additive_only_across_disjoint_token_categories(self):
        reply = fake_replies()[0]
        reply['usage']['input_tokens_details'] = {'cached_tokens': 20, 'cache_write_tokens': 30}
        value = p.usage_cost(reply, 100)
        self.assertAlmostEqual(value['cost_usd'], (50*2000 + 20*100 + 30*2500 + 25*10000)/1e9)
        del reply['usage']['input_tokens_details']['cache_write_tokens']
        self.assertEqual(p.usage_cost(reply,100)['cost_kind'], 'usage_based_upper_bound')

    def test_transport_has_one_post_timeout_fixed_host_and_no_redirect(self):
        key = 'synthetic-credential-for-test'
        transport = p.ResponsesTransport(key)
        response = Mock()
        response.read.return_value = b'{"object":"response.input_tokens","input_tokens":100}'
        response.headers = {'x-request-id': 'req-synthetic'}
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value = response
        transport.opener = opener
        body = p.count_payload(p.payload(p.read(p.ROOT/'inputs.json')[0]))
        result, metadata = transport.post('/responses/input_tokens', body)
        self.assertEqual(result['input_tokens'],100)
        self.assertEqual(metadata['request_id'],'req-synthetic')
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url,'https://api.openai.com/v1/responses/input_tokens')
        self.assertEqual(request.get_method(),'POST')
        self.assertEqual(opener.open.call_args.kwargs, {'timeout':120})
        self.assertNotIn(key, request.data.decode())
        self.assertIsNone(p.NoRedirect().redirect_request(None,None,302,'',{},'https://example.invalid'))
        opener.open.reset_mock()
        opener.open.side_effect = urllib.error.HTTPError(request.full_url,401,'unsafe credential',{},io.BytesIO(b'key'))
        with self.assertRaises(p.ProviderFailure) as caught:
            transport.post('/responses/input_tokens',body)
        self.assertEqual(caught.exception.status,401)
        self.assertEqual(opener.open.call_count,1)

    def test_missing_key_stops_before_transport_construction(self):
        with (patch.object(p.sys, 'argv', ['pilot', 'live']),
              patch.dict(p.os.environ, {}, clear=True),
              patch.object(p, 'ResponsesTransport', side_effect=AssertionError('unexpected transport')),
              patch('sys.stdout', new_callable=io.StringIO) as output):
            p.main()
        self.assertEqual(json.loads(output.getvalue()), {'status': 'BLOCKED_NO_KEY', 'production_calls': 0})

    def test_bearer_is_not_written_to_result_journal(self):
        key = 'sk-synthetic-only-not-an-api-key'
        replies = fake_replies()
        replies[0]['output'][0]['summary'] = [{'text': key}]
        result = p.run(FakeTransport(replies), self.out, secret=key, offline=True)
        self.assertNotIn(key,(self.out/'events.jsonl').read_text())
        self.assertNotIn(key,json.dumps(result))
        self.assertIn('[REDACTED]',(self.out/'events.jsonl').read_text())
