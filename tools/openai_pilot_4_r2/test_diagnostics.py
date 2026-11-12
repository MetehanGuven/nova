"""Targeted tests for r2 error receipts and the schema transport adaptation."""
import copy
import hashlib
import io
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

from tools.openai_pilot_4 import pilot as old
from tools.openai_pilot_4_r2 import pilot as p
from tools.openai_pilot_4_r2.test_pilot import FakeTransport


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden'))
        self.bind = patch.object(socket.socket, 'bind', side_effect=AssertionError('network forbidden'))
        self.network.start()
        self.bind.start()
        self.addCleanup(self.network.stop)
        self.addCleanup(self.bind.stop)

    def test_http_error_fields_request_id_and_secret_redaction(self):
        key = 'sk-synthetic-credential-123456'
        body = json.dumps({'error': {
            'message': 'Invalid schema; ' + key + ' Bearer other-secret-token',
            'type': 'invalid_request_error', 'code': 'invalid_json_schema',
            'param': 'text.format.schema',
        }}).encode()
        error = urllib.error.HTTPError('https://api.openai.com/v1/responses/input_tokens', 400,
                                      'bad request', {'x-request-id': 'req-test-failure'}, io.BytesIO(body))
        transport = p.ResponsesTransport(key)
        transport.opener = MagicMock()
        transport.opener.open.side_effect = error
        with self.assertRaises(p.ProviderFailure) as caught:
            transport.post('/responses/input_tokens', {'model': p.MODEL})
        receipt = caught.exception.diagnostics
        self.assertEqual(receipt['request_id'], 'req-test-failure')
        self.assertEqual(receipt['error']['type'], 'invalid_request_error')
        self.assertEqual(receipt['error']['code'], 'invalid_json_schema')
        self.assertEqual(receipt['error']['param'], 'text.format.schema')
        self.assertEqual(receipt['body_prefix_sha256'], hashlib.sha256(body).hexdigest())
        self.assertNotIn(key, json.dumps(receipt))
        self.assertNotIn('other-secret-token', json.dumps(receipt))
        self.assertEqual(transport.opener.open.call_count, 1)

    def test_non_json_missing_fields_and_oversize_error_are_not_invented(self):
        for raw, expected in ((b'<html>private text</html>', 'unreadable_or_non_json'),
                              (b'{"error":{"message":"bad"}}', 'json_error_fields'),
                              (b'x'*65537, 'oversize')):
            with self.subTest(expected=expected):
                error = urllib.error.HTTPError('https://api.openai.com/v1/responses', 400, '', None, io.BytesIO(raw))
                receipt = p.http_error_details(error, '')
                self.assertEqual(receipt['body_status'], expected)
                self.assertIsNone(receipt['request_id'])
                self.assertIsNone(receipt['error']['code'])
                self.assertIsNone(receipt['error']['param'])
                self.assertNotIn('private text', json.dumps(receipt))

    def test_only_wire_uniqueness_keyword_changes_and_local_duplicate_rejection_stays(self):
        self.assertEqual((p.ROOT/'inputs.json').read_bytes(), (old.ROOT/'inputs.json').read_bytes())
        self.assertEqual((p.ROOT/'gold.json').read_bytes(), (old.ROOT/'gold.json').read_bytes())
        for case in p.read(p.ROOT/'inputs.json'):
            before, after = old.payload(case), p.payload(case)
            self.assertEqual(before['input'], after['input'])
            if case['id'] != 'technical':
                self.assertIs(before['text']['format']['schema']['properties']['evidence_ids'].pop('uniqueItems'), True)
                valid = {'decision': 'STOP', 'hypothesis': 'REJECTED', 'reason': 'Synthetic.',
                         'expected_evidence': 'Synthetic.', 'evidence_ids': [
                             case['schema']['properties']['evidence_ids']['items']['enum'][0]]*2}
                with self.assertRaises(p.Stop):
                    p.validate_json(valid, case['schema'])
            self.assertEqual(before, after)
        self.assertEqual((old.MODEL, old.INPUT_CAP, old.OUTPUT_CAP, old.CALL_CAP, old.TIMEOUT, old.TOTAL_NANO),
                         (p.MODEL, p.INPUT_CAP, p.OUTPUT_CAP, p.CALL_CAP, p.TIMEOUT, p.TOTAL_NANO))

    def test_second_count_failure_keeps_provider_receipt_and_has_zero_generation(self):
        class CountFailure(FakeTransport):
            def post(self, route, body):
                if len(self.sent) == 1:
                    self.sent.append((route, copy.deepcopy(body)))
                    raise p.ProviderFailure(400, 'http_error', {'request_id': 'req-test-second',
                                                              'error': {'code': 'invalid_json_schema'}})
                return super().post(route, body)
        transport = CountFailure()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'run'
            result = p.run(transport, out, offline=True)
            self.assertEqual(result['status'], 'HTTP_400')
            rows = p.verify_journal(out/'events.jsonl')
            self.assertEqual(sum(x['kind']=='input_count_attempt' for x in rows), 2)
            self.assertEqual(sum(x['kind']=='model_attempt' for x in rows), 0)
            stopped = next(x for x in rows if x['kind']=='stopped')
            self.assertEqual(stopped['provider_error']['request_id'], 'req-test-second')
            with self.assertRaises(FileExistsError):
                p.run(transport, out, offline=True)
        self.assertEqual(len(transport.sent), 2)

    def test_old_failed_journal_binding_and_new_output_directory(self):
        self.assertEqual(hashlib.sha256(p.PRIOR_JOURNAL.read_bytes()).hexdigest(), p.PRIOR_SHA256)
        self.assertEqual(len([x for x in p.verify_journal(p.PRIOR_JOURNAL) if x['kind']=='model_attempt']), 0)
        self.assertNotEqual(p.RESULTS, old.RESULTS)
        self.assertEqual(p.RESULTS.name, 'live-r2')
        self.assertFalse(p.RESULTS.exists())
