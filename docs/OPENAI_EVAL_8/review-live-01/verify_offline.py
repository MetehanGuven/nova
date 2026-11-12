"""Read-only verification of the completed run. Stdlib only; no transport imports.

Prints mechanical checks, not a semantic verdict. Does not execute pilot code,
send requests, write results, or modify any frozen fixture.
"""
import copy
from collections import Counter
from decimal import Decimal
import hashlib
import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[3]
PACKAGE = PROJECT / 'tools/openai_eval_8'
JOURNAL = PROJECT / 'docs/OPENAI_EVAL_8/live-01/events.jsonl'


def load(path):
    return json.loads(Path(path).read_text())


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def digest(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    return hashlib.sha256(text.encode()).hexdigest()


def schema_check(value, schema):
    kind = schema['type']
    types = {'object': dict, 'array': list, 'string': str}
    assert type(value) is types[kind]
    if 'enum' in schema:
        assert value in schema['enum']
    if kind == 'object':
        assert set(value) == set(schema['required']) == set(schema['properties'])
        for name, sub in schema['properties'].items():
            schema_check(value[name], sub)
    elif kind == 'array':
        assert schema['minItems'] <= len(value) <= schema['maxItems']
        if schema.get('uniqueItems'):
            assert len({digest(v) for v in value}) == len(value)
        for item in value:
            schema_check(item, schema['items'])
    elif kind == 'string':
        assert schema.get('minLength', 0) <= len(value) <= schema.get('maxLength', len(value))


def unique(pairs):
    out = dict(pairs)
    assert len(out) == len(pairs)
    return out


def compare(a, b, path=''):
    if type(a) is not type(b):
        return [path]
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return [path]
        return [p for k in a for p in compare(a[k], b[k], path + '/' + k)]
    if isinstance(a, list):
        if len(a) != len(b):
            return [path]
        return [p for i in range(len(a)) for p in compare(a[i], b[i], path + '/' + str(i))]
    return [] if a == b else [path]


def main():
    manifest = load(PACKAGE / 'MANIFEST.json')
    actual = {p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob('*')
              if p.is_file() and p.name != 'MANIFEST.json' and '__pycache__' not in p.parts}
    assert actual == set(manifest['files'])
    for name, expected in manifest['files'].items():
        assert not (PACKAGE / name).is_symlink() and sha(PACKAGE / name) == expected
    for name, expected in manifest['source_files'].items():
        assert not (PROJECT / name).is_symlink() and sha(PROJECT / name) == expected
    preparation = load(PROJECT / 'docs/OPENAI_EVAL_8/PREPARATION.json')
    assert preparation['manifest_sha256'] == sha(PACKAGE / 'MANIFEST.json')
    assert preparation['canonical_package_identity'] == digest(manifest)
    frozen = load(PACKAGE / 'FREEZE.json')
    for name, expected in frozen['frozen_files'].items():
        assert sha(PACKAGE / name) == expected
    preserved = load(Path(__file__).parent / 'PRESERVED_HASHES.json')
    for name, expected in preserved.items():
        assert sha(PROJECT / name) == expected

    rows = [json.loads(line, object_pairs_hook=unique) for line in JOURNAL.read_text().splitlines()]
    previous = None
    for seq, original in enumerate(rows):
        row = dict(original)
        claimed = row.pop('sha256')
        assert row['seq'] == seq and row['previous_sha256'] == previous
        assert digest(row) == claimed
        previous = claimed
        for name in ('request', 'response'):
            if name in row:
                assert digest(row[name]) == row[name + '_sha256']
    order = [f'V{i:02}' for i in range(1, 9)]
    expected_kinds = (['started'] + ['input_count_attempt', 'input_count_response'] * 8
                      + ['budget_reserved'] + ['model_attempt', 'model_response', 'usage', 'evaluation'] * 8
                      + ['finished'])
    assert [r['kind'] for r in rows] == expected_kinds
    assert rows[0]['package_sha256'] == digest(manifest) and rows[0]['offline'] is False
    assert rows[0]['order'] == order
    assert rows[-1]['status'] == 'COMPLETED_SEMANTIC_REVIEW_PENDING'
    for name in ('metadata_attempts', 'metadata_responses', 'generation_attempts', 'generation_responses',
                 'completed_evaluations'):
        assert rows[-1][name] == 8
    by_kind = {kind: [r for r in rows if r['kind'] == kind] for kind in set(expected_kinds)}
    for kind in ('input_count_attempt', 'input_count_response', 'model_attempt', 'model_response', 'usage', 'evaluation'):
        assert [r['case_id'] for r in by_kind[kind]] == order

    cases = load(PACKAGE / 'inputs.json')
    gold = load(PACKAGE / 'expectations.json')['cases']
    settings = load(PACKAGE / 'SETTINGS.json')
    original_system = load(PROJECT / 'tools/openai_pilot_4_r2/inputs.json')[2]['messages'][0]
    totals = Counter()
    seconds, cost = Decimal(0), 0
    review = []
    request_ids = []
    for index, case in enumerate(cases):
        cid = case['id']
        assert cid == order[index] and case['messages'][0] == original_system
        wire_schema = copy.deepcopy(case['schema'])
        wire_schema['properties']['evidence_ids'].pop('uniqueItems')
        expected = {
            'model': 'gpt-6.1-sol',
            'input': [{'role': 'developer' if m['role'] == 'system' else m['role'], 'content': m['content']}
                      for m in case['messages']],
            'text': {'format': {'type': 'json_schema', 'name': 'synthetic_review', 'strict': True,
                                'schema': wire_schema}},
            'reasoning': {'effort': 'medium'}, 'max_output_tokens': 8192,
            'service_tier': 'default', 'store': False, 'stream': False, 'truncation': 'disabled',
            'prompt_cache_options': {'mode': 'implicit', 'ttl': '30m'},
        }
        attempt = by_kind['model_attempt'][index]
        assert attempt['request'] == expected and frozen['requests'][cid] == digest(expected)
        assert attempt['reserved_nano_usd'] == 121920000 and attempt['timeout_seconds'] == 120
        count_attempt = by_kind['input_count_attempt'][index]
        assert count_attempt['request'] == {k: expected[k] for k in ('model', 'input', 'text', 'reasoning', 'truncation')}
        counted = by_kind['input_count_response'][index]['response']
        assert counted['object'] == 'response.input_tokens'
        response_row = by_kind['model_response'][index]
        response = response_row['response']
        assert response['status'] == 'completed' and response['model'] == 'gpt-6.1-sol'
        assert response['service_tier'] == 'default' and not response.get('error')
        assert not response.get('incomplete_details')
        assert all(o['type'] in ('message', 'reasoning') for o in response['output'])
        messages = [o for o in response['output'] if o['type'] == 'message']
        assert len(messages) == 1
        message = messages[0]
        assert message['role'] == 'assistant' and message['status'] == 'completed'
        assert message['content'] and all(p['type'] == 'output_text' for p in message['content'])
        final = json.loads(''.join(p['text'] for p in message['content']), object_pairs_hook=unique)
        schema_check(final, case['schema'])
        assert final == by_kind['evaluation'][index]['final']
        assert final['decision'] == gold[cid]['decision'] and final['hypothesis'] == gold[cid]['hypothesis']
        usage = response['usage']
        assert usage == by_kind['usage'][index]['usage'] == by_kind['evaluation'][index]['usage']
        assert usage['input_tokens'] == counted['input_tokens'] == attempt['input_tokens_counted']
        assert 0 < usage['input_tokens'] <= 16000 and 0 <= usage['output_tokens'] <= 8192
        assert usage['total_tokens'] == usage['input_tokens'] + usage['output_tokens']
        detail = usage['input_tokens_details']
        cached, written = detail['cached_tokens'], detail['cache_write_tokens']
        assert cached >= 0 and written >= 0 and cached + written <= usage['input_tokens']
        assert detail['cache_write_tokens_details'] == {'ttl_30m_tokens': written, 'ttl_12h_tokens': 0}
        ordinary = usage['input_tokens'] - cached - written
        reasoning = usage['output_tokens_details']['reasoning_tokens']
        assert 0 <= reasoning <= usage['output_tokens']
        nano = ordinary * 2000 + cached * 100 + written * 2500 + usage['output_tokens'] * 10000
        for record in (by_kind['usage'][index], by_kind['evaluation'][index]):
            assert Decimal(str(record['cost_usd'])) == Decimal(nano) / 10**9
            assert record['cost_kind'] == 'usage_based_estimate_not_invoice'
        elapsed = Decimal(str(response_row['seconds']))
        assert 0 < elapsed < 120
        seconds += elapsed
        cost += nano
        totals.update(input_tokens=usage['input_tokens'], ordinary_input=ordinary, cached_input=cached,
                      cache_write_30m=written, output_including_reasoning=usage['output_tokens'],
                      reasoning_included=reasoning)
        for record in (by_kind['input_count_response'][index], response_row):
            request_ids.append(record['metadata']['request_id'])
            assert len(record['metadata']['response_bytes_sha256']) == 64
        review.append({'case_id': cid, 'final': final, 'reason_characters': len(final['reason']),
                       'expected_evidence_characters': len(final['expected_evidence']),
                       'input_tokens': usage['input_tokens'], 'output_tokens_including_reasoning': usage['output_tokens'],
                       'reasoning_tokens_included': reasoning, 'client_generation_seconds': str(elapsed),
                       'cost_usd_estimate': str(Decimal(nano) / 10**9),
                       'request_sha256': attempt['request_sha256'], 'response_sha256': response_row['response_sha256']})
    assert len(request_ids) == len(set(request_ids)) == 16
    assert settings['generation_reservation_nano_usd'] == 975360000
    assert cost <= settings['generation_reservation_nano_usd'] <= 10**9
    contexts = {c['id']: json.loads(c['messages'][1]['content']) for c in cases}
    pair1 = compare(contexts['V01'], contexts['V02'])
    pair2 = compare(contexts['V03'], contexts['V07'])
    assert pair1 == ['/observations/6/permission']
    assert pair2 == ['/observations/4/record_present', '/joined_observations/1/object/record_present']
    return {
        'status': 'MECHANICAL_VERIFICATION_PASS_SEMANTICS_SEPARATE',
        'real_api_calls_in_this_verifier': 0,
        'manifest_file_sha256': sha(PACKAGE / 'MANIFEST.json'),
        'canonical_package_identity': digest(manifest), 'freeze_sha256': sha(PACKAGE / 'FREEZE.json'),
        'package_files_verified': len(manifest['files']), 'source_files_verified': len(manifest['source_files']),
        'snapshot_files_unchanged': len(preserved), 'journal_sha256': sha(JOURNAL),
        'journal_events': len(rows), 'journal_terminal_hash': previous, 'event_counts': dict(Counter(r['kind'] for r in rows)),
        'metadata_and_generation_request_ids_unique': True,
        'all_metadata_and_generation_json_hashes_verified': True,
        'request_matches_frozen_source_and_full_payload': True,
        'schema_adaptation': 'r2 system to developer; wire evidence_ids.uniqueItems removed only; original schema checked locally',
        'response_byte_hash_reverification': 'UNAVAILABLE: raw HTTP bytes were not retained; only parsed JSON and byte hash metadata exist',
        'source_authenticity_limit': 'Local hash chains and stored API envelopes, not independent provider attestation or invoice verification',
        'pair_differences': {'V01_V02': pair1, 'V03_V07': pair2},
        'tokens': dict(totals), 'generation_client_seconds_total': str(seconds),
        'metadata_and_total_run_elapsed_seconds': 'NOT_RECORDED',
        'generation_cost_usd_estimate': str(Decimal(cost) / 10**9),
        'pricing_basis': 'frozen SETTINGS.json dated 2026-11-06; no fresh network lookup in this offline audit',
        'invoice_verified': False, 'tax_fx_and_metadata_charges_verified': False,
        'human_expert_review': 'PENDING', 'cases': review,
    }


if __name__ == '__main__':
    print(json.dumps(main(), ensure_ascii=False, indent=2))
