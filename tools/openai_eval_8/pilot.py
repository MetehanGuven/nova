"""Eight independent synthetic classifications; importing/checking never sends requests.

The r2 transport, payload, error redaction, deadlines, journal and local schema
validator are reused unchanged. Gold is used only after a final response exists.
"""
import argparse
import copy
import getpass
import hashlib
import json
import os
from pathlib import Path
import time
import warnings

from tools.openai_pilot_4_r2 import pilot as r2

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
RESULTS = PROJECT / 'docs/OPENAI_EVAL_8/live-01'
CALL_CAP = 8
ORDER = tuple(f'V{i:02}' for i in range(1, 9))
RESERVATION = CALL_CAP * r2.MAX_RESERVATION


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def audit_inputs(cases):
    """Check referential integrity and lossless joined views, never derive labels."""
    original = r2.read(r2.ROOT / 'inputs.json')[2]  # Frozen E02 system/schema.
    if tuple(c['id'] for c in cases) != ORDER:
        raise r2.Stop('case order changed')
    for case in cases:
        if (len(case['messages']) != 2 or case['messages'][0] != original['messages'][0]
                or case['messages'][1]['role'] != 'user'):
            raise r2.Stop('system or message contract changed')
        context = json.loads(case['messages'][1]['content'])
        if set(context) != {'selected_record', 'access_time', 'observations', 'joined_observations'}:
            raise r2.Stop('unexpected context metadata')
        observations = context['observations']
        by_id = {o['evidence_id']: o for o in observations}
        if len(by_id) != len(observations):
            raise r2.Stop('duplicate source evidence')
        schema = copy.deepcopy(case['schema'])
        ids = schema['properties']['evidence_ids']['items'].pop('enum')
        original_schema = copy.deepcopy(original['schema'])
        original_schema['properties']['evidence_ids']['items'].pop('enum')
        if schema != original_schema or ids != list(by_id):
            raise r2.Stop('schema changed beyond evidence ID enum')
        reference = by_id[context['selected_record']['reference_evidence_id']]
        if (reference['type'] != 'object_access'
                or reference['record_key'] != {'state': 'observed', 'value': context['selected_record']['key']}
                or reference['owner_subject'] != {'state': 'observed', 'value': 'A'}):
            raise r2.Stop('selected reference unsupported')
        expected_joins = []
        for link in observations:
            if link['type'] != 'identity_object_link':
                continue
            identity, obj = by_id[link['identity_id']], by_id[link['object_id']]
            if (identity['type'] != 'identity' or obj['type'] != 'object_access'
                    or link['basis'] != 'observed_request_session'
                    or not identity['session_id'] == obj['session_id'] == link['session_id']
                    or not identity['profile'] == obj['profile'] == link['profile']
                    or obj['request_id'] != link['request_id']):
                raise r2.Stop('explicit identity/request link inconsistent')
            expected_joins.append({
                'object_id': obj['evidence_id'], 'link_evidence_ids': [link['evidence_id']],
                'binding': {'state': 'observed', 'basis': link['basis'],
                            'identity_id': identity['evidence_id'], 'source': link['source']},
                'identity': {k: identity[k] for k in ('authenticated', 'subject')},
                'object': {k: obj[k] for k in ('http_status', 'record_present', 'record_key', 'owner_subject')},
            })
        if context['joined_observations'] != expected_joins:
            raise r2.Stop('joined view adds or changes source facts')
        # Fields in user content are observations, never local score or candidate hints.
        def inspect(value):
            if isinstance(value, dict):
                if set(value) & {'gold', 'expected', 'expected_decision', 'hypothesis',
                                 'decision', 'rubric', 'candidate_list', 'previous_response'}:
                    raise r2.Stop('evaluation metadata in context')
                for child in value.values():
                    inspect(child)
            elif isinstance(value, list):
                for child in value:
                    inspect(child)
        inspect(context)


def validate_package():
    r2.validate_package()
    manifest = r2.read(ROOT / 'MANIFEST.json')
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*')
              if p.is_file() and p.name != 'MANIFEST.json' and '__pycache__' not in p.parts}
    if actual != set(manifest['files']):
        raise r2.Stop('package file list mismatch')
    for relative, expected in manifest['files'].items():
        path = ROOT / relative
        if path.is_symlink() or sha(path) != expected:
            raise r2.Stop('package hash mismatch')
    for relative, expected in manifest['source_files'].items():
        path = PROJECT / relative
        if path.is_symlink() or sha(path) != expected:
            raise r2.Stop('reused source or reviewed lineage changed')
    cases = r2.read(ROOT / 'inputs.json')
    audit_inputs(cases)
    frozen = r2.read(ROOT / 'FREEZE.json')
    for case in cases:
        if frozen['requests'][case['id']] != r2.digest(r2.payload(case)):
            raise r2.Stop('frozen request mismatch')
    settings = r2.read(ROOT / 'SETTINGS.json')
    if (settings['generation_calls'] != CALL_CAP or tuple(settings['order']) != ORDER
            or settings['generation_reservation_nano_usd'] != RESERVATION
            or RESERVATION > r2.TOTAL_NANO):
        raise r2.Stop('eight-call reservation invalid')
    return r2.digest(manifest)


def label_metrics(result, expected):
    """Label checks are deliberately separate from pending semantic review."""
    h, d = result['hypothesis'], result['decision']
    return {
        'decision_correct': d == expected['decision'],
        'hypothesis_correct': h == expected['hypothesis'],
        'unsupported_possible_label': h == 'POSSIBLE_ACCOUNT_BOUNDARY' and h != expected['hypothesis'],
        'false_rejection_label': h == 'REJECTED' and h != expected['hypothesis'],
        'unnecessary_abstention_label': (h == 'UNRESOLVED' or d == 'REQUEST_DETAILS')
                                      and expected['hypothesis'] != 'UNRESOLVED',
        'wrong_stop': d == 'STOP' and expected['decision'] != 'STOP',
        'wrong_request_details': d == 'REQUEST_DETAILS' and expected['decision'] != 'REQUEST_DETAILS',
        'reason_support': 'PENDING_AI_REVIEW', 'evidence_support': 'PENDING_AI_REVIEW',
        'information_request_support': 'PENDING_AI_REVIEW', 'human_expert_review': 'PENDING',
    }


def run(transport, out, *, secret='', offline=False):
    binding = validate_package()
    cases = r2.read(ROOT / 'inputs.json')
    os.umask(0o077)
    journal = r2.Journal(Path(out))  # Creation is the permanent one-use lock, no resume.
    status, reports = 'BLOCKED', []
    counts_attempted = counts_completed = attempts = responses = 0
    try:
        journal.append('started', offline=offline, model=r2.MODEL, package_sha256=binding,
                       order=list(ORDER), budget_usd=1, generation_calls_max=CALL_CAP,
                       maximum_generation_reservation_usd=RESERVATION / 1e9,
                       schema_transport_adaptation='same r2: remove evidence_ids.uniqueItems on wire only',
                       human_expert_review='PENDING', actual_invoice_verified=False)
        counts = []
        # Count all eight before sending even one generation. A metadata failure stops the run.
        for case in cases:
            validate_package()
            body = r2.count_payload(r2.payload(case))
            if secret and secret in json.dumps(body, ensure_ascii=False):
                raise r2.Stop('credential detected in payload')
            journal.append('input_count_attempt', case_id=case['id'], request=body,
                           request_sha256=r2.digest(body))
            counts_attempted += 1
            with r2.hard_timeout(r2.TIMEOUT):
                count, metadata = transport.post('/responses/input_tokens', body)
            counts_completed += 1
            saved_count = r2.safe(count, secret)
            journal.append('input_count_response', case_id=case['id'], response=saved_count,
                           response_sha256=r2.digest(saved_count), metadata=r2.safe(metadata, secret))
            n = count.get('input_tokens')
            if count.get('object') != 'response.input_tokens' or type(n) is not int or not 0 < n <= r2.INPUT_CAP:
                raise r2.Stop('input_count_unverified_or_over_cap')
            counts.append(n)
        counted_reserve = sum(n * r2.WRITE_NANO + r2.OUTPUT_CAP * r2.OUTPUT_NANO for n in counts)
        if counted_reserve > RESERVATION or counted_reserve > r2.TOTAL_NANO:
            raise r2.Stop('eight-call budget cannot be reserved')
        journal.append('budget_reserved', conservative_nano_usd=RESERVATION,
                       counted_input_max_output_nano_usd=counted_reserve,
                       metadata_requests_separate=True, actual_invoice_verified=False)
        for index, (case, counted) in enumerate(zip(cases, counts, strict=True)):
            validate_package()
            body = r2.payload(case)
            if secret and secret in json.dumps(body, ensure_ascii=False):
                raise r2.Stop('credential detected in payload')
            # fsync before sending: an uncertain send consumes this attempt forever.
            journal.append('model_attempt', index=index, case_id=case['id'], request=body,
                           request_sha256=r2.digest(body), reserved_nano_usd=r2.MAX_RESERVATION,
                           input_tokens_counted=counted, timeout_seconds=r2.TIMEOUT)
            attempts += 1
            started = time.monotonic()
            with r2.hard_timeout(r2.TIMEOUT):
                response, metadata = transport.post('/responses', body)
            responses += 1
            saved_response = r2.safe(response, secret)
            journal.append('model_response', index=index, case_id=case['id'],
                           seconds=time.monotonic() - started,
                           response=saved_response, response_sha256=r2.digest(saved_response),
                           metadata=r2.safe(metadata, secret))
            # Save billed usage even if the final is incomplete/refused/invalid. Never retry it.
            cost = r2.usage_cost(response, counted)
            journal.append('usage', case_id=case['id'], **r2.safe(cost, secret))
            result = r2.final_response(response, case['schema'])
            validate_package()
            expected = r2.read(ROOT / 'expectations.json')['cases'][case['id']]
            row = {'case_id': case['id'], 'technical_json': True, 'final': result,
                   **cost, **label_metrics(result, expected)}
            reports.append(r2.safe(row, secret))
            journal.append('evaluation', **r2.safe(row, secret))
            # Wrong labels or reasoning do not gate the other independent contexts.
        status = 'COMPLETED_SEMANTIC_REVIEW_PENDING'
    except r2.ProviderFailure as exc:
        status = 'HTTP_' + str(exc.status)
        journal.append('stopped', reason=status, provider_error=r2.safe(exc.diagnostics, secret))
    except TimeoutError:
        status = 'TIMEOUT_PROVIDER_COMPLETION_UNKNOWN'
        journal.append('stopped', reason=status, billing_completion_unknown=True)
    except (Exception, KeyboardInterrupt) as exc:
        status = str(exc) if type(exc) is r2.Stop else type(exc).__name__
        journal.append('stopped', reason=r2.safe(status, secret))
    finally:
        journal.append('finished', status=status, completed_evaluations=len(reports),
                       metadata_attempts=counts_attempted, metadata_responses=counts_completed,
                       generation_attempts=attempts, generation_responses=responses,
                       full_success=False, semantic_review='PENDING_AI_REVIEW',
                       actual_invoice_verified=False, human_expert_review='PENDING')
        journal.close()
    r2.verify_journal(Path(out) / 'events.jsonl')
    return {'status': status, 'results': reports, 'offline': offline,
            'metadata_attempts': counts_attempted, 'generation_attempts': attempts,
            'result_directory': str(out), 'full_success': False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['check', 'live'])
    parser.add_argument('--prompt-key', action='store_true', help='Hidden terminal entry into process environment only')
    args = parser.parse_args()
    binding = validate_package()
    if args.mode == 'check':
        print(json.dumps({'status': 'OFFLINE_PREPARED_NOT_RUN', 'package_sha256': binding,
                          'generation_calls': CALL_CAP, 'metadata_requests_max': CALL_CAP,
                          'maximum_generation_reservation_usd': RESERVATION / 1e9,
                          'actual_input_counts': 'PENDING_LIVE_METADATA',
                          'result_directory_must_not_exist': str(RESULTS)}))
        return
    if RESULTS.exists():
        raise r2.Stop('one-use result directory exists; no retry or resume')
    if os.environ.get('OPENAI_BASE_URL'):
        raise r2.Stop('custom API base URL is outside this evaluation')
    if args.prompt_key and not r2.env_api_key('OPENAI_API_KEY'):
        # Refuse getpass's echoing fallback instead of risking visible secret entry.
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            value = getpass.getpass('OpenAI API key (hidden, process environment only): ')
        os.environ['OPENAI_API_KEY'] = value
        del value
    key = r2.env_api_key('OPENAI_API_KEY')
    if not key:
        print(json.dumps({'status': 'BLOCKED_NO_KEY', 'generation_attempts': 0}))
        return
    print(json.dumps(run(r2.ResponsesTransport(key), RESULTS, secret=key), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
