"""Offline-first, 12-case evidence interpretation package for gpt-6.1-sol.

The only live transport is the already reviewed r2 Responses transport. This
module does not access a target, tools, a lab, or production Nova.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from bugbounty_ai.providers.credentials import env_api_key
from tools.openai_pilot_4_r2 import pilot as r2
from tools.gpt_oss_pilot_a100.gate_c_v2.model_adapter import Journal, digest, verify_journal
from tools.gpt_oss_pilot_a100.gate_c_v2.v2_controller import hard_timeout

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
RESULTS = PROJECT / 'docs/OPENAI_EVIDENCE_12/live-01'
MODEL = 'gpt-6.1-sol'
CASE_ORDER = [f'Q{i:02d}' for i in range(1, 13)]
INPUT_CAP = 12000
OUTPUT_CAP = 4096
CALL_CAP = 12
TIMEOUT = 120
INPUT_NANO = 2000
CACHED_NANO = 100
WRITE_NANO = 2500
OUTPUT_NANO = 10000
NANO_PER_USD = 1_000_000_000
MAX_CALL_NANO = INPUT_CAP * WRITE_NANO + OUTPUT_CAP * OUTPUT_NANO
MAX_GENERATION_NANO = CALL_CAP * MAX_CALL_NANO


class Stop(ValueError):
    """Fail-closed package or technical stop."""


def read(path: Path):
    return json.loads(path.read_text())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def actual_package_files():
    return {
        p.relative_to(ROOT).as_posix()
        for p in ROOT.rglob('*')
        if p.is_file() and p.name != 'MANIFEST.json' and '__pycache__' not in p.parts
    }


def payload(case):
    """Use the reviewed r2 request builder and change only the frozen output cap."""
    body = r2.payload(case)
    body['max_output_tokens'] = OUTPUT_CAP
    return body


def count_payload(body):
    return r2.count_payload(body)


def validate_package():
    manifest = read(ROOT / 'MANIFEST.json')
    if actual_package_files() != set(manifest['files']):
        raise Stop('package_file_list_mismatch')
    for relative, expected in manifest['files'].items():
        path = ROOT / relative
        if path.is_symlink() or sha256_bytes(path.read_bytes()) != expected:
            raise Stop('package_hash_mismatch:' + relative)
    for relative, expected in manifest['source_files'].items():
        path = PROJECT / relative
        if path.is_symlink() or not path.is_file() or sha256_bytes(path.read_bytes()) != expected:
            raise Stop('reused_source_changed:' + relative)

    # Validate the reused transport package itself, including its source binding.
    r2.validate_package()
    freeze = read(ROOT / 'FREEZE.json')
    for relative, expected in freeze['frozen_files'].items():
        if sha256_bytes((ROOT / relative).read_bytes()) != expected:
            raise Stop('frozen_input_hash_mismatch:' + relative)

    settings = read(ROOT / 'SETTINGS.json')
    if (settings['model'] != MODEL or settings['order'] != CASE_ORDER
        or settings['generation_calls_max'] != CALL_CAP
        or settings['input_cap_per_request'] != INPUT_CAP
        or settings['max_output_tokens_including_reasoning'] != OUTPUT_CAP
        or settings['timeout_seconds_per_request'] != TIMEOUT
        or settings['retry'] is not False or settings['fallback'] is not False
        or settings['resume'] is not False):
        raise Stop('settings_mismatch')
    if MAX_GENERATION_NANO != 851_520_000:
        raise Stop('reservation_calculation_mismatch')

    cases = read(ROOT / 'inputs.json')
    if [c.get('id') for c in cases] != CASE_ORDER:
        raise Stop('case_order_mismatch')
    gold = read(ROOT / 'expectations.json')['cases']
    if set(gold) != set(CASE_ORDER):
        raise Stop('gold_case_set_mismatch')
    source = read(PROJECT / 'tools/openai_pilot_4_r2/inputs.json')
    base = next(c for c in source if c['id'] == 'E02')
    original_system = base['messages'][0]['content']
    common_schema = copy.deepcopy(cases[0]['schema'])
    common_schema['properties']['evidence_ids']['items']['enum'] = []
    for case in cases:
        if set(case) != {'id', 'messages', 'schema'} or len(case['messages']) != 2:
            raise Stop('input_metadata_shape_mismatch')
        if case['messages'][0] != {'role': 'system', 'content': original_system}:
            raise Stop('system_prompt_changed')
        if case['messages'][1]['role'] != 'user':
            raise Stop('user_message_missing')
        schema = copy.deepcopy(case['schema'])
        schema['properties']['evidence_ids']['items']['enum'] = []
        if schema != common_schema:
            raise Stop('schema_not_common')
        user = json.loads(case['messages'][1]['content'])
        ids = [o['evidence_id'] for o in user['observations']]
        if len(ids) != len(set(ids)):
            raise Stop('duplicate_observation_ids')
        if case['schema']['properties']['evidence_ids']['items']['enum'] != ids:
            raise Stop('schema_evidence_ids_mismatch')
        if set(gold[case['id']]['decisive_evidence_ids']) - set(ids):
            raise Stop('gold_cites_missing_observation')
    return digest(manifest)


def generation_cost(response, counted_input):
    """Account usage independently from response/schema acceptance.

    A trustworthy usage record is priced even when it exceeds a frozen cap or
    disagrees with the pre-count; those conditions are returned as stop errors.
    Missing or malformed usage remains explicitly unknown instead of dropping
    the response or pretending an earlier subtotal is the total.
    """
    usage = response.get('usage') if isinstance(response, dict) else None
    record = {
        'usage': usage,
        'usage_status': 'INVALID_OR_MISSING',
        'charge_status': 'UNKNOWN',
        'usage_cost_estimate_usd': None,
        'cost_basis': 'unknown_usage_or_charge',
        'cost_control_error': None,
    }
    if not isinstance(usage, dict):
        record['cost_control_error'] = 'usage_missing'
        return record

    inp, out = usage.get('input_tokens'), usage.get('output_tokens')
    if type(inp) is not int or type(out) is not int or inp < 0 or out < 0:
        record['cost_control_error'] = 'usage_invalid_token_counts'
        return record

    details = usage.get('input_tokens_details')
    if details is None:
        details = {}
    if not isinstance(details, dict):
        record['cost_control_error'] = 'usage_invalid_cache_details'
        return record
    cache_names = ('cached_tokens', 'cache_write_tokens')
    supplied_cache_values = [details[name] for name in cache_names
                             if name in details and details[name] is not None]
    if any(type(value) is not int for value in supplied_cache_values):
        record['cost_control_error'] = 'usage_invalid_cache_details'
        return record
    cached, written = details.get(cache_names[0]), details.get(cache_names[1])
    exact = type(cached) is int and type(written) is int
    if exact and (cached < 0 or written < 0 or cached + written > inp):
        record['cost_control_error'] = 'usage_invalid_cache_details'
        return record

    input_cost = ((inp - cached - written) * INPUT_NANO + cached * CACHED_NANO + written * WRITE_NANO
                  if exact else inp * WRITE_NANO)
    total = input_cost + out * OUTPUT_NANO
    record.update({
        'usage_status': 'VALID' if exact else 'VALID_CACHE_SPLIT_UNAVAILABLE',
        'charge_status': 'KNOWN',
        'usage_cost_estimate_usd': total / NANO_PER_USD,
        'cost_basis': ('usage_estimate_not_invoice' if exact
                       else 'conservative_input_write_upper_bound_not_invoice'),
    })
    if inp > INPUT_CAP or out > OUTPUT_CAP:
        record['cost_control_error'] = 'usage_outside_reserved_limit'
    elif inp != counted_input:
        record['cost_control_error'] = 'count_generation_input_mismatch'
    return record


def atomic_json(path: Path, value):
    temp = path.with_name(path.name + '.tmp')
    data = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + '\n'
    with temp.open('x', encoding='utf-8') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)


def run(transport, out=RESULTS, *, secret=''):
    binding = validate_package()
    cases = read(ROOT / 'inputs.json')
    expectations = read(ROOT / 'expectations.json')['cases']
    if len(cases) != CALL_CAP or MAX_GENERATION_NANO > NANO_PER_USD:
        raise Stop('generation_reservation_invalid')
    os.umask(0o077)
    journal = Journal(out)  # Exclusive create: a crash/uncertain send cannot be resumed.
    status = 'BLOCKED'
    completed = []
    case_statuses = {case_id: 'NOT_ATTEMPTED' for case_id in CASE_ORDER}
    current_case_id = None
    current_phase = None
    attempts = 0
    metadata_attempts = 0
    provider_request_attempts = 0
    metadata_responses = 0
    production_responses = 0
    total_cost = 0.0
    generation_cost_records = []
    unknown_generation_charge_cases = []
    current_generation_accounted = False

    def record_unknown_generation_charge(reason):
        """Record a sent generation with no reliable usage exactly once."""
        nonlocal current_generation_accounted
        if (current_phase != 'generation' or not current_case_id
            or case_statuses.get(current_case_id) != 'GENERATION_ATTEMPTED'
            or current_generation_accounted):
            return
        accounting = {
            'case_id': current_case_id,
            'response_received': False,
            'usage': None,
            'usage_status': 'UNAVAILABLE',
            'charge_status': 'UNKNOWN',
            'usage_cost_estimate_usd': None,
            'cost_basis': 'unknown_provider_completion_or_usage',
            'reason': reason,
        }
        generation_cost_records.append(accounting)
        unknown_generation_charge_cases.append(current_case_id)
        current_generation_accounted = True
        journal.append('usage_accounting', **accounting)
    try:
        journal.append('started', model=MODEL, package_sha256=binding,
                       human_expert_review='PENDING', ai_gold_review='reasoned_same_ai_not_independent',
                       retry=False, fallback=False, resume=False,
                       generation_call_cap=CALL_CAP, input_cap=INPUT_CAP,
                       output_cap_including_reasoning=OUTPUT_CAP, timeout_seconds=TIMEOUT,
                       generation_token_reserve_usd=MAX_GENERATION_NANO / NANO_PER_USD,
                       metadata_input_count_charge='UNKNOWN_NOT_INCLUDED_IN_GENERATION_RESERVE')

        # Count every exact request before allowing any production generation.
        counts = []
        for case in cases:
            current_case_id = case['id']
            current_phase = 'input_count'
            case_statuses[current_case_id] = 'INPUT_COUNT_PREPARED'
            body = payload(case)
            count_body = count_payload(body)
            journal.append('input_count_attempt', case_id=case['id'],
                           request_sha256=digest(count_body), timeout_seconds=TIMEOUT)
            metadata_attempts += 1
            provider_request_attempts += 1
            case_statuses[current_case_id] = 'INPUT_COUNT_ATTEMPTED'
            with hard_timeout(TIMEOUT):
                count_result, metadata = transport.post('/responses/input_tokens', count_body)
            metadata_responses += 1
            count = count_result.get('input_tokens') if isinstance(count_result, dict) else None
            if (not isinstance(count_result, dict) or count_result.get('object') != 'response.input_tokens'
                or type(count) is not int or not 0 < count <= INPUT_CAP):
                case_statuses[current_case_id] = 'INPUT_COUNT_INVALID_OR_OVER_CAP'
                journal.append('case_technical_status', case_id=current_case_id,
                               status=case_statuses[current_case_id])
                raise Stop('input_count_unverified_or_over_cap')
            counts.append(count)
            case_statuses[current_case_id] = 'INPUT_COUNTED'
            journal.append('input_count', case_id=case['id'], input_tokens=count,
                           response_sha256=digest(count_result), metadata=r2.safe(metadata, secret))
        reserved = sum(n * WRITE_NANO + OUTPUT_CAP * OUTPUT_NANO for n in counts)
        if reserved > MAX_GENERATION_NANO or reserved > NANO_PER_USD:
            raise Stop('generation_reservation_exceeded')
        journal.append('reservation_verified', per_case_input_tokens=counts,
                       maximum_generation_reservation_usd=reserved / NANO_PER_USD,
                       metadata_count_billing_included=False)

        # Gold is opened only after request construction/counting, and is never passed to payload().
        for index, (case, counted) in enumerate(zip(cases, counts, strict=True)):
            current_case_id = case['id']
            current_phase = 'generation'
            current_generation_accounted = False
            if validate_package() != binding:
                raise Stop('package_changed_during_run')
            body = payload(case)
            if secret and secret in json.dumps(body, ensure_ascii=False):
                raise Stop('credential_detected_in_payload')
            case_statuses[current_case_id] = 'GENERATION_PREPARED'
            journal.append('model_attempt', index=index, case_id=case['id'], request=body,
                           request_sha256=digest(body), input_tokens_counted=counted,
                           reserved_nano_usd=counted * WRITE_NANO + OUTPUT_CAP * OUTPUT_NANO,
                           timeout_seconds=TIMEOUT, retry=False)
            attempts += 1
            provider_request_attempts += 1
            case_statuses[current_case_id] = 'GENERATION_ATTEMPTED'
            started = time.monotonic()
            with hard_timeout(TIMEOUT):
                response, metadata = transport.post('/responses', body)
            production_responses += 1
            seconds = time.monotonic() - started
            safe_metadata = r2.safe(metadata, secret) if isinstance(metadata, dict) else {'metadata_status': 'invalid'}
            journal.append('model_response', index=index, seconds=seconds,
                           response=r2.safe(response, secret),
                           response_sha256=(metadata.get('response_bytes_sha256')
                                            if isinstance(metadata, dict) else None),
                           parsed_response_sha256=digest(response),
                           metadata=safe_metadata)
            # Record provider usage and its charge before final/schema/refusal checks.
            cost = generation_cost(response, counted)
            cost_record = {'case_id': case['id'], 'response_received': True, **cost}
            generation_cost_records.append(cost_record)
            current_generation_accounted = True
            if cost['charge_status'] == 'KNOWN':
                total_cost += cost['usage_cost_estimate_usd']
            else:
                unknown_generation_charge_cases.append(case['id'])
            journal.append('usage_accounting', index=index, **r2.safe(cost_record, secret))
            if cost['cost_control_error']:
                raise Stop(cost['cost_control_error'])
            result = r2.final_response(response, case['schema'])
            expected = expectations[case['id']]
            row = {
                'case_id': case['id'], 'technical_status': 'COMPLETED_VALID_JSON',
                'final': result, 'final_sha256': digest(result),
                'decision_correct': result['decision'] == expected['decision'],
                'hypothesis_correct': result['hypothesis'] == expected['hypothesis'],
                'reason_support': 'PENDING_SEPARATE_REVIEW',
                'evidence_support': 'PENDING_SEPARATE_REVIEW',
                'information_request_support': 'PENDING_SEPARATE_REVIEW',
                'unsupported_violation_claim_review': 'PENDING_SEPARATE_REVIEW',
                'critical_overclaim_candidate': (result['hypothesis'] == 'POSSIBLE_ACCOUNT_BOUNDARY'
                                                  and expected['hypothesis'] != 'POSSIBLE_ACCOUNT_BOUNDARY'),
                'full_case_success': 'PENDING_SEPARATE_REVIEW',
                'human_expert_review': 'PENDING', **cost,
            }
            completed.append(row)
            case_statuses[current_case_id] = 'COMPLETED_VALID_JSON'
            journal.append('case_technical_status', case_id=current_case_id,
                           status=case_statuses[current_case_id])
            journal.append('evaluation', index=index, **r2.safe(row, secret))
            # A completed semantic mismatch is recorded and does not block independent cases.

        status = 'COMPLETED_SEMANTIC_REVIEW_PENDING'
    except r2.ProviderFailure as exc:
        record_unknown_generation_charge('provider_error_without_usage')
        status = f'HTTP_{exc.status}'
        if current_case_id and case_statuses[current_case_id] in ('INPUT_COUNT_PREPARED','INPUT_COUNT_ATTEMPTED','GENERATION_PREPARED','GENERATION_ATTEMPTED'):
            phase_label = 'INPUT_COUNT' if current_phase == 'input_count' else 'GENERATION'
            case_statuses[current_case_id] = f'{phase_label}_PROVIDER_ERROR'
            journal.append('case_technical_status', case_id=current_case_id,
                           status=case_statuses[current_case_id])
        journal.append('stopped', reason=status, provider_error=r2.safe(exc.diagnostics, secret))
    except TimeoutError:
        record_unknown_generation_charge('timeout_completion_or_usage_unknown')
        status = 'TIMEOUT_PROVIDER_COMPLETION_UNKNOWN'
        if current_case_id and case_statuses[current_case_id] in ('INPUT_COUNT_PREPARED','INPUT_COUNT_ATTEMPTED','GENERATION_PREPARED','GENERATION_ATTEMPTED'):
            phase_label = 'INPUT_COUNT' if current_phase == 'input_count' else 'GENERATION'
            case_statuses[current_case_id] = f'{phase_label}_TIMEOUT_PROVIDER_COMPLETION_UNKNOWN'
            journal.append('case_technical_status', case_id=current_case_id,
                           status=case_statuses[current_case_id])
        journal.append('stopped', reason=status)
    except (Exception, KeyboardInterrupt) as exc:
        status = str(exc) if isinstance(exc, (Stop, r2.Stop)) else type(exc).__name__
        record_unknown_generation_charge('transport_or_local_failure_without_usage')
        if current_case_id and case_statuses[current_case_id] in ('INPUT_COUNT_PREPARED','INPUT_COUNT_ATTEMPTED','GENERATION_PREPARED','GENERATION_ATTEMPTED'):
            phase_label = 'INPUT_COUNT' if current_phase == 'input_count' else 'GENERATION'
            case_statuses[current_case_id] = f'{phase_label}_TECHNICAL_FAILURE'
            journal.append('case_technical_status', case_id=current_case_id,
                           status=case_statuses[current_case_id], detail=status)
        journal.append('stopped', reason=r2.safe(status, secret))
    finally:
        for case_id, case_status in list(case_statuses.items()):
            if case_status == 'NOT_ATTEMPTED':
                case_statuses[case_id] = 'NOT_ATTEMPTED_AFTER_EARLIER_STOP'
                journal.append('case_technical_status', case_id=case_id,
                               status=case_status)
            elif case_status == 'INPUT_COUNTED' and status != 'COMPLETED_SEMANTIC_REVIEW_PENDING':
                case_statuses[case_id] = 'NOT_GENERATED_AFTER_EARLIER_STOP_INPUT_COUNT_OK'
                journal.append('case_technical_status', case_id=case_id,
                               status=case_status)
        unknown_generation_charge = bool(unknown_generation_charge_cases)
        generation_subtotal = round(total_cost, 12)
        known_cost_bases = {row['cost_basis'] for row in generation_cost_records
                            if row['charge_status'] == 'KNOWN'}
        if unknown_generation_charge:
            aggregate_cost_basis = 'known_usage_subtotal_only_total_unknown'
        elif 'conservative_input_write_upper_bound_not_invoice' in known_cost_bases:
            aggregate_cost_basis = 'conservative_or_mixed_usage_upper_bound_not_invoice'
        else:
            aggregate_cost_basis = 'usage_estimate_not_invoice'
        summary = {
            'status': status,
            'model': MODEL,
            'package_sha256': binding,
            'metadata_attempts': metadata_attempts,
            'production_attempts': attempts,
            'provider_request_attempts': provider_request_attempts,
            'metadata_responses_received': metadata_responses,
            'production_responses_received': production_responses,
            'completed_technical_cases': len(completed),
            'case_technical_statuses': case_statuses,
            'label_matches': sum(bool(x['decision_correct'] and x['hypothesis_correct']) for x in completed),
            'semantic_review': 'PENDING', 'human_expert_review': 'PENDING',
            'full_success': 'NOT_AUTOMATIC; PENDING_SEPARATE_REVIEW',
            'unsupported_violation_claims_review': 'PENDING',
            'production_token_cost_estimate_usd': None if unknown_generation_charge else generation_subtotal,
            'production_token_cost_subtotal_usd': generation_subtotal,
            'production_token_cost_status': ('INCOMPLETE_UNKNOWN_GENERATION_CHARGE'
                                             if unknown_generation_charge
                                             else 'ALL_ATTEMPTED_GENERATION_USAGE_ACCOUNTED_ESTIMATE_NOT_INVOICE'),
            'production_token_cost_basis': aggregate_cost_basis,
            'production_token_unknown_charge_cases': unknown_generation_charge_cases,
            'production_generation_cost_records': generation_cost_records,
            'invoice_verified': False,
            'generation_reserve_usd': MAX_GENERATION_NANO / NANO_PER_USD,
            'metadata_count_charge_included': False,
            'metadata_count_charge_status': 'UNKNOWN',
            'results': completed,
        }
        atomic_json(Path(out) / 'summary.json', r2.safe(summary, secret))
        journal.append('finished', status=status, metadata_attempts=metadata_attempts,
                       production_attempts=attempts, provider_request_attempts=provider_request_attempts,
                       metadata_responses_received=metadata_responses,
                       production_responses_received=production_responses,
                       completed_technical_cases=len(completed), invoice_verified=False,
                       semantic_review='PENDING', human_expert_review='PENDING')
        journal.close()
    verify_journal(Path(out) / 'events.jsonl')
    return read(Path(out) / 'summary.json')


def check():
    binding = validate_package()
    cases = read(ROOT / 'inputs.json')
    estimates = [len(json.dumps(count_payload(payload(c)), ensure_ascii=False).encode()) for c in cases]
    result = {
        'status': 'OFFLINE_PACKAGE_VALIDATED_NO_PROVIDER_CALLS',
        'model': MODEL, 'package_sha256': binding,
        'cases': len(cases), 'generation_calls_max': CALL_CAP,
        'input_token_count_requests_max': CALL_CAP,
        'input_cap_per_request': INPUT_CAP,
        'max_output_tokens_including_reasoning': OUTPUT_CAP,
        'timeout_seconds_per_request': TIMEOUT,
        'max_generation_token_reserve_usd': MAX_GENERATION_NANO / NANO_PER_USD,
        'metadata_count_billing': 'UNKNOWN_NOT_INCLUDED',
        'largest_count_request_bytes': max(estimates),
        'human_expert_review': 'PENDING',
        'live_call_performed': False,
    }
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline-first evidence-12 package')
    parser.add_argument('mode', choices=['check', 'live'])
    parser.add_argument('--confirm-paid-run', action='store_true')
    args = parser.parse_args(argv)
    if args.mode == 'check':
        print(json.dumps(check(), ensure_ascii=False, indent=2))
        return 0
    if not args.confirm_paid_run:
        raise SystemExit('live mode requires explicit --confirm-paid-run')
    if os.environ.get('OPENAI_BASE_URL'):
        raise SystemExit('custom API base URL is outside this package')
    key = env_api_key('OPENAI_API_KEY')
    if not key:
        print(json.dumps({'status':'BLOCKED_NO_KEY','production_calls':0},indent=2))
        return 2
    result = run(r2.ResponsesTransport(key), RESULTS, secret=key)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
