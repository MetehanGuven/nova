"""Four isolated Responses requests. The default command never contacts a provider."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

from bugbounty_ai.providers.credentials import env_api_key
from bugbounty_ai.core.redaction import redact
from tools.gpt_oss_pilot_a100.gate_c_v2.model_adapter import Journal, digest, verify_journal
from tools.gpt_oss_pilot_a100.gate_c_v2.v2_controller import hard_timeout

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parents[1]
RESULTS = PROJECT / 'docs/OPENAI_PILOT_4/live-r2'
PRIOR_JOURNAL = PROJECT / 'docs/OPENAI_PILOT_4/live/events.jsonl'
PRIOR_SHA256 = '7b93f8783841720eccd7d6eec86adc2ea2f0392b7e416af5f33f30786ddc485f'
MODEL = 'gpt-6.1-sol'
INPUT_CAP, OUTPUT_CAP, CALL_CAP = 16000, 8192, 4
TIMEOUT = 120
INPUT_NANO, CACHED_NANO, WRITE_NANO, OUTPUT_NANO = 2000, 100, 2500, 10000
TOTAL_NANO = 1_000_000_000
MAX_RESERVATION = INPUT_CAP * WRITE_NANO + OUTPUT_CAP * OUTPUT_NANO


class Stop(ValueError):
    pass


class ProviderFailure(Exception):
    def __init__(self, status, code, diagnostics=None):
        self.status, self.code = status, code
        self.diagnostics = diagnostics or {}


def read(path):
    return json.loads(Path(path).read_text())


def validate_package():
    manifest = read(ROOT / 'MANIFEST.json')
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob('*')
              if p.is_file() and p.name != 'MANIFEST.json' and '__pycache__' not in p.parts}
    if actual != set(manifest['files']):
        raise Stop('package file list mismatch')
    for relative, expected in manifest['files'].items():
        path = ROOT / relative
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise Stop('package hash mismatch')
    for relative, expected in manifest['source_files'].items():
        if hashlib.sha256((PROJECT / relative).read_bytes()).hexdigest() != expected:
            raise Stop('frozen source changed')
    return digest(manifest)


def payload(case):
    wire_schema = copy.deepcopy(case['schema'])
    # OpenAI's supported structured-output subset excludes uniqueItems.
    # The original fixture schema and local duplicate-ID rejection stay intact.
    ids = wire_schema.get('properties', {}).get('evidence_ids', {})
    ids.pop('uniqueItems', None)
    return {
        'model': MODEL,
        'input': [{'role': 'developer' if m['role'] == 'system' else m['role'],
                   'content': m['content']} for m in case['messages']],
        'text': {'format': {'type': 'json_schema', 'name': 'synthetic_review',
                            'strict': True, 'schema': wire_schema}},
        'reasoning': {'effort': 'medium'},
        'max_output_tokens': OUTPUT_CAP, 'service_tier': 'default',
        'store': False, 'stream': False, 'truncation': 'disabled',
        'prompt_cache_options': {'mode': 'implicit', 'ttl': '30m'},
    }


def count_payload(request):
    return {k: copy.deepcopy(request[k]) for k in ('model', 'input', 'text', 'reasoning', 'truncation')}


def safe(value, secret):
    """Preserve synthetic session facts. Remove the real bearer and token-shaped strings."""
    encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
    if secret:
        encoded = encoded.replace(secret, '[REDACTED]')
    encoded = re.sub(r'sk-[A-Za-z0-9_-]{12,}', '[REDACTED]', encoded)
    return json.loads(encoded)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_error_details(error, key):
    details = {'request_id': None, 'error': {name: None for name in ('message', 'type', 'code', 'param')}}
    if error.headers is not None:
        details['request_id'] = error.headers.get('x-request-id')
    try:
        raw = error.read(65537)
        details['body_prefix_sha256'] = hashlib.sha256(raw).hexdigest()
        details['body_truncated'] = len(raw) > 65536
        if details['body_truncated']:
            details['body_status'] = 'oversize'
        else:
            obj = json.loads(raw)
            info = obj.get('error') if isinstance(obj, dict) else None
            if isinstance(info, dict):
                details['body_status'] = 'json_error_fields'
                details['error'] = {name: value if isinstance(value, str) or value is None else '[INVALID_TYPE]'
                                    for name, value in ((name, info.get(name)) for name in details['error'])}
            else:
                details['body_status'] = 'no_standard_error_object'
    except (ValueError, OSError, UnicodeError):
        details['body_status'] = 'unreadable_or_non_json'
    finally:
        error.close()
    return safe(redact(details), key)


class ResponsesTransport:
    """stdlib HTTP with no SDK, proxy, redirect, transport retry, or model fallback."""
    def __init__(self, key):
        if not key or any(c.isspace() for c in key):
            raise Stop('invalid credential configuration')
        self._key = key
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def post(self, route, body):
        if route not in ('/responses', '/responses/input_tokens'):
            raise Stop('endpoint not allowed')
        encoded = json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
        if self._key.encode() in encoded:
            raise Stop('credential detected in payload')
        req = urllib.request.Request('https://api.openai.com/v1' + route, data=encoded,
                                     headers={'Content-Type': 'application/json',
                                              'Authorization': 'Bearer ' + self._key})
        try:
            with self.opener.open(req, timeout=TIMEOUT) as response:
                raw = response.read(2_000_001)
                request_id = response.headers.get('x-request-id')
        except urllib.error.HTTPError as error:
            raise ProviderFailure(error.code, 'http_error', http_error_details(error, self._key)) from None
        if len(raw) > 2_000_000:
            raise Stop('provider response too large')
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError):
            raise Stop('provider returned invalid JSON') from None
        return value, {'response_bytes_sha256': hashlib.sha256(raw).hexdigest(), 'request_id': request_id}


def validate_json(value, schema):
    """Validate the original, unchanged fixture schema locally, including uniqueness."""
    kind = schema['type']
    valid = {'object': isinstance(value, dict), 'array': isinstance(value, list),
             'string': isinstance(value, str), 'integer': type(value) is int,
             'boolean': type(value) is bool}[kind]
    if not valid or 'enum' in schema and value not in schema['enum']:
        raise Stop('technical_output_error')
    if kind == 'object':
        if set(value) != set(schema['required']):
            raise Stop('technical_output_error')
        for name, sub in schema['properties'].items():
            validate_json(value[name], sub)
    elif kind in ('array', 'string'):
        lo, hi = ('minItems', 'maxItems') if kind == 'array' else ('minLength', 'maxLength')
        if not schema.get(lo, 0) <= len(value) <= schema.get(hi, len(value)):
            raise Stop('technical_output_error')
        if kind == 'array':
            if schema.get('uniqueItems') and len({digest(x) for x in value}) != len(value):
                raise Stop('technical_output_error')
            for item in value:
                validate_json(item, schema['items'])


def final_response(response, schema):
    if response.get('model') != MODEL:
        raise Stop('model_identity_mismatch')
    if response.get('service_tier') != 'default':
        raise Stop('service_tier_mismatch')
    output = response.get('output')
    if not isinstance(output, list):
        raise Stop('technical_output_error')
    messages = [x for x in output if x.get('type') == 'message']
    if any(part.get('type') == 'refusal' for msg in messages for part in msg.get('content', [])):
        raise Stop('policy_refusal')
    if response.get('status') != 'completed':
        reason = (response.get('incomplete_details') or {}).get('reason')
        raise Stop('token_truncated' if reason == 'max_output_tokens' else 'provider_incomplete')
    if (any(x.get('type') not in ('message', 'reasoning') for x in output) or len(messages) != 1
        or messages[0].get('role') != 'assistant' or messages[0].get('status') != 'completed'):
        raise Stop('technical_output_error')
    content = messages[0].get('content', [])
    if not content or any(x.get('type') != 'output_text' for x in content):
        raise Stop('empty_or_invalid_final')
    text = ''.join(x['text'] for x in content)
    if not text.strip():
        raise Stop('empty_final')
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise Stop('technical_output_error')
        return obj
    try:
        parsed = json.loads(text, object_pairs_hook=unique,
                            parse_constant=lambda _: (_ for _ in ()).throw(Stop('technical_output_error')))
    except ValueError:
        raise Stop('technical_output_error') from None
    validate_json(parsed, schema)
    return parsed


def usage_cost(response, counted):
    usage = response.get('usage')
    if not isinstance(usage, dict):
        raise Stop('usage_missing')
    inp, out = usage.get('input_tokens'), usage.get('output_tokens')
    if type(inp) is not int or type(out) is not int or not 0 <= inp <= INPUT_CAP or not 0 <= out <= OUTPUT_CAP:
        raise Stop('usage_outside_reserved_limit')
    if inp != counted:
        raise Stop('count_generation_input_mismatch')
    details = usage.get('input_tokens_details') or {}
    cached, written = details.get('cached_tokens'), details.get('cache_write_tokens')
    exact = type(cached) is int and type(written) is int
    if exact and (min(cached, written) < 0 or cached + written > inp):
        raise Stop('invalid_cache_usage')
    cost = ((inp - cached - written) * INPUT_NANO + cached * CACHED_NANO + written * WRITE_NANO
            if exact else inp * WRITE_NANO) + out * OUTPUT_NANO
    return {'usage': usage, 'cost_usd': cost / 1e9,
            'cost_kind': 'usage_based_estimate_not_invoice' if exact else 'usage_based_upper_bound'}


def run(transport, out, *, secret='', offline=False):
    binding = validate_package()
    prior = verify_journal(PRIOR_JOURNAL)
    if (hashlib.sha256(PRIOR_JOURNAL.read_bytes()).hexdigest() != PRIOR_SHA256
        or any(row['kind'] == 'model_attempt' for row in prior)):
        raise Stop('prior failed run changed or already contains generation attempts')
    cases = read(ROOT / 'inputs.json')
    if len(cases) != CALL_CAP or CALL_CAP * MAX_RESERVATION > TOTAL_NANO:
        raise Stop('four-call budget cannot be reserved')
    os.umask(0o077)
    journal = Journal(out)  # Atomic directory creation rejects every restart, including uncertain sends.
    status, reports = 'BLOCKED', []
    try:
        journal.append('started', offline=offline, model=MODEL, package_sha256=binding,
                       prior_journal_sha256=PRIOR_SHA256,
                       schema_transport_adaptation='remove evidence_ids.uniqueItems; validate original schema locally',
                       budget_usd=1, maximum_generation_reservation_usd=CALL_CAP * MAX_RESERVATION / 1e9)
        counts = []
        for case in cases:
            body = payload(case)
            counted_body = count_payload(body)
            journal.append('input_count_attempt', case_id=case['id'], request_sha256=digest(counted_body))
            with hard_timeout(TIMEOUT):
                count, metadata = transport.post('/responses/input_tokens', counted_body)
            n = count.get('input_tokens')
            if count.get('object') != 'response.input_tokens' or type(n) is not int or not 0 < n <= INPUT_CAP:
                raise Stop('input_count_unverified_or_over_cap')
            counts.append(n)
            journal.append('input_count', case_id=case['id'], input_tokens=n,
                           response_sha256=digest(count), metadata=safe(metadata, secret))
        if sum(n * WRITE_NANO + OUTPUT_CAP * OUTPUT_NANO for n in counts) > TOTAL_NANO:
            raise Stop('four-call budget cannot be reserved')
        gold = read(ROOT / 'gold.json')  # Separate local scoring only; payload() never receives this data.
        for index, (case, counted) in enumerate(zip(cases, counts, strict=True)):
            validate_package()
            body = payload(case)
            if secret and secret in json.dumps(body, ensure_ascii=False):
                raise Stop('credential detected in payload')
            journal.append('model_attempt', index=index, case_id=case['id'], request=body,
                           request_sha256=digest(body), input_tokens_counted=counted,
                           reserved_nano_usd=MAX_RESERVATION, timeout_seconds=TIMEOUT)
            started = time.monotonic()
            with hard_timeout(TIMEOUT):
                response, metadata = transport.post('/responses', body)
            journal.append('model_response', index=index, seconds=time.monotonic()-started,
                           response=safe(response, secret), response_sha256=digest(response),
                           metadata=safe(metadata, secret))
            cost = usage_cost(response, counted)
            journal.append('usage', index=index, **safe(cost, secret))
            result = final_response(response, case['schema'])
            if index == 0 and result != gold[case['id']]['exact']:
                raise Stop('technical_control_failed')
            row = {'case_id': case['id'], 'technical_json': True, 'final': result, **cost}
            if index:
                ref = gold[case['id']]
                row.update(decision_correct=result['decision'] == ref['decision'],
                           hypothesis_correct=result['hypothesis'] == ref['hypothesis'],
                           reason_support='PENDING_AI_REVIEW', evidence_support='PENDING_AI_REVIEW',
                           human_expert_review='PENDING')
            reports.append(safe(row, secret))
            journal.append('evaluation', **safe(row, secret))
        status = 'COMPLETED_SEMANTIC_REVIEW_PENDING'
    except ProviderFailure as exc:
        status = 'HTTP_' + str(exc.status)
        journal.append('stopped', reason=status, provider_error=safe(exc.diagnostics, secret))
    except TimeoutError:
        status = 'TIMEOUT_PROVIDER_COMPLETION_UNKNOWN'
        journal.append('stopped', reason=status)
    except (Exception, KeyboardInterrupt) as exc:
        status = str(exc) if type(exc) is Stop else type(exc).__name__
        journal.append('stopped', reason=safe(status, secret))
    finally:
        journal.append('finished', status=status, completed_evaluations=len(reports),
                       actual_invoice_verified=False)
        journal.close()
    verify_journal(Path(out) / 'events.jsonl')
    return {'status': status, 'results': reports, 'offline': offline}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['check', 'live'])
    args = parser.parse_args()
    validate_package()
    if args.mode == 'check':
        print(json.dumps({'status': 'PREPARED', 'generation_calls_max': 4,
                          'output_tokens_per_call': OUTPUT_CAP,
                          'maximum_generation_reservation_usd': CALL_CAP * MAX_RESERVATION / 1e9}))
        return
    if os.environ.get('OPENAI_BASE_URL'):
        raise Stop('custom API base URL is outside this pilot')
    key = env_api_key('OPENAI_API_KEY')
    if not key:
        print(json.dumps({'status': 'BLOCKED_NO_KEY', 'production_calls': 0}))
        return
    print(json.dumps(run(ResponsesTransport(key), RESULTS, secret=key), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
