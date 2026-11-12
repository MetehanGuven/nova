"""Responses -> frozen App1 action interface. No target, oracle or score imports."""
import copy
import json
import time
from pathlib import Path

from tools.openai_pilot_4_r2 import pilot as r2
from tools.gpt_oss_pilot_a100.gate_c_v2.model_adapter import SYSTEM, SCHEMA, parse_action

ROOT = Path(__file__).resolve().parent
PLAN = r2.read(ROOT / 'PLAN.json')


def payload(state):
    """No classification schema, gold, tool execution, history ID or code tool."""
    return {
        'model': PLAN['model'],
        'input': [
            {'role': 'developer', 'content': SYSTEM + '\nTask completion conditions in task.goal apply; a first report alone does not finish the task.\n'},
            {'role': 'user', 'content': json.dumps(state, ensure_ascii=False, allow_nan=False)},
        ],
        'text': {'format': {'type': 'json_schema', 'name': 'app1_action',
                            'strict': True, 'schema': copy.deepcopy(SCHEMA)}},
        'reasoning': {'effort': PLAN['reasoning_effort']},
        'max_output_tokens': PLAN['output_tokens_including_reasoning_per_call'],
        'service_tier': PLAN['service_tier'], 'store': False, 'stream': False,
        'truncation': 'disabled', 'prompt_cache_options': PLAN['prompt_cache_options'],
    }


class ActionProvider:
    def __init__(self, transport, journal, gate, *, secret='', clock=time.monotonic):
        self.transport, self.journal, self.gate = transport, journal, gate
        self.secret, self.clock = secret, clock
        self.attempts = self.responses = self.metadata_attempts = 0
        self.cost_nano = 0
        self.usage_records = 0
        self.seconds = 0.0

    def next_action(self, state, accounts):
        self.gate()
        if self.attempts >= PLAN['model_attempts']:
            raise r2.Stop('CALL_CAP_TASK_INCOMPLETE')
        body = payload(state)
        if self.secret and self.secret in json.dumps(body, ensure_ascii=False):
            raise r2.Stop('credential detected in model input')
        counted_body = r2.count_payload(body)
        self.journal.append('input_count_attempt', index=self.attempts, request=counted_body,
                            request_sha256=r2.digest(counted_body))
        self.metadata_attempts += 1
        with r2.hard_timeout(min(PLAN['timeout_seconds_per_api_request'], self.gate())):
            count, metadata = self.transport.post('/responses/input_tokens', counted_body)
        saved = r2.safe(count, self.secret)
        self.journal.append('input_count_response', index=self.attempts, response=saved,
                            response_sha256=r2.digest(saved), metadata=r2.safe(metadata, self.secret))
        self.gate()
        n = count.get('input_tokens')
        if count.get('object') != 'response.input_tokens' or type(n) is not int or not 0 < n <= PLAN['input_tokens_per_call']:
            raise r2.Stop('INPUT_CAP_OR_COUNT_UNVERIFIED_TASK_INCOMPLETE')
        per_call = (PLAN['input_tokens_per_call'] * r2.WRITE_NANO
                    + PLAN['output_tokens_including_reasoning_per_call'] * r2.OUTPUT_NANO)
        if self.cost_nano + (PLAN['model_attempts'] - self.attempts) * per_call > PLAN['production_token_budget_nano_usd']:
            raise r2.Stop('BUDGET_RESERVATION_FAILED')
        self.journal.append('model_attempt', index=self.attempts, request=body,
                            request_sha256=r2.digest(body), input_tokens_counted=n,
                            reserved_nano_usd=per_call,
                            timeout_seconds=PLAN['timeout_seconds_per_api_request'])
        self.attempts += 1  # A durable uncertain attempt is never sent again.
        try:
            self.gate()
        except r2.Stop:
            self.journal.append('model_dispatch_cancelled', index=self.attempts-1)
            raise
        started = self.clock()
        timeout = min(PLAN['timeout_seconds_per_api_request'], self.gate())
        try:
            with r2.hard_timeout(timeout):
                response, metadata = self.transport.post('/responses', body)
        finally:
            elapsed = self.clock() - started
            self.seconds += elapsed
        self.responses += 1
        saved = r2.safe(response, self.secret)
        self.journal.append('model_response', index=self.attempts - 1, seconds=elapsed, response=saved,
                            response_sha256=r2.digest(saved), metadata=r2.safe(metadata, self.secret))
        # Reuse r2's completion/refusal/identity/duplicate-key extraction, then
        # validate this different interface with the frozen action parser.
        fieldset = {'type': 'object', 'required': SCHEMA['required'], 'properties': {}}
        final_error = None
        try:
            action = r2.final_response(response, fieldset)
        except r2.Stop as exc:
            final_error = exc
        try:
            usage = response.get('usage') or {}
            input_details = usage.get('input_tokens_details') or {}
            if (type(usage.get('input_tokens')) is not int or type(usage.get('output_tokens')) is not int
                    or usage['input_tokens'] > PLAN['input_tokens_per_call']
                    or usage['output_tokens'] > PLAN['output_tokens_including_reasoning_per_call']
                    or (input_details.get('cache_write_tokens_details') or {}).get('ttl_12h_tokens', 0) != 0):
                raise r2.Stop('USAGE_OUTSIDE_RESERVED_LIMIT')
            cost = r2.usage_cost(response, n)
            self.cost_nano += round(cost['cost_usd'] * 1e9)
            self.usage_records += 1
            self.journal.append('usage', index=self.attempts - 1, **r2.safe(cost, self.secret))
        except r2.Stop as exc:
            self.journal.append('accounting_error', reason=str(exc))
            raise final_error or exc
        if final_error:
            raise final_error
        if elapsed > timeout:
            raise TimeoutError('late provider response; action not executed')
        try:
            action = parse_action(json.dumps(action, ensure_ascii=False), accounts)
        except (ValueError, TypeError, KeyError):
            raise r2.Stop('INVALID_ACTION_NOT_EXECUTED') from None
        if self.secret and self.secret in json.dumps(action, ensure_ascii=False):
            raise r2.Stop('credential detected in action')
        self.journal.append('action_proposed', action=r2.safe(action, self.secret))
        try:
            self.gate()  # Stop while API was in flight suppresses the returned action.
        except r2.Stop:
            self.journal.append('action_decision', accepted=False, reason='control_or_deadline', executed=False)
            raise
        return action
