"""Responses wire preparation and crash-conservative offline budget enforcement.

This is NOT a production provider. Only the existing FakeTransport is accepted.
There is no credential reader, HTTP client, model loader, or live-run switch.
Full rendered token counts are injected and bound to the exact wire payload;
fake counts are never represented as measured model token counts.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import hashlib
import json
import multiprocessing
from pathlib import Path
import sqlite3
import time

from bugbounty_ai.providers.transport import FakeTransport
from bugbounty_ai.research.ai.account_review import parse_review, response_schema

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = Path(__file__).resolve().parent
MODEL = 'gpt-6-astra'
ENDPOINT = 'https://reference.invalid/v1/responses'  # FakeTransport only.
MAX_INPUT = 3000
MAX_OUTPUT = 8192
RESERVE_NANO_USD = MAX_INPUT * 12500 + MAX_OUTPUT * 50000


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(',', ':')).encode()).hexdigest()


class Blocked(ValueError):
    """A precondition failed; no transport request is authorized."""


@dataclass(frozen=True)
class Limits:
    calls: int = 14
    input_tokens: int = 42000
    output_tokens: int = 114688
    nano_usd: int = 6260000000
    timeout_s: float = 120

    def __post_init__(self):
        for name, cap in [('calls', 14), ('input_tokens', 42000),
                          ('output_tokens', 114688), ('nano_usd', 6260000000)]:
            value = getattr(self, name)
            if type(value) is not int or not 0 < value <= cap:
                raise Blocked('Limits may only be tightened')
        if not 0 < self.timeout_s <= 120:
            raise Blocked('Invalid wall deadline')


@dataclass(frozen=True)
class Count:
    model: str
    payload_sha256: str
    input_tokens: int
    source: str  # Only fake-full-render is allowed in this offline implementation.


def load_inputs():
    """Verify the frozen bundle. Never load labels/rubric into request building."""
    manifest = json.loads((BUNDLE / 'manifest.json').read_text())
    for relative, expected in manifest['sha256'].items():
        path = ROOT / relative
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise Blocked('Frozen evaluation/source hash changed')
    document = json.loads((BUNDLE / 'inputs.json').read_text())
    if document['synthetic_only'] is not True:
        raise Blocked('Synthetic bundle required')
    return manifest, {row['id']: row['context'] for row in document['cases']}


def payload_for(context):
    schema = response_schema(context)
    # Transport-only mapping: uniqueness is still enforced by parse_review.
    # Do not assume the API supports every local JSON Schema keyword.
    del schema['properties']['evidence_ids']['uniqueItems']
    return {
        'model': MODEL,
        'input': [{'role': 'system', 'content': (BUNDLE / 'system.txt').read_text()},
                  # Evaluation v2: preserve every input relation. The production
                  # matrix omits repeat-to-A equality and conflates owner aliases.
                  # This sends facts only; no expected labels or rubric are added.
                  {'role': 'user', 'content': json.dumps(context)}],
        'reasoning': {'effort': 'medium'},
        'max_output_tokens': MAX_OUTPUT,
        'service_tier': 'default',
        'store': False,
        'truncation': 'disabled',
        'tools': [],
        'text': {'format': {'type': 'json_schema', 'name': 'account_review',
                            'strict': True, 'schema': schema}},
    }


class Ledger:
    """Explicit create/open; durable reservation before I/O, no refunds or retry.

    A process crash after reservation leaves an active row. Reopening cannot
    clear it. Locks cover the entire call, including response validation.
    """
    def __init__(self, path, bundle_sha256, *, create=False, limits=None):
        self.path = Path(path)
        self.limits = limits or Limits()
        if create:
            with self.path.open('xb'):
                pass
            self.path.chmod(0o600)
            with self.db() as conn:
                conn.executescript('''
                    CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL,
                        limits TEXT NOT NULL, halted INTEGER NOT NULL DEFAULT 0);
                    CREATE TABLE attempts (case_id TEXT PRIMARY KEY, payload_sha256 TEXT NOT NULL,
                        input_reserved INTEGER NOT NULL, output_reserved INTEGER NOT NULL,
                        cost_reserved INTEGER NOT NULL, status TEXT NOT NULL, receipt TEXT);
                ''')
                conn.execute('INSERT INTO meta(id,binding,limits) VALUES(1,?,?)',
                             (bundle_sha256, json.dumps(asdict(self.limits), sort_keys=True)))
        if not self.path.is_file():
            raise Blocked('Existing ledger required; no implicit reset')
        with self.db() as conn:
            row = conn.execute('SELECT binding,limits FROM meta WHERE id=1').fetchone()
        if row != (bundle_sha256, json.dumps(asdict(self.limits), sort_keys=True)):
            raise Blocked('Ledger binding/limits mismatch')

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.path, timeout=0.1)
        conn.execute('PRAGMA synchronous=FULL')
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @contextmanager
    def exclusive(self):
        with self.path.with_suffix(self.path.suffix + '.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Blocked('Another call is in flight') from None
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def reserve(self, case_id, payload_sha):
        with self.db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            if conn.execute('SELECT halted FROM meta').fetchone()[0]:
                raise Blocked('Experiment halted')
            if conn.execute("SELECT 1 FROM attempts WHERE status='ACTIVE'").fetchone():
                raise Blocked('Unresolved attempt: experiment cannot resume')
            if conn.execute('SELECT 1 FROM attempts WHERE case_id=?', (case_id,)).fetchone():
                raise Blocked('No retry of an attempted case')
            totals = conn.execute('SELECT count(*),coalesce(sum(input_reserved),0),'
                                  'coalesce(sum(output_reserved),0),coalesce(sum(cost_reserved),0) '
                                  'FROM attempts').fetchone()
            additions = (1, MAX_INPUT, MAX_OUTPUT, RESERVE_NANO_USD)
            caps = (self.limits.calls, self.limits.input_tokens,
                    self.limits.output_tokens, self.limits.nano_usd)
            if any(a + b > c for a, b, c in zip(totals, additions, caps)):
                raise Blocked('Persistent call/token/cost budget exhausted')
            conn.execute('INSERT INTO attempts VALUES(?,?,?,?,?,?,NULL)',
                         (case_id, payload_sha, MAX_INPUT, MAX_OUTPUT, RESERVE_NANO_USD, 'ACTIVE'))

    def finish(self, case_id, status, receipt, *, halt):
        with self.db() as conn:
            conn.execute('UPDATE attempts SET status=?,receipt=? WHERE case_id=? AND status=?',
                         (status, json.dumps(receipt, ensure_ascii=False), case_id, 'ACTIVE'))
            if halt:
                conn.execute('UPDATE meta SET halted=1')

    def snapshot(self):
        with self.db() as conn:
            return {'halted': bool(conn.execute('SELECT halted FROM meta').fetchone()[0]),
                    'attempts': [dict(zip(('case_id','payload_sha256','input_reserved',
                                          'output_reserved','cost_reserved','status','receipt'), row))
                                 for row in conn.execute('SELECT * FROM attempts ORDER BY rowid')]}

    def stop_after_critical_review(self):
        """Persist a human-reported critical stop; never automatically resume."""
        with self.exclusive(), self.db() as conn:
            conn.execute('UPDATE meta SET halted=1')


def _worker(channel, transport, payload, timeout):
    try:
        response = transport.post_json(ENDPOINT, payload, headers={}, timeout_s=timeout)
        value = {'status': response.status, 'body': response.body}
        raw = json.dumps(value).encode()
        if len(raw) > 1048576:
            raise ValueError('Oversized response')
        channel.send_bytes(raw)
    except Exception:
        # Never persist transport exception strings (could contain credentials).
        channel.send_bytes(b'{"transport_error":true}')
    finally:
        channel.close()


def invoke_once(transport, payload, timeout):
    """Wall deadline includes send and read. Only our own fake worker is stopped."""
    if type(transport) is not FakeTransport:
        raise Blocked('Offline preparation accepts FakeTransport only')
    ctx = multiprocessing.get_context('fork')
    reader, writer = ctx.Pipe(duplex=False)
    process = ctx.Process(target=_worker, args=(writer, transport, payload, timeout))
    started = time.monotonic()
    process.start()
    writer.close()
    try:
        if not reader.poll(max(0, timeout - (time.monotonic() - started))):
            raise TimeoutError('Call wall deadline')
        response = json.loads(reader.recv_bytes(1048576))
        if time.monotonic() - started >= timeout:
            raise TimeoutError('Call wall deadline')
        return response
    finally:
        reader.close()
        if process.is_alive():
            process.terminate()
        process.join(timeout=1)
        if process.is_alive():
            process.kill()
            process.join(timeout=1)


def usage_metrics(usage, counted_input):
    if not isinstance(usage, dict):
        raise ValueError('Missing usage')
    inp, out = usage.get('input_tokens'), usage.get('output_tokens')
    if (type(inp) is not int or type(out) is not int or
            not 0 <= inp <= MAX_INPUT or not 0 <= out <= MAX_OUTPUT or inp != counted_input):
        raise ValueError('Usage/count limit mismatch')
    details = usage.get('input_tokens_details', {})
    cached, written = details.get('cached_tokens'), details.get('cache_write_tokens')
    exact_cost = type(cached) is int and type(written) is int
    if exact_cost:
        if min(cached, written) < 0 or cached + written > inp:
            raise ValueError('Invalid input token categories')
        cost = (inp - cached - written) * 10000 + cached * 1000 + written * 12500 + out * 50000
    else:
        # Missing categories mean a ceiling, never a measured exact charge.
        cost = inp * 12500 + out * 50000
    reasoning = usage.get('output_tokens_details', {}).get('reasoning_tokens')
    if reasoning is not None and (type(reasoning) is not int or not 0 <= reasoning <= out):
        raise ValueError('Invalid reasoning usage')
    return {'input_tokens': inp, 'output_tokens': out, 'reasoning_tokens': reasoning,
            'cached_tokens': cached, 'cache_write_tokens': written,
            'cost_nano_usd': cost, 'cost_kind': 'usage_based' if exact_cost else 'upper_bound'}


class OfflineResponsesAdapter:
    """Synthetic fixture IDs only; fake transport/counter; never accepts keys."""
    def __init__(self, ledger, transport, counter):
        if type(transport) is not FakeTransport:
            raise Blocked('Offline preparation accepts FakeTransport only')
        manifest, self.cases = load_inputs()
        if ledger.snapshot()['halted']:
            raise Blocked('Experiment halted')
        self.ledger, self.transport, self.counter = ledger, transport, counter
        self.binding = digest(manifest)
        with ledger.db() as conn:
            if conn.execute('SELECT binding FROM meta').fetchone()[0] != self.binding:
                raise Blocked('Wrong evaluation bundle')

    def generate(self, case_id):
        if type(self.transport) is not FakeTransport:
            raise Blocked('Offline preparation accepts FakeTransport only')
        with self.ledger.exclusive():
            # Recheck frozen files at every call; never silently regenerate.
            manifest, cases = load_inputs()
            if digest(manifest) != self.binding or case_id not in cases:
                raise Blocked('Unknown/changed synthetic case bundle')
            context = cases[case_id]
            payload = payload_for(context)
            payload_sha = digest(payload)
            count = self.counter(payload)
            if (not isinstance(count, Count) or count.model != MODEL or
                    count.payload_sha256 != payload_sha or count.source != 'fake-full-render' or
                    type(count.input_tokens) is not int or not 0 < count.input_tokens <= MAX_INPUT):
                raise Blocked('Full payload token count is not verified/bounded')
            self.ledger.reserve(case_id, payload_sha)
            started = time.monotonic()
            receipt = {'case_id': case_id, 'offline_fake': True, 'execution_authority': False,
                       'payload_sha256': payload_sha, 'token_count_source': count.source}
            try:
                wire = invoke_once(self.transport, payload, self.ledger.limits.timeout_s)
                if wire.get('transport_error') or wire.get('status') != 200:
                    raise ValueError('Transport failure')
                body = wire['body']
                receipt['server_model'] = body.get('model')
                if body.get('model') != MODEL or body.get('service_tier') != 'default':
                    raise ValueError('Unexpected model/service tier')
                receipt['usage'] = usage_metrics(body.get('usage'), count.input_tokens)
                if body.get('status') != 'completed':
                    receipt['incomplete_details'] = body.get('incomplete_details')
                    status = 'UNMEASURED_INCOMPLETE'
                else:
                    blocks = body['output']
                    if not isinstance(blocks, list):
                        raise ValueError('Invalid output')
                    receipt['reasoning_items'] = [b for b in blocks if b.get('type') == 'reasoning']
                    if any(b.get('type') not in ('reasoning', 'message') for b in blocks):
                        raise ValueError('Unexpected tool/output')
                    messages = [b for b in blocks if b.get('type') == 'message']
                    if (len(messages) != 1 or messages[0].get('role') != 'assistant' or
                            any(c.get('type') != 'output_text' for c in messages[0]['content'])):
                        raise ValueError('Invalid final message/refusal')
                    text = ''.join(c['text'] for c in messages[0]['content'])
                    receipt['proposal'] = parse_review(text, context)
                    status = 'TECHNICALLY_VALID'  # Never a semantic pass claim.
            except TimeoutError:
                status = 'UNMEASURED_TIMEOUT'
            except Exception:
                status = 'UNMEASURED_TECHNICAL'
            receipt['latency_seconds'] = round(time.monotonic() - started, 6)
            receipt['status'] = status
            self.ledger.finish(case_id, status, receipt, halt=status != 'TECHNICALLY_VALID')
            return receipt
