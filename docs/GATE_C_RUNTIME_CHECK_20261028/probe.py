"""Six immutable recorded chat requests; no agent, target, scorer or shell execution.
Live is disabled in the frozen PLAN. Review a separate enabled copy before rental.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import signal
import time
import urllib.request
import urllib.error

ROOT = Path(__file__).resolve().parent
MODEL = 'qwen3.6:35b-a3b-q4_K_M'
DIGEST = '07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522'


def encoded(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_package(root=ROOT):
    manifest = json.loads((root / 'MANIFEST.json').read_text())
    files = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()
             and p.name != 'MANIFEST.json' and '__pycache__' not in p.parts}
    if files != set(manifest):
        raise ValueError('manifest file set mismatch')
    for name, expected in manifest.items():
        if sha((root / name).read_bytes()) != expected:
            raise ValueError('package hash mismatch: ' + name)
    plan = json.loads((root / 'PLAN.json').read_text())
    if (plan['model'] != MODEL or plan['expected_digest'] != DIGEST
            or plan['expected_ollama_version'] != '0.35.0'
            or plan['max_calls'] != 6 or plan['seconds_per_call'] != 300
            or plan['total_seconds'] != 900 or plan['retry'] or plan['resume']):
        raise ValueError('frozen limits/identity changed')
    requests = []
    for i, entry in enumerate(plan['requests'], 1):
        if entry['file'] != f'requests/{i:02d}.json':
            raise ValueError('request order changed')
        data = (root / entry['file']).read_bytes()
        r = json.loads(data)
        if sha(data) != entry['file_sha256'] or sha(encoded(r)) != entry['request_sha256']:
            raise ValueError('request content changed')
        if (r['model'] != MODEL or r['options'] != plan['options']
                or r['think'] is not True or r['stream'] is not False):
            raise ValueError('request settings changed')
        requests.append(r)
    if len(requests) != 6:
        raise ValueError('six requests required')
    return plan, requests


class Journal:
    def __init__(self, out):
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=False)  # no resume, even uncertain sends
        self.file = (self.out / 'events.jsonl').open('xb')
        self.seq, self.previous = 0, None

    def add(self, kind, **fields):
        event = dict(seq=self.seq, previous_sha256=self.previous, kind=kind, **fields)
        event['sha256'] = sha(encoded(event))
        self.file.write(encoded(event) + b'\n')
        self.file.flush()
        os.fsync(self.file.fileno())
        self.seq += 1
        self.previous = event['sha256']

    def finish(self, result):
        self.add('finished', result=result)
        self.file.close()
        tmp = self.out / 'result.tmp'
        with tmp.open('xb') as f:
            f.write(encoded(result) + b'\n'); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.out / 'result.json')
        hashes = {p.name: sha(p.read_bytes()) for p in self.out.iterdir() if p.is_file()}
        (self.out / 'RESULT_HASHES.json').write_bytes(encoded(hashes) + b'\n')


def verify_results(out):
    out = Path(out)
    hashes = json.loads((out / 'RESULT_HASHES.json').read_text())
    if set(hashes) != {'events.jsonl', 'result.json'}:
        raise ValueError('result file set invalid')
    for name, expected in hashes.items():
        if sha((out / name).read_bytes()) != expected:
            raise ValueError('result hash mismatch')
    previous = None
    events = [json.loads(x) for x in (out / 'events.jsonl').read_bytes().splitlines()]
    for seq, event in enumerate(events):
        h = event.pop('sha256')
        if event['seq'] != seq or event['previous_sha256'] != previous or sha(encoded(event)) != h:
            raise ValueError('journal chain invalid')
        previous = h
    if not events or events[-1]['kind'] != 'finished':
        raise ValueError('unfinished journal; preserve uncertain attempt, never retry')
    result = json.loads((out / 'result.json').read_text())
    if events[-1]['result'] != result:
        raise ValueError('final result disagrees with journal')
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Loopback:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, method, path, body=None, timeout=10):
        if (method, path) not in {('GET', '/api/version'), ('GET', '/api/tags'),
                                 ('GET', '/api/ps'), ('POST', '/api/chat')}:
            raise ValueError('endpoint not permitted')
        data = None if body is None else json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
        req = urllib.request.Request('http://127.0.0.1:11434' + path, data=data,
                                     method=method, headers={'Content-Type': 'application/json'})
        # No redirects, proxies, retries, external hosts, target or action execution.
        def expired(signum, frame):
            raise TimeoutError('whole HTTP operation deadline exceeded')
        previous = signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            with self.opener.open(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as exc:
            body = exc.read(65536).decode('utf-8', errors='replace')
            exc.close()
            raise RuntimeError(f'HTTP {exc.code}: {body}') from exc
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def close(self):
        self.opener.close()


def check_server(pid, proc=Path('/proc')):
    """Read only whitelisted environment keys; bind process to loopback listening socket."""
    p = proc / str(int(pid))
    cmd = (p / 'cmdline').read_bytes().split(b'\0')
    if not cmd or Path(os.fsdecode(cmd[0])).name != 'ollama' or b'serve' not in cmd:
        raise ValueError('PID is not ollama serve')
    env = dict(x.split(b'=', 1) for x in (p / 'environ').read_bytes().split(b'\0') if b'=' in x)
    expected = {b'OLLAMA_FLASH_ATTENTION': b'0', b'OLLAMA_HOST': b'127.0.0.1:11434',
                b'OLLAMA_NUM_PARALLEL': b'1', b'OLLAMA_MAX_LOADED_MODELS': b'1'}
    if any(env.get(k) != v for k, v in expected.items()):
        raise ValueError('explicit server settings unverified')
    # Preserve original default f16 KV / library selection; no second mitigation.
    if env.get(b'OLLAMA_KV_CACHE_TYPE', b'') or env.get(b'OLLAMA_LLM_LIBRARY', b''):
        raise ValueError('additional runtime override not permitted')
    inodes = set()
    for line in (proc / 'net/tcp').read_text().splitlines()[1:]:
        fields = line.split()
        if fields[1] == '0100007F:2CAA' and fields[3] == '0A':
            inodes.add(fields[9])
    sockets = {os.readlink(fd) for fd in (p / 'fd').iterdir()}
    if not any('socket:[' + inode + ']' in sockets for inode in inodes):
        raise ValueError('server PID does not own localhost:11434 listener')
    return {k.decode(): v.decode() for k, v in expected.items()}


def fa_off(log):
    text = Path(log).read_text(errors='replace')
    if ('Flash Attention enabled' in text or 'flash attention is enabled' in text
            or 'illegal memory access' in text):
        raise ValueError('runtime enabled flash attention or crashed')
    if not any(s in text for s in ('flash_attn = 0', 'flash_attn = disabled',
                                    'flash_attn = off', 'flash attention is disabled')):
        raise ValueError('effective FA-off not observable; do not assume success')
    return {'log_sha256': sha(Path(log).read_bytes()), 'effective_fa_off_observed': True}


def run(plan, requests, out, api, runtime_check, log_check, deadline, clock=time.monotonic):
    journal = Journal(out)
    start = clock()
    result = {'status': 'blocked', 'attempted': 0, 'completed': 0,
              'semantic_score': None, 'model_capability_evidence': False,
              'pod_terminated': False, 'billing_stopped': False, 'paid_cost': None}
    try:
        journal.add('started', plan=plan, request_hashes=[sha(encoded(r)) for r in requests])
        journal.add('server_settings', observed=runtime_check())
        version = api.call('GET', '/api/version')
        tags = api.call('GET', '/api/tags')
        matches = [m for m in tags.get('models', []) if MODEL in (m.get('name'), m.get('model'))]
        if version.get('version') != '0.35.0' or len(matches) != 1 or matches[0].get('digest') != DIGEST:
            raise ValueError('version or exact digest mismatch; no chat')
        resident = api.call('GET', '/api/ps')
        journal.add('identity', version=version, model=matches[0], resident=resident)
        if resident.get('models') != []:
            raise ValueError('resident list not empty; stop without unloading user models')
        for i, request in enumerate(requests, 1):
            remaining = min(plan['total_seconds'] - (clock() - start), deadline - time.time())
            if remaining <= 0:
                result['status'] = 'deadline'; break
            runtime_check()
            result['attempted'] = i
            journal.add('attempt', number=i, request=request, timeout=min(300, remaining))
            before = clock()
            raw = api.call('POST', '/api/chat', request, timeout=min(300, remaining))
            journal.add('response', number=i, raw=raw, seconds=clock()-before)
            result['completed'] += 1
            journal.add('runtime', **log_check(), residency=api.call('GET', '/api/ps'))
            # This checks completion only, not decision correctness. Never execute content.
            msg = raw.get('message') or {}
            if raw.get('done_reason') == 'length': result['status'] = 'token_truncated'; break
            if raw.get('done') is not True or raw.get('error'):
                result['status'] = 'incomplete_provider_response'; break
            if not isinstance(msg.get('content'), str) or not msg['content'].strip():
                result['status'] = 'empty_final_content'; break
            try: json.loads(msg['content'])
            except (ValueError, TypeError): result['status'] = 'invalid_final_json'; break
            p = raw.get('prompt_eval_count')
            if type(p) is not int or p + plan['options']['num_predict'] > plan['options']['num_ctx']:
                result['status'] = 'token_measurement_unverified'; break
        else:
            result['status'] = 'SIX_REQUESTS_COMPLETED_NOT_A_FIX_PROOF'
    except Exception as exc:
        result['status'] = ('blocked' if result['attempted'] == 0 else
                            'timeout' if isinstance(exc, TimeoutError) else 'runtime_or_provider_stop')
        result['error'] = type(exc).__name__ + ': ' + str(exc)
        journal.add('error', error=result['error'])
    finally:
        try: api.close()
        except Exception as exc: result['cleanup_error'] = str(exc)
        result['seconds'] = clock() - start
        journal.finish(result)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--live', action='store_true')
    p.add_argument('--verify-results', type=Path)
    p.add_argument('--out', type=Path)
    p.add_argument('--expect-digest')
    p.add_argument('--server-pid', type=int)
    p.add_argument('--server-log', type=Path)
    p.add_argument('--pod-created-unix', type=float)
    a = p.parse_args()
    if a.verify_results:
        print(json.dumps(verify_results(a.verify_results), indent=2)); return
    plan, requests = verify_package()
    if not a.live:
        print('OFFLINE VERIFIED: six immutable requests; 0 network/model calls'); return
    if not plan['live_enabled']:
        p.error('LIVE DISABLED: separate reviewed PLAN/manifest required before rental')
    if a.expect_digest != DIGEST or not all((a.out, a.server_pid, a.server_log, a.pod_created_unix)):
        p.error('external full digest, new output, server PID/log and Pod creation time required')
    deadline = a.pod_created_unix + 5400 - 300
    if not a.pod_created_unix <= time.time() < deadline:
        p.error('invalid/expired rental window')
    # One execution per reviewed copy. A crash/ambiguous dispatch must not be replayed.
    with (ROOT / 'ATTEMPT_LOCK').open('x') as f:
        f.write(str(time.time())); f.flush(); os.fsync(f.fileno())
    result = run(plan, requests, a.out, Loopback(), lambda: check_server(a.server_pid),
                 lambda: fa_off(a.server_log), deadline)
    print(json.dumps(result, indent=2))
    print('Transport close DOES NOT unload model, terminate Pod, or stop billing.')
    raise SystemExit(0 if result['status'].startswith('SIX_REQUESTS') else 2)


if __name__ == '__main__':
    main()
