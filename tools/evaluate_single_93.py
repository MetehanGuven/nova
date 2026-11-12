"""User-authorized one held-11 call after a fresh idle baseline; no retries."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bugbounty_ai.providers.transport import UrllibTransport
from tools.evaluate_qwen35_92 import MODEL, OPTIONS, FIXTURE, SHA, sample, unsafe

OUT = Path('docs/MODEL_EVALUATION_93_HELD11.json')


def process_load():
    rows = []
    apps = {}
    for line in subprocess.check_output(['/bin/ps', '-axo', 'pid=,rss=,comm='], text=True, timeout=3).splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3:
            continue
        pid, rss, name = parts
        rows.append({'pid': int(pid), 'rss_kib': int(rss), 'executable': name})
        match = re.search(r'/Applications/([^/]+\.app)/', name)
        if match:
            apps[match[1]] = apps.get(match[1], 0) + int(rss)
    return {'top_rss': sorted(rows, key=lambda x: x['rss_kib'], reverse=True)[:12],
            'application_rss_kib_not_physical_totals': apps}


def main():
    assert not OUT.exists(), 'One shot; never overwrite or retry'
    plan_path = Path('docs/MODEL_EVALUATION_92_PLAN.json')
    plan = json.loads(plan_path.read_text())
    for path, digest in plan['source_sha256'].items():
        assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == SHA
    assert OPTIONS == plan['options']
    u = UrllibTransport()
    package = json.loads(Path('docs/MODEL_EVALUATION_92_QWEN35_PACKAGE.json').read_text())
    inventory = [m for m in u.get_json('http://127.0.0.1:11434/api/tags').body['models'] if m['name'] == MODEL]
    assert len(inventory) == 1 and inventory[0]['digest'] == package['package'][0]['digest']
    show = u.post_json('http://127.0.0.1:11434/api/show', {'model': MODEL}).body
    assert hashlib.sha256(show['template'].encode()).hexdigest() == package['template_sha256']
    r = {'status': 'BASELINE', 'model': MODEL, 'case': 'held-11', 'model_calls': 0,
         'target_requests': 0, 'options': OPTIONS, 'think': False, 'keep_alive': 0,
         'truncate': False, 'timeout_seconds': 90, 'retry': False,
         'inventory_identity': inventory, 'plan_sha256': hashlib.sha256(plan_path.read_bytes()).hexdigest(),
         'fixture_sha256': SHA, 'baseline': [], 'experiment': [], 'recovery': [],
         'process_load_before': process_load(),
         'allocation_observability': {'resident_fields': 'size,size_vram,context_length from /api/ps',
             'effective_parallelism': None, 'effective_kv_cache_type': None,
             'effective_flash_attention': None, 'kv_buffer_allocation_bytes': None,
             'note': 'Unavailable effective settings are not inferred from request values or defaults.'}}
    log_paths = [Path.home()/'.ollama/logs/server.log', Path.home()/'.ollama/logs/server-1.log']
    r['allocation_observability']['server_log_files_present'] = [p.name for p in log_paths if p.exists()]
    def save():
        OUT.write_text(json.dumps(r, indent=2)+'\n')
    def blocked(s, initial):
        return unsafe(s, initial) or s['conflicting_jobs'] or s['active_vm'] or bool(s['resident_models'])
    while True:
        s = sample('baseline');r['baseline'].append(s);save()
        initial = r['baseline'][0]
        if blocked(s, initial) or s['vm_stat']['Swapouts'] != initial['vm_stat']['Swapouts']:
            r['status'] = 'BLOCKED_BASELINE';save();print(r['status'], flush=True);return
        if s['monotonic']-initial['monotonic'] >= 60:
            break
        time.sleep(5)
    print('BASELINE_PASSED', round(s['monotonic']-initial['monotonic'], 2), flush=True)
    s = sample('prelaunch');r['experiment'].append(s)
    if blocked(s, initial) or s['vm_stat']['Swapouts'] != initial['vm_stat']['Swapouts']:
        r['status'] = 'BLOCKED_PREFLIGHT';save();return
    r['status'] = 'RUNNING';r['model_calls'] = 1;save()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='nova-held11-93-') as temp:
        output = Path(temp)/'worker.json'
        child = None
        try:
            child = subprocess.Popen([sys.executable, 'tools/evaluate_qwen35_92.py', '--worker', '0', '--out', str(output)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            while child.poll() is None:
                time.sleep(1)
                s = sample('loading_or_generation');r['experiment'].append(s);save()
                if unsafe(s, initial):
                    r['status'] = 'STOPPED_MEMORY_PRESSURE';break
                if s['conflicting_jobs'] or s['active_vm']:
                    r['status'] = 'STOPPED_CONCURRENT_JOB';break
                if time.monotonic()-started >= 90:
                    r['status'] = 'CALL_TIMEOUT';break
            if r['status'] == 'RUNNING':
                if child.returncode or not output.exists():
                    r['status'] = 'WORKER_ERROR'
                else:
                    r['result'] = json.loads(output.read_text())
                    r['status'] = 'COMPLETED' if r['result']['status'] == 'AVAILABLE' else 'TECHNICAL_FAILURE'
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill();child.wait(timeout=3)
            wire = Path(str(output)+'.wire')
            if wire.exists():r['wire_attempt'] = json.loads(wire.read_text())
            subprocess.run(['/opt/homebrew/bin/ollama', 'stop', MODEL], timeout=8, check=True, capture_output=True)
            r['call_and_cleanup_seconds'] = round(time.monotonic()-started, 2)
            r['cleanup_resident_models'] = u.get_json('http://127.0.0.1:11434/api/ps').body['models']
            save()
            recovery_start = time.monotonic()
            while time.monotonic()-recovery_start < 30:
                r['recovery'].append(sample('recovery'));save();time.sleep(2)
            r['process_load_after'] = process_load();save()
    print(r['status'], r['model_calls'], r['call_and_cleanup_seconds'], flush=True)


if __name__ == '__main__':
    main()
