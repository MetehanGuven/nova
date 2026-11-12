"""Pinned local vLLM transport and admission. Importing this module does not start anything."""
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import time
import urllib.request
from contextlib import contextmanager

from gate_c_v2.harness import _NoRedirect
from gate_c_v2.v2_controller import hard_timeout

ROOT = Path(__file__).resolve().parent
IDENTITY = json.loads((ROOT / 'identity.json').read_text())
MODEL = IDENTITY['model']
CTX, OUTPUT, SEED = 16384, 4096, 11
BASE = 'http://127.0.0.1:8000'
GIB = 1024**3


def validate_snapshot(path):
    path = Path(path).resolve()
    if not path.is_dir():
        raise ValueError('local snapshot missing')
    for name, expected in IDENTITY['files'].items():
        f = path / name
        h = hashlib.sha256() if len(expected) == 64 else hashlib.sha1()
        with f.open('rb') as stream:
            if len(expected) == 40:
                h.update(f'blob {f.stat().st_size}\0'.encode())
            for chunk in iter(lambda: stream.read(8 * 1024**2), b''):
                h.update(chunk)
        if h.hexdigest() != expected:
            raise ValueError('model file mismatch: ' + name)
    # Refuse alternate weight indices or model configuration.
    extra = set(x.name for x in path.iterdir()) - set(IDENTITY['files'])
    if extra - {'.cache'}:
        raise ValueError('unexpected snapshot entries: ' + str(sorted(extra)))
    if json.loads((path / 'config.json').read_text())['quantization_config']['quant_method'] != 'mxfp4':
        raise ValueError('unexpected quantization')
    return path


def resources(directory, *, cold=False):
    fields = ('name,memory.total,memory.free,driver_version,compute_cap')
    lines = subprocess.check_output(['nvidia-smi', '--query-gpu='+fields,
                                     '--format=csv,noheader,nounits'], text=True, timeout=4).strip().splitlines()
    if len(lines) != 1:
        raise ValueError('exactly one visible GPU required')
    name,total,free,driver,cap = (x.strip() for x in lines[0].split(','))
    if ('H100 NVL' not in name or cap != '9.0' or int(total) < 90000 or
        tuple(int(x) for x in driver.split('.')) < (580,126,20)):
        raise ValueError('GPU, VRAM or driver acceptance failed')
    if cold and int(free) < 86000:
        raise ValueError('insufficient idle VRAM')
    mem = {l.split(':')[0]: int(l.split()[1])*1024 for l in Path('/proc/meminfo').read_text().splitlines()
           if l.startswith(('MemTotal:', 'MemAvailable:'))}
    # Locate the process cgroup, then check every accessible ancestor up to the mount.
    cg = Path('/sys/fs/cgroup')
    group = next((l.split(':',2)[2] for l in Path('/proc/self/cgroup').read_text().splitlines() if l.startswith('0::')), None)
    if group is None:
        raise ValueError('cgroup v2 required for this pilot')
    mounts = [l.split() for l in Path('/proc/self/mountinfo').read_text().splitlines()
              if ' - cgroup2 ' in l and l.split()[4] == str(cg)]
    if len(mounts) != 1:
        raise ValueError('ambiguous cgroup mount')
    rel = Path(group).relative_to(Path(mounts[0][3]))
    leaf = cg / rel
    if not leaf.is_dir():
        raise ValueError('cgroup location unverified')
    limits = []
    for d in (leaf, *leaf.parents):
        value = (d / 'memory.max').read_text().strip()
        used = int((d / 'memory.current').read_text())
        if value != 'max':
            limits.append((int(value), used))
        if d == cg:
            break
    ram = min([mem['MemTotal'], *[limit for limit,_ in limits]])
    available = min([mem['MemAvailable'], *[limit-used for limit,used in limits]])
    swaps = Path('/proc/swaps').read_text().splitlines()
    swapouts = int(next(l.split()[1] for l in Path('/proc/vmstat').read_text().splitlines() if l.startswith('pswpout ')))
    disk = shutil.disk_usage(directory).free
    if ram < 150*GIB or available < 12*GIB or len(swaps) != 1 or disk < 10*GIB:
        raise ValueError('RAM/headroom/swap/disk acceptance failed')
    return dict(gpu=name,vram_mib=int(total),free_vram_mib=int(free),driver=driver,
                compute_capability=cap,ram_bytes=ram,ram_available_bytes=available,free_disk_bytes=disk,
                swapouts=swapouts,active_swap_devices=0)


class LocalVllm:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def request(self, path, body=None):
        if path not in ('/health','/version','/v1/models','/v1/chat/completions/render','/v1/chat/completions'):
            raise ValueError('endpoint not permitted')
        data = None if body is None else json.dumps(body, allow_nan=False).encode()
        req = urllib.request.Request(BASE+path,data=data,headers={'Content-Type':'application/json'})
        with self.opener.open(req,timeout=8 if path not in ('/v1/chat/completions',) else 95) as r:
            raw = r.read(2_000_001)
        if len(raw)>2_000_000:
            raise ValueError('response byte limit')
        return json.loads(raw) if raw else {}

    def render(self, request):
        return self.request('/v1/chat/completions/render',request)['token_ids']

    def send(self, request):
        return self.request('/v1/chat/completions',request)


@contextmanager
def serve(snapshot, directory, journal, setup_deadline, image):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('linux/amd64 required')
    if image != IDENTITY['image_linux_amd64']:
        raise ValueError('operator must confirm exact platform image in Runpod')
    if importlib.metadata.version('vllm') != IDENTITY['runtime']:
        raise ValueError('vLLM version mismatch')
    remaining = setup_deadline-time.monotonic()
    if remaining <= 0:
        raise TimeoutError('setup deadline')
    with hard_timeout(remaining):
        resource = resources(directory,cold=True)
        snapshot = validate_snapshot(snapshot)
        # Imported only on the future Pod. No model import or network on Mac.
        import torch
        if (not torch.cuda.is_available() or torch.cuda.device_count()!=1 or
            torch.cuda.get_device_capability(0)!=(9,0) or torch.version.cuda not in ('12.9','13.0')):
            raise ValueError('Torch CUDA stack outside reviewed candidates')
        with socket.socket() as s:
            s.bind(('127.0.0.1',8000))  # reject existing listeners before launching our own
        command = ['vllm','serve',str(snapshot),'--served-model-name',MODEL,'--host','127.0.0.1','--port','8000',
                   '--tensor-parallel-size','1','--max-model-len',str(CTX),'--max-num-seqs','1',
                   '--gpu-memory-utilization','0.90','--cpu-offload-gb','0','--generation-config','vllm',
                   '--enable-scale-out']
        journal.append('runtime_identity', image_operator_confirmed=image,driver=resource['driver'],
                       torch=torch.__version__,cuda=torch.version.cuda,model_revision=IDENTITY['revision'],
                       snapshot_verified=True,command=command,resources=resource)
        env = dict(os.environ, HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1', HF_HUB_DISABLE_TELEMETRY='1',
                   VLLM_NO_USAGE_STATS='1')
        proc = None
    try:
        with (directory/'vllm.log').open('xb') as log:
            proc = subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,env=env)
        server = LocalVllm()
        while True:
            if proc.poll() is not None:
                raise RuntimeError('vLLM exited during setup')
            remaining=setup_deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError('setup deadline')
            try:
                with hard_timeout(min(2,remaining)): server.request('/health')
                break
            except OSError:
                time.sleep(min(0.5,max(0,setup_deadline-time.monotonic())))
        with hard_timeout(max(0.000001, min(8,setup_deadline-time.monotonic()))):
            version = server.request('/version')
            models = server.request('/v1/models')['data']
        if (proc.poll() is not None or version.get('version') != IDENTITY['runtime'] or
            len(models)!=1 or models[0].get('id')!=MODEL or models[0].get('root')!=str(snapshot)):
            raise ValueError('local server identity mismatch')
        journal.append('server_ready',version=version,models=models)
        yield server
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if proc is not None:
            journal.append('server_closed',returncode=proc.poll(),pod_terminated=False)
