"""Pinned local vLLM transport and admission. Importing this module does not start anything."""
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import re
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
GPU_UTILIZATION = 0.92
DRIVER_FLOOR = (580, 126, 20)
PROFILE = 'a100-sxm-80gb'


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


def gpu_resources(output, *, cold):
    lines = output.strip().splitlines()
    if len(lines) != 1:
        raise ValueError('exactly one visible GPU required')
    name, total, free, driver, cap, mig = (x.strip() for x in lines[0].split(','))
    total, free = int(total), int(free)
    if (name != 'NVIDIA A100-SXM4-80GB' or cap != '8.0' or mig != 'Disabled'
        or total < 78000 or not 0 <= free <= total
        or not re.fullmatch(r'\d+\.\d+\.\d+', driver)
        or tuple(int(x) for x in driver.split('.')) < DRIVER_FLOOR):
        raise ValueError('A100 SXM 80 GB / SM80 / MIG / VRAM / driver acceptance failed')
    cold_floor = math.ceil(GPU_UTILIZATION * total) + 2048
    if cold and free < cold_floor:
        raise ValueError('insufficient idle VRAM')
    return dict(gpu=name, vram_mib=total, free_vram_mib=free, driver=driver,
                compute_capability=cap, mig_mode=mig, cold_free_floor_mib=cold_floor)


def _counter(raw, name):
    if not re.fullmatch(r'[0-9]{1,20}', raw) or int(raw) >= 1 << 64:
        raise ValueError(f'invalid memory counter: {name}')
    return int(raw)


def _memory_mount(read):
    memberships = [line.split(':', 2) for line in read('/proc/self/cgroup').splitlines()]
    if any(not re.fullmatch(r'[0-9]+', number) or number == '0' and controllers
           for number, controllers, _ in memberships):
        raise ValueError('invalid cgroup membership')
    legacy = [path for number, controllers, path in memberships
              if number != '0' and 'memory' in controllers.split(',')]
    unified = [path for number, controllers, path in memberships if number == '0' and not controllers]
    version, paths = (1, legacy) if legacy else (2, unified)
    if len(paths) != 1:
        raise ValueError('memory cgroup membership unavailable or ambiguous')

    def absolute(raw):
        if not raw.startswith('/') or '..' in Path(raw).parts:
            raise ValueError('unsupported cgroup path')
        return Path(raw)

    member = absolute(paths[0])
    matches = []
    for line in read('/proc/self/mountinfo').splitlines():
        left, right = line.split(' - ', 1)
        fs, _, options = right.split()
        if not (version == 2 and fs == 'cgroup2' or
                version == 1 and fs == 'cgroup' and 'memory' in options.split(',')):
            continue
        def decode(field):
            return absolute(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), field))

        root, mount = map(decode, left.split()[3:5])
        # Membership may be rendered relative to the cgroup namespace root.
        # Verify the process at the candidate leaf instead of guessing.
        candidates = {mount / member.relative_to('/')}
        if member.is_relative_to(root):
            candidates.add(mount / member.relative_to(root))
        for leaf in candidates:
            try:
                pids = read(leaf / 'cgroup.procs').split()
            except FileNotFoundError:
                continue
            if str(os.getpid()) in pids:
                matches.append((root, mount, leaf))
    if len(matches) != 1:
        raise ValueError('memory cgroup mount unavailable or ambiguous')
    return (version, *matches[0])


def cgroup_memory(sample, read=None):
    def read_file(path):
        return Path(path).read_text().strip()

    read = read or read_file
    version, root, mount, leaf = _memory_mount(read)
    levels = []
    sample.update(cgroup_version=version, cgroup_mount_root=str(root),
                  cgroup_mountpoint=str(mount), cgroup_path=str(leaf), cgroup_memory_levels=levels)
    limit_name, usage_name = (('memory.limit_in_bytes', 'memory.usage_in_bytes')
                              if version == 1 else ('memory.max', 'memory.current'))
    if version == 1:
        # Linux/amd64 v1 exposes PAGE_COUNTER_MAX * PAGE_SIZE as an integer.
        page_size = os.sysconf('SC_PAGE_SIZE')
        unlimited = str(((1 << 63) - 1) // page_size * page_size)
    else:
        unlimited = 'max'
    for group in (leaf, *leaf.parents):
        def get(name):
            return read(group / name)

        # A real v2 hierarchy root has no memory.max/current/swap.current.
        # A mounted non-root cgroup still exposes cgroup.type.
        try:
            raw = get(limit_name)
        except FileNotFoundError:
            if not (version == 2 and group == mount and group != leaf and root == Path('/')):
                raise
            for name in ('cgroup.type', usage_name, 'memory.swap.current'):
                try:
                    get(name)
                except FileNotFoundError:
                    continue
                raise ValueError(f'incomplete cgroup v2 root accounting: {group}')
            if 'memory' not in get('cgroup.controllers').split():
                raise
            break
        limit = None if raw == unlimited else _counter(raw, limit_name)
        used = _counter(get(usage_name), usage_name)
        if version == 1:
            if get('memory.use_hierarchy') != '1':
                raise ValueError('non-hierarchical v1 memory accounting')
            stat = dict(line.split() for line in get('memory.stat').splitlines())
            swap = _counter(stat.get('total_swap', ''), 'total_swap')
            if group == mount:
                inherited = stat.get('hierarchical_memory_limit', '')
                inherited = None if inherited == unlimited else _counter(inherited, 'hierarchical_memory_limit')
                if inherited != limit:
                    sample['cgroup_inherited_limit_bytes'] = inherited
                    raise ValueError('v1 inherited memory limit differs from visible mount limit')
        else:
            swap = _counter(get('memory.swap.current'), 'memory.swap.current')
        levels.append(dict(path=str(group), limit_bytes=limit, usage_bytes=used,
                           available_bytes=None if limit is None else max(0, limit - used), swap_bytes=swap))
        if group == mount:
            break
    bounded = [level for level in levels if level['limit_bytes'] is not None]
    return levels, bounded


def resources(directory, *, cold=False, before_download=False, sample=None):
    sample = {} if sample is None else sample
    fields = 'name,memory.total,memory.free,driver_version,compute_cap,mig.mode.current'
    gpu_row = subprocess.check_output(['nvidia-smi', '--query-gpu='+fields,
                                       '--format=csv,noheader,nounits'], text=True, timeout=4)
    sample['nvidia_smi_row'] = gpu_row.strip()
    sample.update(gpu_resources(gpu_row, cold=cold or before_download))
    mem = {l.split(':')[0]: int(l.split()[1])*1024 for l in Path('/proc/meminfo').read_text().splitlines()
           if l.startswith(('MemTotal:', 'MemAvailable:'))}
    if not 0 <= mem['MemAvailable'] <= mem['MemTotal'] or mem['MemTotal'] == 0:
        raise ValueError('invalid host memory counters')
    swaps = Path('/proc/swaps').read_text().splitlines()
    if not swaps or swaps[0].split() != ['Filename', 'Type', 'Size', 'Used', 'Priority']:
        raise ValueError('unverified host swap devices')
    vmstat = dict(line.split() for line in Path('/proc/vmstat').read_text().splitlines())
    swapouts = _counter(vmstat.get('pswpout', ''), 'pswpout')
    disk = shutil.disk_usage(directory).free
    disk_floor = 90_000_000_000 if before_download else 10*GIB
    sample.update(host_ram_bytes=mem['MemTotal'], host_ram_available_bytes=mem['MemAvailable'],
                  free_disk_bytes=disk, required_free_disk_bytes=disk_floor,
                  swapouts=swapouts, active_swap_devices=len(swaps)-1)
    levels, bounded = cgroup_memory(sample)
    ram = min([mem['MemTotal'], *[level['limit_bytes'] for level in bounded]])
    available = min([mem['MemAvailable'], ram, *[level['available_bytes'] for level in bounded]])
    sample.update(ram_bytes=ram, ram_available_bytes=available)
    if ram < 150*GIB:
        raise ValueError('effective RAM below 150 GiB')
    if available < 12*GIB:
        raise ValueError('effective available RAM below 12 GiB')
    if len(swaps) != 1 or any(level['swap_bytes'] for level in levels):
        raise ValueError('host or cgroup swap is in use')
    if disk < disk_floor:
        raise ValueError(f'free disk below required {disk_floor} bytes')
    return sample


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


def preflight(directory, image, *, before_download=False, sample=None):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('linux/amd64 required')
    if image != IDENTITY['image_linux_amd64']:
        raise ValueError('operator must confirm exact platform image in Runpod')
    if importlib.metadata.version('vllm') != IDENTITY['runtime']:
        raise ValueError('vLLM version mismatch')
    resource = resources(directory, cold=True, before_download=before_download, sample=sample)
    # Imported only on the future Pod. No model import or network on Mac.
    import torch
    if (not torch.cuda.is_available() or torch.cuda.device_count() != 1
        or torch.cuda.get_device_capability(0) != (8, 0)
        or torch.version.cuda not in ('12.9', '13.0')):
        raise ValueError('Torch CUDA stack outside reviewed A100 candidates')
    with socket.socket() as s:
        s.bind(('127.0.0.1', 8000))  # reject existing listeners before launching our own
    return dict(resource, torch=torch.__version__, cuda=torch.version.cuda)


def server_command(snapshot):
    return ['vllm', 'serve', str(snapshot), '--served-model-name', MODEL,
            '--host', '127.0.0.1', '--port', '8000', '--tensor-parallel-size', '1',
            '--max-model-len', str(CTX), '--max-num-seqs', '1',
            '--gpu-memory-utilization', str(GPU_UTILIZATION), '--cpu-offload-gb', '0',
            '--offload-group-size', '0', '--model-impl', 'vllm', '--load-format', 'safetensors',
            '--attention-backend', 'TRITON_ATTN', '--moe-backend', 'marlin',
            '--generation-config', 'vllm', '--enable-scale-out']


def verify_marlin_log(path):
    # The v0.33.0 selector logs the backend it actually selected.
    with path.open('r', errors='replace') as log:
        found = {m for line in log for m in re.findall(r"Using '([^']+)' Mxfp4 MoE backend\.", line)}
    if found != {'MARLIN'}:
        raise ValueError(f'MXFP4 Marlin selection not verified: {sorted(found)}')


@contextmanager
def serve(snapshot, directory, journal, setup_deadline, image):
    remaining = setup_deadline-time.monotonic()
    if remaining <= 0:
        raise TimeoutError('setup deadline')
    with hard_timeout(remaining):
        resource = preflight(directory, image)
        snapshot = validate_snapshot(snapshot)
        command = server_command(snapshot)
        journal.append('runtime_identity', profile=PROFILE, image_operator_confirmed=image,driver=resource['driver'],
                       torch=resource['torch'],cuda=resource['cuda'],model_revision=IDENTITY['revision'],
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
        verify_marlin_log(directory/'vllm.log')
        journal.append('server_ready',version=version,models=models,mxfp4_backend_observed='MARLIN')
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


def main(argv=None):
    import argparse
    import sys

    parser = argparse.ArgumentParser(description='A100 pre-download admission, with no model or server')
    parser.add_argument('command', choices=['resources'])
    parser.add_argument('--image', required=True, help='exact image confirmed in the Runpod console')
    parser.add_argument('--directory', default='/workspace')
    args = parser.parse_args(argv)
    sample = {}
    try:
        result = preflight(args.directory, args.image, before_download=True, sample=sample)
    except (OSError, ValueError, RuntimeError, ImportError, LookupError, subprocess.SubprocessError) as exc:
        print(json.dumps(dict(status='BLOCKED', reason=f'{type(exc).__name__}: {exc}',
                              resources=sample), indent=2))
        return 2
    print(json.dumps(dict(status='ACCEPTED', reason='pre-download resource and runtime gates passed',
                          resources=result), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
