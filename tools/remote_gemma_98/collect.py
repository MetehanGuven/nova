"""Mac-side result pull; SSH credentials stay in the operator's SSH agent/config."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import sys

def verify(archive,destination,*,on_mac=True):
    destination=Path(destination)
    if destination.exists():raise ValueError('Do not overwrite prior results')
    with tarfile.open(archive,'r:gz') as tar:
        members=tar.getmembers()
        if any(not m.isfile() or '/' in m.name or m.name in ('.','..') or m.size>2*1024*1024 for m in members):raise ValueError('Unsafe result archive')
        if sum(m.size for m in members)>20*1024*1024:raise ValueError('Result archive too large')
        allowed=r'(?:plan|state|package)\.json|call-\d{2}\.(?:request|response)\.json|review-\d{2}\.json|RESULTS_SHA256\.json'
        if any(not re.fullmatch(allowed,m.name) for m in members):raise ValueError('Unexpected result file')
        data={m.name:tar.extractfile(m).read() for m in members}
        if len(data)!=len(members):raise ValueError('Duplicate archive member')
    manifest=json.loads(data.pop('RESULTS_SHA256.json'))
    if set(data)!=set(manifest):raise ValueError('Result inventory mismatch')
    for name,raw in data.items():
        if hashlib.sha256(raw).hexdigest()!=manifest[name]:raise ValueError('Result hash mismatch')
    destination.mkdir(parents=True)
    for name,raw in data.items():
        with (destination/name).open('xb') as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
    state=json.loads(data['state.json'])
    receipt=dict(archive_sha256=hashlib.sha256(Path(archive).read_bytes()).hexdigest(),state_sha256=manifest['state.json'],
                 status=state['status'],model_calls=state['model_calls'],verified_on_mac=on_mac,verified_locally=True,complete=state['status'].startswith('COMPLETED'))
    with (destination/'RECEIVED.json').open('x') as f:
        f.write(json.dumps(receipt,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    fd=os.open(destination,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return receipt

def pull(host,remote,out):
    if not re.fullmatch(r'[A-Za-z0-9_.@-]+',host) or host.startswith('-'):raise ValueError('Use a configured SSH host alias')
    if not re.fullmatch(r'/[A-Za-z0-9_./-]+',remote) or '..' in remote:raise ValueError('Safe absolute remote path required')
    out=Path(out).resolve()
    if out.exists() or out.with_suffix('.tar.gz').exists():raise ValueError('New destination required')
    archive=out.with_suffix('.tar.gz');archive.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(['scp','-B',host+':'+remote+'/RESULTS.tar.gz',str(archive)],check=True,timeout=120)
    receipt=verify(archive,out)
    # Receipt is sent only after local byte hashes were verified.
    subprocess.run(['scp','-B',str(out/'RECEIVED.json'),host+':'+remote+'/transfer_ack.json'],check=True,timeout=30)
    print(json.dumps(receipt))

if __name__=='__main__':pull(*sys.argv[1:])
