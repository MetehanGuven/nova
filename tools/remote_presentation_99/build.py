"""Explicit synthetic export; reuse verified remote98 helper bytes."""
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).parent

def build(destination):
    destination=Path(destination)
    if destination.exists():raise ValueError('NEW_ARCHIVE_REQUIRED')
    frozen=ROOT/'tools/presentation_99'
    manifest=json.loads((frozen/'manifest.json').read_text())
    for n,h in manifest['files'].items():
        if hashlib.sha256((frozen/n).read_bytes()).hexdigest()!=h:raise ValueError('FROZEN_PRESENTATION_CHANGED')
    data={}
    with tarfile.open(ROOT/'docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz') as tar:
        raw={m.name.removeprefix('nova-remote-98/'):tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}
    m=json.loads(raw['MANIFEST.json'])
    for n,h in m['files'].items():
        if hashlib.sha256(raw[n]).hexdigest()!=h:raise ValueError('REMOTE98_HASH_CHANGED')
    for n,b in raw.items():
        if n in ('runner.py','collect.py','comparator.py') or (n.startswith('bugbounty_ai/') and n.endswith('.py')):
            data['base98/'+n]=b
    for n in ('runner.py','native_fit.py','NATIVE_FIT.md','SOURCE_EVIDENCE.json','README_TR.md'):
        data[n]=(SOURCE/n).read_bytes()
    data['collect.py']=raw['collect.py']
    for src,dst in [('comparison.inputs.json','inputs.json'),('system.txt','system.txt'),
                    ('comparison.expectations.json','grading/expectations.json'),
                    ('presentation.lock.json','presentation.lock.json')]:
        data[dst]=(frozen/src).read_bytes()
    data['COMPARISON_PLAN.md']=(ROOT/'docs/PRESENTATION_99_COMPARISON_PLAN.md').read_bytes()
    data['requirements.txt']=b'# Python >=3.11 standard library only; no pip install.\n'
    data['PROVENANCE.json']=(json.dumps(dict(author='Codex (AI)',human_expert_review='PENDING',synthetic_only=True,
        source_head='934ba61',source_remote98_archive_sha256=hashlib.sha256((ROOT/'docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz').read_bytes()).hexdigest(),
        frozen_manifest_sha256=hashlib.sha256((frozen/'manifest.json').read_bytes()).hexdigest(),model_calls=0,
        native_fit_status='SOURCE_BOUND_VERIFIED_RUNTIME_CHECKS_REQUIRED'),indent=2)+'\n').encode()
    secret=rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b'
    for b in data.values():
        if re.search(secret,b) or b'/Users/metehanguven' in b or b'MetehanGuven/nova' in b:
            raise ValueError('PRIVATE_CONTENT_PATTERN')
    data['MANIFEST.json']=(json.dumps(dict(files={n:hashlib.sha256(b).hexdigest() for n,b in sorted(data.items())},
        stdlib_only=True,synthetic_only=True,native_fit_status='SOURCE_BOUND_VERIFIED_RUNTIME_CHECKS_REQUIRED'),indent=2)+'\n').encode()
    with tarfile.open(destination,'x:gz') as tar:
        for n,b in sorted(data.items()):
            info=tarfile.TarInfo('nova-presentation-99/'+n);info.size=len(b);info.mode=0o600;info.mtime=0
            tar.addfile(info,io.BytesIO(b))
    return hashlib.sha256(destination.read_bytes()).hexdigest()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('destination');print(build(p.parse_args().destination))
