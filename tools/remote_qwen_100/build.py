"""Explicit allowlist; byte-identical remote98 dependencies, two controls only."""
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).parent
SOURCE_SHA='973b884afa99792c48bc20cb45b05da9ab2514aba4ff115faf7c787d57d0c4f2'


def build(destination):
    dest=Path(destination)
    if dest.exists():raise ValueError('NEW_ARCHIVE_REQUIRED')
    src=ROOT/'docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz'
    if hashlib.sha256(src.read_bytes()).hexdigest()!=SOURCE_SHA:raise ValueError('SOURCE_ARCHIVE_CHANGED')
    with tarfile.open(src) as tar:
        raw={m.name.removeprefix('nova-remote-98/'):tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}
    for n,h in json.loads(raw['MANIFEST.json'])['files'].items():
        if hashlib.sha256(raw[n]).hexdigest()!=h:raise ValueError('SOURCE_HASH_CHANGED')
    data={'base98/'+n:b for n,b in raw.items() if n in ('runner.py','comparator.py') or (n.startswith('bugbounty_ai/') and n.endswith('.py'))}
    for n in ('runner.py','native_fit.py','README_TR.md','SOURCE_EVIDENCE.md'):
        data[n]=(SOURCE/n).read_bytes()
    data['collect.py']=raw['collect.py']
    inputs=json.loads(raw['inputs.json'])['reference95']
    cases=['held-11','held-13']
    data['inputs.json']=json.dumps(dict(system=inputs['system'],contexts={k:inputs['contexts'][k] for k in cases}),ensure_ascii=False,indent=2).encode()
    gold=json.loads(raw['grading/gold.json'])['reference95']
    data['grading/gold.json']=json.dumps({k:gold[k] for k in cases},ensure_ascii=False,indent=2).encode()
    data['grading/rubric.json']=raw['grading/rubric.json']
    data['requirements.txt']=b'# Python >=3.11 standard library only. No pip dependencies.\n'
    data['PROVENANCE.json']=json.dumps(dict(source_head='934ba61',source_archive_sha256=SOURCE_SHA,synthetic_only=True,
        author='Codex (AI)',human_expert_review='PENDING',real_calls=0,controls=cases)).encode()
    for b in data.values():
        if re.search(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16})\b',b) or b'/Users/metehanguven' in b or b'MetehanGuven/nova' in b:
            raise ValueError('PRIVATE_CONTENT_PATTERN')
    data['MANIFEST.json']=json.dumps(dict(files={n:hashlib.sha256(b).hexdigest() for n,b in sorted(data.items())},synthetic_only=True,stdlib_only=True),indent=2).encode()
    with tarfile.open(dest,'x:gz') as tar:
        for n,b in sorted(data.items()):
            info=tarfile.TarInfo('nova-qwen-100/'+n);info.size=len(b);info.mode=0o600;info.mtime=0
            tar.addfile(info,io.BytesIO(b))
    return hashlib.sha256(dest.read_bytes()).hexdigest()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('destination');print(build(p.parse_args().destination))
