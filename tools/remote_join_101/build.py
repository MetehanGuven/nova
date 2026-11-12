"""One allowlisted portable archive; pinned Qwen100 helpers remain byte-identical."""
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).parent
QWEN_SHA='c8d98a95fa213dcc6b7cc773668129981de5c6ec0f293ff57ebdd9bc7f186a14'


def build(destination):
    dest=Path(destination)
    if dest.exists(): raise ValueError('NEW_ARCHIVE_REQUIRED')
    src=ROOT/'docs/artifacts/NOVA_REMOTE_QWEN_100.tar.gz'
    if hashlib.sha256(src.read_bytes()).hexdigest()!=QWEN_SHA: raise ValueError('QWEN100_ARCHIVE_CHANGED')
    with tarfile.open(src) as tar:
        raw={m.name.removeprefix('nova-qwen-100/'):tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}
    for n,h in json.loads(raw['MANIFEST.json'])['files'].items():
        if hashlib.sha256(raw[n]).hexdigest()!=h: raise ValueError('SOURCE_HASH_CHANGED')
    data={'q100/'+n:b for n,b in raw.items() if n in ('runner.py','native_fit.py') or (n.startswith('base98/') and n.endswith('.py'))}
    for n in ('runner.py','presentation.py','score.py','inputs.json','system.txt','PLAN.md','README_TR.md','grading/gold.json','grading/rubric.json'):
        data[n]=(SOURCE/n).read_bytes()
    # Only extend filename allowlist for per-call measurements; retain all hash/size/path checks.
    old=rb'(?:request|response)';new=rb'(?:request|response|measurements)'
    if raw['collect.py'].count(old)!=1: raise ValueError('COLLECT_ALLOWLIST_SHAPE_CHANGED')
    data['collect.py']=raw['collect.py'].replace(old,new)
    data['QWEN100_SOURCE_EVIDENCE.md']=raw['SOURCE_EVIDENCE.md']
    data['requirements.txt']=b'# Python >=3.11 standard library only. No pip dependencies.\n'
    data['PROVENANCE.json']=json.dumps(dict(source_head='934ba61',qwen100_archive_sha256=QWEN_SHA,
        synthetic_only=True,author='Codex (AI)',human_expert_review='PENDING',real_calls=0,
        gold_origin='fixed prose review of original sources; not computed from candidate list',
        old_claude_digest_runtime_seed='UNVERIFIED_NOT_BACKFILLED',max_calls=12)).encode()
    for n,b in data.items():
        if re.search(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16})\b',b) or b'/Users/metehanguven' in b:
            raise ValueError('PRIVATE_CONTENT_PATTERN:'+n)
    data['MANIFEST.json']=json.dumps(dict(files={n:hashlib.sha256(b).hexdigest() for n,b in sorted(data.items())},synthetic_only=True,stdlib_only=True),indent=2).encode()
    with tarfile.open(dest,'x:gz') as tar:
        for n,b in sorted(data.items()):
            info=tarfile.TarInfo('nova-join-101/'+n);info.size=len(b);info.mode=0o600;info.mtime=0
            tar.addfile(info,io.BytesIO(b))
    return hashlib.sha256(dest.read_bytes()).hexdigest()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('destination');print(build(p.parse_args().destination))
