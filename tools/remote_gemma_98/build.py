"""Explicit export allowlist, never a repository or home-directory archive."""
import ast
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import tarfile
import tempfile

ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).parent
ALLOW=[
'core/actors.py','core/redaction.py','persistence/audit.py',
'research/experiment.py','research/executor.py','research/manual_lab.py',
'research/ai/account_review.py','models/messages.py','models/tasks.py',
'models/classification.py','models/capabilities.py',
 'tools/contracts.py','tools/registry.py','tools/execution_backend.py']

def build(destination):
    destination=Path(destination).resolve()
    if destination.exists():raise ValueError('Never overwrite an existing package')
    bundle_raw=(ROOT/'tools/gemma_eval_97/bundle.json').read_bytes()
    frozen=json.loads((ROOT/'docs/MODEL_EVALUATION_97_PLAN.json').read_text())
    assert hashlib.sha256(bundle_raw).hexdigest()==frozen['source_sha256']['tools/gemma_eval_97/bundle.json']
    bundle=json.loads(bundle_raw)
    with tempfile.TemporaryDirectory(prefix='nova-export-98-') as tmp:
        target=Path(tmp)/'nova-remote-98';target.mkdir()
        for file in ('runner.py','collect.py','smoke.py','README_TR.md','RUNPOD_GUARD.md'):
            shutil.copyfile(SOURCE/file,target/file)
        for relative in ALLOW:
            source=ROOT/'bugbounty_ai'/relative
            assert not source.is_symlink()
            out=target/'bugbounty_ai'/relative;out.parent.mkdir(parents=True,exist_ok=True)
            out.write_bytes(source.read_bytes())
            parent=out.parent
            while parent!=target:
                (parent/'__init__.py').write_text('"""Portable evaluation dependency; no application startup."""\n')
                parent=parent.parent
        ref=bundle['reference95'];man=bundle['manual96']
        # Only contexts/system go to inputs. Recordings and gold are separate.
        inputs=dict(reference95=dict(system=ref['system'],contexts={r['id']:r['context'] for r in ref['inputs']['cases']}),manual96=man['inputs'])
        gold={c['id']:c for c in ref['expectations']['cases']}
        fixture=json.loads((ROOT/'bugbounty_ai/tests/fixtures/model_matrix_86.json').read_text())
        for case in ('held-11','held-13'):
            row=next(r for r in fixture['cases'] if r['id']==case)
            gold[case]=dict(row['expected'],reason_rubric=row['reason_rubric'])
        (target/'grading').mkdir()
        documents={'inputs.json':inputs,'recordings.json':man['recordings'],
                   'grading/gold.json':dict(reference95=gold,manual96=man['expectations']),
                   'grading/rubric.json':ref['rubric'],
                   'PROVENANCE.json':dict(source_head='934ba61',source_bundle_sha256=hashlib.sha256((ROOT/'tools/gemma_eval_97/bundle.json').read_bytes()).hexdigest(),
                       frozen_provenance=bundle['provenance'],human_expert_review='PENDING',historical_results_included=False)}
        for name,data in documents.items():
            (target/name).write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
        original=(ROOT/'tools/evaluate_model_contract_85.py').read_text()
        func=next(n for n in ast.parse(original).body if isinstance(n,ast.FunctionDef) and n.name=='baseline')
        (target/'comparator.py').write_text(ast.get_source_segment(original,func)+'\n')
        (target/'requirements.txt').write_text('# Python >=3.11 standard library only; no pip dependencies.\n')
        files={str(p.relative_to(target)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(target.rglob('*')) if p.is_file()}
        patterns=[rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',rb'\b(?:sk-[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16})\b']
        for p in target.rglob('*'):
            if p.is_file():
                if any(re.search(x,p.read_bytes()) for x in patterns):raise ValueError('Secret pattern; content not printed')
                if b'MetehanGuven/nova' in p.read_bytes() or b'/Users/metehanguven' in p.read_bytes():raise ValueError('Private repo/account path leaked')
        manifest=dict(model='gemma4:31b-it-qat',files=files,stdlib_only=True,allowlist_export=True,live_execution_blocked=True,automatic_deletion_mode_blocked=True,supervised_manual_available=True,provider_auto_delete=False,cgroup_memory_guard='v1/v2 visible hierarchy; host/container minimum; 20 percent headroom; fail closed')
        (target/'MANIFEST.json').write_text(json.dumps(manifest,indent=2)+'\n')
        with tarfile.open(destination,'x:gz') as archive:
            for p in sorted(target.rglob('*')):
                if p.is_file():
                    raw=p.read_bytes();info=tarfile.TarInfo('nova-remote-98/'+str(p.relative_to(target)))
                    info.size=len(raw);info.mode=0o644;info.uid=info.gid=0;info.uname=info.gname='';info.mtime=0
                    archive.addfile(info,io.BytesIO(raw))
    print(destination,hashlib.sha256(destination.read_bytes()).hexdigest())

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('destination');build(p.parse_args().destination)
