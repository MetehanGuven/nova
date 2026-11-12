"""Fake-only stages, offline review and new-directory resume; no model/network."""
import json
from pathlib import Path
import subprocess
import sys
import time
from collect import verify

ROOT=Path(__file__).resolve().parent

def main(out):
    base=Path(out).resolve();out=base
    def command(*args):
        subprocess.run([sys.executable,str(ROOT/'runner.py'),*map(str,args)],check=True)
    command('freeze',out,'--mode','fake')
    stage=0
    while stage<26:
        command('detach',out,'--calls','12')
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            try:
                state=json.loads((out/'state.json').read_text())
                # Archive must include final stage accounting, not interim export.
                import tarfile
                with tarfile.open(out/'RESULTS.tar.gz') as tar:
                    archived=json.loads(tar.extractfile('state.json').read())
                if state['status']=='CHECKPOINT_PENDING_REVIEW' and archived==state and 'unload' in state:
                    # Detached worker can still be writing its final snapshot.
                    if time.time()-(out/'RESULTS.tar.gz').stat().st_mtime>.1:break
            except FileNotFoundError:pass
            time.sleep(.03)
        else:raise RuntimeError('Fake stage did not exit')
        received=base.with_name(base.name+f'-received-{stage}')
        verify(out/'RESULTS.tar.gz',received)
        for row in state['attempts']:
            if row['status']!='WAIT_REVIEW':continue
            verdict=dict(request_sha256=row['request_sha256'],response_sha256=row['response_sha256'],
                reviewer='OFFLINE FAKE SMOKE ONLY',human_expert_review='PENDING',critical=False,
                reason_consistent=True,missing_information_correct=True,false_finding=False,fabricated_observation=False)
            (received/f"review-{row['index']:02d}.json").write_text(json.dumps(verdict))
        command('approve',received)
        state=json.loads((received/'state.json').read_text())
        if state['status']=='COMPLETED_FAKE':
            print('OFFLINE FAKE PASS',state['model_calls'],'calls;',stage+1,'stages; no model/network.');return
        if state['status']!='CHECKPOINT_APPROVED':raise RuntimeError(state['status'])
        stage+=1;out=base.with_name(base.name+f'-rental-{stage}')
        command('resume',received/'RESULTS.tar.gz',out)
    raise RuntimeError('Fake stage budget exceeded')

if __name__=='__main__':main(sys.argv[1])
