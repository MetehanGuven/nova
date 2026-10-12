"""Owned Kali fixture provisioning only; never imported by production execution."""
import json
import os
from pathlib import Path
import tempfile
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading


class KaliAccountFixture:
    def __init__(self, root, control, variant='vulnerable', shape='ledger', discovery=False, learning=False):
        from bugbounty_ai.tools.terminal_task_runner import TerminalTaskRunner
        from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient
        base = TerminalTaskRunner._build_default_supervisor_client()
        self.client = KaliGuestSupervisorClient(vm_config=base._vm_config,cred_boundary=base._cred_boundary,
            guest_root='/tmp/nova-account-acceptance-'+uuid.uuid4().hex)
        self.root, self.control = Path(root), Path(control)
        self.root.mkdir(parents=True, exist_ok=True)
        self.control.mkdir(parents=True, exist_ok=True)
        self.guest = self.client._guest_state + '/fixture'
        (self.root/'owned-guest-root.txt').write_text(self.guest)
        self.variant, self.shape = variant, shape
        self.discovery=discovery
        self.learning=learning
        self.document = b''
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_GET(self):
                self.send_response(200 if self.path == '/program' else 404)
                self.end_headers()
                if self.path == '/program': self.wfile.write(owner.document)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.program_url = f'http://127.0.0.1:{self.server.server_port}/program'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def command(self, code):
        rc, _, _ = self.client._exec_vmrun('runProgramInGuest', ['/usr/bin/python3', '-c', code])
        if rc: raise RuntimeError('Owned fixture operation failed')

    def start(self):
        self.command('import os; os.makedirs('+repr(self.guest)+',mode=0o700)')
        repo = Path(__file__).resolve().parents[1]
        independent = self.shape in ('receipts', 'notebook')
        files = (repo/'tools/independent_account_apps.py',) if independent else (repo/'tools/owned_account_fixture.py', repo/'bugbounty_ai/guest/account_evidence.py')
        for file in files:
            self.client.copy_to_guest(str(file),self.guest+'/'+file.name)
        script = '''import json,os,pathlib,signal,threading
from owned_account_fixture import OwnedAccountFixture
root=pathlib.Path(__file__).parent
stop=threading.Event()
signal.signal(signal.SIGTERM,lambda *_:stop.set())
f=OwnedAccountFixture(root,root,variant=VARIANT,shape=SHAPE).start()
f.public.update(version=2,environment='KALI',source_url=SOURCE)
p=root/'account-boundary.json'
p.write_text(json.dumps({'contract':f.public,'credentials':f.credentials}));p.chmod(0o600)
(root/'program.txt').write_text(f.document())
(root/'ready.json').write_text(json.dumps({'pid':os.getpid(),'target':f.target_url}))
try:stop.wait(1800)
finally:
 f.stop()
 p.unlink(missing_ok=True)
'''.replace('VARIANT',repr(self.variant)).replace('SHAPE',repr(self.shape)).replace('SOURCE',repr(self.program_url))
        if self.learning:
            if not independent:
                raise ValueError('Learning acceptance requires an independent application')
            script=script.replace(').start()', ',learning=True).start()')
            script=script.replace("f.public.update(version=2,environment='KALI',source_url=", "f.public.update(source_url=")
        if independent and self.discovery:
            script=script.replace(').start()', ',discovery=True).start()')
        if independent:
            script = script.replace('from owned_account_fixture import OwnedAccountFixture', 'from independent_account_apps import IndependentAccountApp as OwnedAccountFixture')
        path=self.root/'fixture_runner.py';path.write_text(script)
        self.client.copy_to_guest(str(path),self.guest+'/runner.py')
        self.command("import subprocess; subprocess.Popen(["+repr('/usr/bin/python3')+","+repr(self.guest+'/runner.py')+"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)")
        end=time.monotonic()+20
        while True:
            try:
                self.ready=self.client.read_guest_json(self.guest+'/ready.json');break
            except Exception:
                if time.monotonic()>end:raise RuntimeError('Owned fixture readiness unavailable') from None
                time.sleep(.2)
        # Copy directly to private files, never display credentials or response bodies.
        private=self.control/'account-boundary.json';private.touch(mode=0o600)
        rc,_,_=self.client._exec_vmrun('copyFileFromGuestToHost',[self.guest+'/account-boundary.json',str(private)])
        if rc:raise RuntimeError('Private fixture contract transfer failed')
        private.chmod(0o600)
        doc=self.root/'program.txt'
        rc,_,_=self.client._exec_vmrun('copyFileFromGuestToHost',[self.guest+'/program.txt',str(doc)])
        if rc:raise RuntimeError('Fixture source transfer failed')
        self.document=doc.read_bytes()
        return self

    def counts(self):
        hits=self.client.read_guest_json(self.guest+'/requests.json')
        return {'total':len(hits),'cookie':sum(h['cookie'] for h in hits),
            'excluded':sum(h.get('excluded', h['path']=='/excluded') for h in hits),
            **{k:sum(h['identity']==k for h in hits) for k in ('owner','other','anonymous')}}

    def stop(self):
        try:
            if hasattr(self,'ready'):
                cmdline='/proc/'+str(self.ready['pid'])+'/cmdline'
                self.command('import pathlib,os,signal; p='+str(self.ready['pid'])+'; assert '+repr(self.guest+'/runner.py')+' in pathlib.Path('+repr(cmdline)+').read_text(); os.kill(p,signal.SIGTERM)')
        finally:
            self.server.shutdown();self.server.server_close();self.thread.join(2)


if __name__ == '__main__':
    import argparse
    import signal
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root');parser.add_argument('control')
    parser.add_argument('--variant',choices=('vulnerable','fixed','shared','ambiguous'),default='vulnerable')
    parser.add_argument('--shape',choices=('ledger','documents','receipts','notebook'),default='ledger')
    parser.add_argument('--discovery',action='store_true')
    parser.add_argument('--learning',action='store_true')
    args=parser.parse_args();done=threading.Event()
    signal.signal(signal.SIGINT,lambda *_:done.set())
    signal.signal(signal.SIGTERM,lambda *_:done.set())
    fixture=KaliAccountFixture(args.root,args.control,args.variant,args.shape,args.discovery,args.learning)
    try:
        fixture.start()
        print(json.dumps({'program_url':fixture.program_url,'fixture_root':str(fixture.root)}),flush=True)
        done.wait(1500)
        print(json.dumps({'counts':fixture.counts()}),flush=True)
    finally:fixture.stop()
