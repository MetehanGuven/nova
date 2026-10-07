"""Owned two-account JSON fixture and private operator contract for local acceptance.

Usage: python -m tools.owned_account_fixture ROOT CONTROL_DIR --variant fixed
Generated credentials are printed nowhere and stay in a mode-0600 profile file.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from bugbounty_ai.app.account_contract import digest
except ModuleNotFoundError:
    from account_evidence import digest  # Standalone owned Kali acceptance helper.


class OwnedAccountFixture:
    def __init__(self, root, control_dir, *, variant='vulnerable', shape='ledger'):
        if variant not in ('vulnerable', 'fixed', 'shared', 'invalid', 'redirect', 'changing', 'mixed', 'anonymous', 'reflect'):
            raise ValueError('Unknown fixture variant')
        if shape not in ('ledger', 'documents'):
            raise ValueError('Unknown fixture shape')
        self.root, self.control = Path(root), Path(control_dir)
        self.variant, self.shape = variant, shape
        self.credentials = {k: secrets.token_urlsafe(32) for k in ('owner', 'other')}
        self.subjects = {k: secrets.token_hex(12) for k in ('owner', 'other')}
        nonce = secrets.token_hex(6)
        self.identity_path = '/identity' if shape == 'ledger' else '/api/session/self'
        self.object_path = '/invoices/' + nonce if shape == 'ledger' else '/workspace/item/' + nonce
        self.record = {'owner': self.subjects['owner'], 'id': nonce, 'amount': 73} if shape == 'ledger' else {'author': self.subjects['owner'], 'document': ['owned', nonce]}
        self.hits = []
        self.on_request = None
        self._servers = []
        self._threads = []
        self._lock = threading.Lock()

    def start(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.control.mkdir(parents=True, exist_ok=True)
        self.revision = self.root / 'revision'
        self.revision.write_text('v1')
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                if self.server.kind == 'program':
                    if self.path != '/program':
                        self.send_error(404); return
                    data = owner.document().encode(); status = 200; kind = 'text/plain'
                else:
                    subject = next((k for k,v in owner.credentials.items() if self.headers.get('Authorization') == 'Bearer ' + v), 'anonymous')
                    with owner._lock:
                        owner.hits.append({'path': self.path, 'method': 'GET', 'identity': subject, 'cookie': bool(self.headers.get('Cookie'))})
                        (owner.root / 'requests.json').write_text(json.dumps(owner.hits))
                    if owner.on_request:
                        owner.on_request(dict(owner.hits[-1]))
                    status, body = 200, {'public': 'owned guide'}
                    if self.path == owner.identity_path:
                        actual = 'owner' if owner.variant == 'mixed' and subject == 'other' else subject
                        if actual == 'anonymous' or (owner.variant == 'invalid' and subject == 'other'):
                            status, body = 401, {'denied': True}
                        else:
                            body = {'account': {'id': owner.subjects[actual]}} if owner.shape == 'ledger' else {'user': owner.subjects[actual]}
                    elif self.path == owner.object_path:
                        allowed = subject == 'owner' or (subject == 'other' and owner.variant != 'fixed') or owner.variant in ('shared', 'anonymous')
                        if not allowed:
                            status, body = 403, {'denied': True}
                        elif owner.variant == 'redirect' and subject == 'other':
                            self.send_response(302); self.send_header('Location', '/excluded'); self.send_header('Content-Length','0'); self.end_headers(); return
                        else:
                            record = owner.record
                            if owner.variant == 'changing' and subject == 'other' and sum(r['path'] == self.path and r['identity'] == 'other' for r in owner.hits) > 1:
                                record = {'different': True}
                            body = {'invoice': record} if owner.shape == 'ledger' else {'document': {'content': record}}
                            if owner.variant == 'reflect':
                                body['reflected'] = owner.credentials.get(subject, '')
                    elif self.path != '/':
                        status, body = 404, {'not_found': True}
                    data = json.dumps(body).encode(); kind = 'application/json'
                self.send_response(status)
                self.send_header('Content-Type', kind)
                self.send_header('Content-Length', str(len(data)))
                # Cookie from the target must never select or contaminate a leg.
                if self.server.kind == 'target':
                    self.send_header('Set-Cookie', 'fixture_cookie=ignored; Path=/')
                self.end_headers(); self.wfile.write(data)
        for kind in ('target','program'):
            server = ThreadingHTTPServer(('127.0.0.1',0), Handler); server.kind=kind
            self._servers.append(server)
            thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start(); self._threads.append(thread)
        self.target_url=f'http://127.0.0.1:{self._servers[0].server_port}/'
        self.program_url=f'http://127.0.0.1:{self._servers[1].server_port}/program'
        self.public = {'version':1, 'source_url': self.program_url, 'identity_url': self.target_url.rstrip('/')+self.identity_path,
            'object_url': self.target_url.rstrip('/')+self.object_path, 'public_url': self.target_url,
            'identity_pointer': '/account/id' if self.shape == 'ledger' else '/user',
            'record_pointer': '/invoice' if self.shape == 'ledger' else '/document/content',
            'owner_subject_sha256': digest(self.subjects['owner']), 'other_subject_sha256': digest(self.subjects['other']),
            'record_sha256': digest(self.record), 'access': 'shared' if self.variant == 'shared' else 'owner_only'}
        path = self.control / 'account-boundary.json'
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as stream: json.dump({'contract':self.public, 'credentials':self.credentials},stream)
        (self.root/'requests.json').write_text('[]')
        return self

    def document(self):
        return ('Document revision: '+self.revision.read_text().strip()+'\nOwned local account comparison\nSafe harbor: operator owns the local target and both test accounts.\n'
            + 'Account boundary contract SHA256: '+digest(self.public)+'\n'
            + 'In scope\n'+'\n'.join(self.public[k] for k in ('public_url','identity_url','object_url'))
            + '\nOut of scope\n'+self.target_url+'excluded\nAllowed actions\nobserve.response\nRules of engagement\nNo data modification\n')

    def stop(self):
        for server in self._servers: server.shutdown(); server.server_close()
        for thread in self._threads: thread.join(timeout=2)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root'); parser.add_argument('control_dir'); parser.add_argument('--variant',default='vulnerable'); parser.add_argument('--shape',default='ledger')
    args=parser.parse_args(); stop=threading.Event()
    signal.signal(signal.SIGINT,lambda *_:stop.set()); signal.signal(signal.SIGTERM,lambda *_:stop.set())
    fixture=OwnedAccountFixture(args.root,args.control_dir,variant=args.variant,shape=args.shape).start()
    print(json.dumps({'program_url':fixture.program_url,'target_url':fixture.target_url}),flush=True)
    try: stop.wait()
    finally: fixture.stop()
