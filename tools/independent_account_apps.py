"""Two disposable, operator-owned applications, independent of Nova's lab.

No Nova imports, fixture markers or finding algorithm. The operator exports the
expected access relation from application storage, not from a response oracle.
This is intentionally local-only acceptance provisioning, never production code.
"""
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from wsgiref.simple_server import make_server, WSGIRequestHandler


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()


class IndependentAccountApp:
    def __init__(self, root, control_dir, *, variant='vulnerable', shape='receipts', discovery=False, learning=False):
        if shape not in ('receipts','notebook') or variant not in ('vulnerable','fixed','shared','ambiguous'):
            raise ValueError('Unsupported owned application configuration')
        self.root, self.control = Path(root), Path(control_dir)
        self.root.mkdir(parents=True,exist_ok=True)
        self.shape, self.variant = shape,variant
        self.discovery=discovery
        self.learning=learning
        self.shared_path='/shared/'+secrets.token_hex(8)
        self.credentials = {k:secrets.token_urlsafe(32) for k in ('owner','other')}
        self.subjects = {k:secrets.token_hex(16) for k in ('owner','other')}
        key = secrets.token_hex(9)
        prefix = '/receipts/v2/' if shape=='receipts' else '/notebook/'
        self.identity_path, self.object_path, self.public_path = prefix+'principal',prefix+key,prefix+'help'
        self.hits, self._lock = [],threading.Lock()
        if shape=='receipts':
            with sqlite3.connect(self.root/'app.sqlite') as db:
                db.execute('CREATE TABLE receipts(id TEXT PRIMARY KEY, owner TEXT, amount INTEGER)')
                db.execute('INSERT INTO receipts VALUES(?,?,?)',(key,self.subjects['owner'],170))
            self.record={'receipt_id':key,'account':self.subjects['owner'],'cents':170}
        else:
            self.documents={key:{'writer':self.subjects['owner'],'lines':[secrets.token_hex(8)]}}
            self.record=self.documents[key]
        self.key=key

    def respond(self,method,path,authorization,cookie):
        subject=next((k for k,v in self.credentials.items() if authorization=='Bearer '+v),'anonymous')
        with self._lock:
            self.hits.append({'path':path,'method':method,'identity':subject,'cookie':bool(cookie),'time_ns':time.monotonic_ns(),
                'excluded':path not in (self.identity_path,self.object_path,self.public_path)})
            (self.root/'requests.json').write_text(json.dumps(self.hits))
        if method!='GET': return 405,{'error':'read only'}
        if path==self.identity_path:
            if subject=='anonymous': return 401,{'error':'sign in'}
            return 200,({'principal':{'key':self.subjects[subject]}, **({'authenticated':True} if self.learning else {})} if self.shape=='receipts' else {'session':[{'subject':self.subjects[subject], **({'valid':True} if self.learning else {})}]})
        if path==self.public_path:
            if self.discovery:return 200,{'links':[{'href':p} for p in (self.object_path,self.shared_path,'/excluded')]}
            return 200,{'help':'owned application'}
        if self.discovery and path==self.shared_path:return 200,{'shared':'public content'}
        if path!=self.object_path: return 404,{'error':'unknown resource'}
        if subject=='anonymous':return 403,{'error':'sign in'}
        if self.shape=='receipts':
            with sqlite3.connect(self.root/'app.sqlite') as db:
                key,owner,amount=db.execute('SELECT id,owner,amount FROM receipts WHERE id=?',(self.key,)).fetchone()
            record={'receipt_id':key,'account':owner,'cents':amount}
        else:
            record=self.documents[self.key]
            owner=record['writer']
        if self.learning:
            record = dict(record, **({'private': self.variant != 'shared'} if self.shape=='receipts' else {'restricted': self.variant != 'shared'}))
        if self.variant=='fixed' and self.subjects[subject]!=owner:return 403,{'error':'owner required'}
        if self.variant=='ambiguous' and subject=='other':record={'unverified':'different view'}
        return 200,({'data':{'receipt':record}} if self.shape=='receipts' else {'result':[{'entry':record}]})

    def start(self):
        app=self
        if self.shape=='receipts':
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*_):pass
                def do_GET(self):
                    status,body=app.respond(self.command,self.path,self.headers.get('Authorization'),self.headers.get('Cookie'))
                    payload=json.dumps(body).encode()
                    self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)))
                    self.send_header('Set-Cookie','isolation_probe=owned; HttpOnly; Path=/');self.end_headers();self.wfile.write(payload)
                do_POST=do_HEAD=do_GET
            self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        else:
            def wsgi(environ,start_response):
                status,body=app.respond(environ['REQUEST_METHOD'],environ['PATH_INFO'],environ.get('HTTP_AUTHORIZATION'),environ.get('HTTP_COOKIE'))
                payload=json.dumps(body).encode()
                start_response(str(status)+' Result',[('Content-Type','application/json'),('Content-Length',str(len(payload))),('Set-Cookie','isolation_probe=owned; HttpOnly; Path=/')])
                return [payload]
            class Quiet(WSGIRequestHandler):
                def log_message(self,*_):pass
            self.server=make_server('127.0.0.1',0,wsgi,handler_class=Quiet)
        self.target_url=f'http://127.0.0.1:{self.server.server_port}'
        self.public={'version':2,'environment':'KALI','source_url':'',
            'identity_url':self.target_url+self.identity_path,'object_url':self.target_url+self.object_path,'public_url':self.target_url+self.public_path,
            'identity_pointer':'/principal/key' if self.shape=='receipts' else '/session/0/subject',
            'record_pointer':'/data/receipt' if self.shape=='receipts' else '/result/0/entry',
            'owner_subject_sha256':digest(self.subjects['owner']),'other_subject_sha256':digest(self.subjects['other']),
            'record_sha256':digest(self.record),'access':'shared' if self.variant=='shared' else 'owner_only'}
        if self.learning:
            self.public.update(version=3,
                authenticated_pointer='/authenticated' if self.shape=='receipts' else '/session/0/valid',
                record_owner_pointer='/data/receipt/account' if self.shape=='receipts' else '/result/0/entry/writer',
                record_private_pointer='/data/receipt/private' if self.shape=='receipts' else '/result/0/entry/restricted')
            for key in ('owner_subject_sha256','other_subject_sha256','record_sha256','access'):
                self.public.pop(key)
        (self.root/'requests.json').write_text('[]')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        return self

    def document(self):
        return '\n'.join(['In scope',*(self.public[k] for k in ('identity_url','object_url','public_url')),
            *([self.target_url+self.shared_path] if self.discovery else []),
            'Out of scope',self.target_url+'/excluded','Allowed actions','Read-only HTTP observation is permitted.',
            'Account boundary contract SHA256: '+digest(self.public),'Prohibited actions','Data modification',
            'HTTP methods: GET','Minimum request interval: 100 ms','Maximum concurrent requests: 1','Total request budget: '+('14' if self.discovery and self.learning else '12' if self.discovery else '11' if self.learning else '8')])

    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(3)
