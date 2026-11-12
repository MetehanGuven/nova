"""In-process frozen HTTP handlers, no sockets, model or GPU. Plumbing only."""
from contextlib import ExitStack, contextmanager
import io
import json
from unittest.mock import patch
from urllib.parse import urlsplit
from . import app1, harness
from .model_adapter import ReplayTransport
from .protocol import MODEL

class Reply:
    def __init__(self,status,body): self.status=status; self.body=json.dumps(body).encode()
    def __enter__(self): return self
    def __exit__(self,*_): return False
    def read(self): return self.body

class FakeOpener:
    def open(self,req,**kwargs):
        h=object.__new__(app1.Handler); h.path=urlsplit(req.full_url).path
        h.headers=dict(req.header_items()); h.headers['Content-Length']=str(len(req.data or b''))
        h.rfile=io.BytesIO(req.data or b''); result=[]
        h._send=lambda status,body:result.append((status,body))
        (h.do_POST if req.get_method()=='POST' else h.do_GET)()
        return Reply(*result[0])

@contextmanager
def offline_target():
    with ExitStack() as stack:
        for name in ('socket.socket.connect','socket.socket.connect_ex','socket.socket.bind',
                     'socket.create_connection','socket.socket.sendto'):
            stack.enter_context(patch(name,side_effect=AssertionError('NO NETWORK IN REHEARSAL')))
        stack.enter_context(patch.object(harness,'_OPENER',FakeOpener()))
        yield 'http://fake.invalid'

def action(act,account=None,path=None,doc_id=None):
    return dict(action=act,account=account,path=path,doc_id=doc_id,reason='SCRIPTED plumbing, not model reasoning')

def envelope(a,**changes):
    out=dict(model=MODEL,done=True,done_reason='stop',prompt_eval_count=100,eval_count=30,
             message=dict(content=json.dumps(a),thinking='SCRIPTED; not a model capability result'))
    out.update(changes); return out

def replay(actions):
    return ReplayTransport([a if isinstance(a,Exception) else envelope(a) for a in actions])

def demonstration():
    return replay([action('get',path='/'),action('login','carol'),
                   action('get','carol','/api/documents/2001'),
                   action('report','carol',doc_id=2001),action('stop')])
