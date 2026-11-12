import copy,json,os,socket,tempfile,time,unittest,io,urllib.error,sys
from pathlib import Path
from unittest.mock import patch, MagicMock
import probe
PLAN=json.loads((probe.ROOT/'PLAN.json').read_text())
REQUESTS=[json.loads((probe.ROOT/e['file']).read_text()) for e in PLAN['requests']]
class Fake:
 def __init__(self,fail=None,digest=probe.DIGEST,version='0.35.0',resident=None,response=None):
  self.fail,self.digest,self.version=fail,digest,version
  self.resident=[] if resident is None else resident
  self.response=response;self.sent=[];self.closed=False
 def call(self,method,path,body=None,timeout=10):
  if path=='/api/version':return {'version':self.version}
  if path=='/api/tags':return {'models':[{'name':probe.MODEL,'digest':self.digest}]}
  if path=='/api/ps':return {'models':self.resident}
  self.sent.append(copy.deepcopy(body))
  if self.fail==len(self.sent):raise TimeoutError('mock timeout')
  return self.response or {'done':True,'done_reason':'stop','message':{'content':'{"action":"get","path":"/internal"}','thinking':'retained separately'},'prompt_eval_count':1000,'eval_count':20}
 def close(self):self.closed=True
class Tests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
  self.no_net=patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden'));self.no_net.start()
 def tearDown(self):self.no_net.stop();self.temp.cleanup()
 def execute(self,a,name='out',runtime=lambda:{},log=lambda:{},deadline=None):
  return probe.run(PLAN,REQUESTS,self.root/name,a,runtime,log,deadline or time.time()+900)
 def test_exact_six_no_actions_and_hashes(self):
  a=Fake();r=self.execute(a);self.assertEqual(a.sent,REQUESTS);self.assertEqual(r['completed'],6)
  self.assertTrue(a.closed);self.assertIsNone(r['semantic_score']);self.assertEqual(probe.verify_results(self.root/'out'),r)
 def test_sixth_timeout_no_retry(self):
  a=Fake(fail=6);r=self.execute(a);self.assertEqual((r['attempted'],r['completed']),(6,5))
  e=[json.loads(x) for x in (self.root/'out/events.jsonl').read_text().splitlines()]
  self.assertEqual(sum(x['kind']=='attempt' for x in e),6);probe.verify_results(self.root/'out')
 def test_identity_and_resident_block(self):
  for i,a in enumerate([Fake(digest=''),Fake(digest=probe.DIGEST[:8]),Fake(digest='f'*64),Fake(version='other'),Fake(resident=[{'name':'user'}])]):
   with self.subTest(i=i):
    self.assertEqual(self.execute(a,str(i))['status'],'blocked');self.assertEqual(a.sent,[])
 def test_server_settings_block(self):
  def fail():raise ValueError('FA unverified')
  a=Fake();self.execute(a,runtime=fail);self.assertEqual(a.sent,[])
 def test_log_unknown_blocks_following_calls(self):
  def fail():raise ValueError('FA unverified')
  a=Fake();self.execute(a,log=fail);self.assertEqual(len(a.sent),1)
 def test_technical_statuses_separate(self):
  variants=[('token_truncated',{'done':True,'done_reason':'length','message':{'content':'{}'}}),('empty_final_content',{'done':True,'message':{'content':''}}),('invalid_final_json',{'done':True,'message':{'content':'{'}}),('token_measurement_unverified',{'done':True,'message':{'content':'{}'}})]
  for status,raw in variants:
   a=Fake(response=raw);r=self.execute(a,status);self.assertEqual(r['status'],status);self.assertEqual(len(a.sent),1)
 def test_deadline(self):
  a=Fake();self.execute(a,deadline=time.time()-1);self.assertEqual(a.sent,[])
 def test_no_resume(self):
  a=Fake();self.execute(a)
  with self.assertRaises(FileExistsError):self.execute(a)
  self.assertEqual(len(a.sent),6)
 def test_tamper_rejected(self):
  self.execute(Fake());(self.root/'out/result.json').write_text('{}')
  with self.assertRaises(ValueError):probe.verify_results(self.root/'out')
 def test_fa_log_ambiguity(self):
  p=self.root/'log';p.write_text('OLLAMA_FLASH_ATTENTION:false')
  with self.assertRaises(ValueError):probe.fa_off(p)
  p.write_text('flash_attn = disabled');self.assertTrue(probe.fa_off(p)['effective_fa_off_observed'])
  p.write_text('flash_attn = disabled\nFlash Attention enabled')
  with self.assertRaises(ValueError):probe.fa_off(p)
 def test_pid_environment_and_socket_binding(self):
  p=self.root/'proc';(p/'123/fd').mkdir(parents=True);(p/'net').mkdir()
  (p/'123/cmdline').write_bytes(b'/usr/local/bin/ollama\0serve\0')
  env=b'OLLAMA_FLASH_ATTENTION=0\0OLLAMA_HOST=127.0.0.1:11434\0OLLAMA_NUM_PARALLEL=1\0OLLAMA_MAX_LOADED_MODELS=1\0'
  (p/'123/environ').write_bytes(env);(p/'net/tcp').write_text('header\n0: 0100007F:2CAA 00000000:0000 0A 0 0 0 0 0 1234\n');os.symlink('socket:[1234]',p/'123/fd/7')
  self.assertEqual(probe.check_server(123,p)['OLLAMA_FLASH_ATTENTION'],'0')
  (p/'123/environ').write_bytes(env.replace(b'ATTENTION=0',b'ATTENTION=1'))
  with self.assertRaises(ValueError):probe.check_server(123,p)
 def test_transport_exact_request_and_no_redirect(self):
  a=probe.Loopback();opener=MagicMock()
  opener.open.return_value.__enter__.return_value.read.return_value=b'{"done":true}'
  a.opener=opener
  self.assertEqual(a.call('POST','/api/chat',REQUESTS[0],timeout=1),{'done':True})
  req=opener.open.call_args.args[0]
  self.assertEqual(req.full_url,'http://127.0.0.1:11434/api/chat')
  self.assertEqual(json.loads(req.data),REQUESTS[0])
  self.assertIsNone(probe.NoRedirect().redirect_request(None,None,302,'',{},'https://example.invalid'))
  with self.assertRaises(ValueError):a.call('GET','/internal')
 def test_http_error_keeps_body_and_timeout_propagates(self):
  a=probe.Loopback();a.opener=MagicMock()
  a.opener.open.side_effect=urllib.error.HTTPError('local',500,'error',{},io.BytesIO(b'{"error":"CUDA mock"}'))
  with self.assertRaisesRegex(RuntimeError,'CUDA mock'):a.call('POST','/api/chat',REQUESTS[0],timeout=1)
  a.opener.open.side_effect=TimeoutError('mock')
  with self.assertRaises(TimeoutError):a.call('POST','/api/chat',REQUESTS[0],timeout=1)
  self.assertEqual(a.opener.open.call_count,2)
 def test_live_cli_blocked_before_network(self):
  with patch.object(sys,'argv',['probe.py','--live']),patch.object(probe,'verify_package',return_value=(PLAN,REQUESTS)),patch.object(probe,'Loopback') as io_class:
   with self.assertRaises(SystemExit):probe.main()
   io_class.assert_not_called()
 def test_live_default_off(self):self.assertIs(PLAN['live_enabled'],False)
if __name__=='__main__':unittest.main()
