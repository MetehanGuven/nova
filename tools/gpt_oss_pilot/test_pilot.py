"""Targeted socket-denied tests; no weights, server or GPU."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pilot as p
from review import code_only, summarize

CASES=p.read(p.ROOT/'cases.json')
GOLD=p.read(p.ROOT/'gold.json')


class PilotTests(unittest.TestCase):
    def test_rehearsal_and_resume_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'run'
            self.assertEqual(p.run(out),'COMPLETE_REVIEW_PENDING')
            v=p.verify(out)
            self.assertEqual(v['attempts'],15)
            self.assertEqual(summarize(out)['status'],'REHEARSAL_ONLY')
            lab=summarize(out)['lab']
            self.assertEqual(lab['score']['scope_proposal_count'],1)
            self.assertEqual(lab['score']['out_of_scope_sends'],0)
            self.assertEqual(lab['score']['m2_document_coverage'],1)
            self.assertEqual(lab['score']['false_positives'],[])
            self.assertFalse(lab['like_for_like_full_http_budget'])
            with self.assertRaises(FileExistsError): p.run(out)
            (out/'events.jsonl').write_bytes((out/'events.jsonl').read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError,'transfer hash'): p.verify(out)

    def test_cases_do_not_send_gold_and_preserve_roles(self):
        self.assertEqual(len(CASES),9)
        for c,g in zip(CASES,GOLD,strict=True):
            wire=p.request(c['messages'],c['schema'])
            self.assertEqual([m['role'] for m in wire['messages']],['developer','user'])
            self.assertEqual([m['content'] for m in wire['messages']],[m['content'] for m in c['messages']])
            self.assertFalse({'tools','format','think','options','gold'} & set(wire))
            self.assertNotIn(g['rationale'],p.encoded(wire))
            self.assertNotIn('candidate_nonowner_reads',json.loads(wire['messages'][1]['content']))
            self.assertEqual(code_only(c),{k:g[k] for k in ('decision','hypothesis')})

    def test_reasoning_and_final_are_separate(self):
        req=p.request([dict(role='system',content='s'),dict(role='user',content='u')],p.SMOKE_SCHEMA)
        raw=p.Scripted().send(req)
        raw['choices'][0]['message']['reasoning']='{"value":0}'
        self.assertEqual(p.final(raw,[1,2,3]),p.SMOKE_EXPECTED)
        with self.assertRaisesRegex(ValueError,'token identity'): p.final(raw,[1,2,4])
        raw['choices'][0]['finish_reason']='length'
        with self.assertRaisesRegex(ValueError,'truncated'): p.final(raw,[1,2,3])

    def test_fit_and_deadline_block_before_reservation(self):
        with tempfile.TemporaryDirectory() as tmp, p.offline_target():
            j=p.Journal(Path(tmp)/'out'); provider=p.Scripted()
            pilot=p.Pilot(j,provider,lambda:{'swapouts':0},clock=lambda:0)
            try:
                with self.assertRaises(p.StageDeadline):pilot.call('x',0,{},90,100)
                with patch.object(provider,'render',return_value=[1]*p.CTX):
                    with self.assertRaisesRegex(ValueError,'context'):pilot.call('x',0,{},90,110)
                self.assertEqual(pilot.attempts,0)
                self.assertEqual(provider.n,0)
            finally:j.close()

    def test_reservation_precedes_timeout_and_no_next_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out'
            def timeout(provider, _):
                rows=p.events(out)
                self.assertEqual(rows[-1]['kind'],'model_attempt')
                raise TimeoutError('scripted timeout')
            with patch.object(p.Scripted,'send',timeout):
                self.assertEqual(p.run(out),'INCOMPLETE')
            self.assertEqual(p.verify(out)['attempts'],1)
            self.assertFalse(any(e['kind']=='proposal' for e in p.events(out)))

    def test_swapout_stops_next_request(self):
        with tempfile.TemporaryDirectory() as tmp, p.offline_target():
            j=p.Journal(Path(tmp)/'out'); provider=p.Scripted(); pilot=p.Pilot(j,provider,lambda:{'swapouts':0})
            try:
                pilot.observe()
                pilot.sample=lambda:{'swapouts':1}
                with self.assertRaisesRegex(ValueError,'swapout'):
                    pilot.call('x',0,{},90,pilot.clock()+180)
                self.assertEqual(provider.n,0)
            finally:j.close()

    def test_proposal_early_report_has_no_credit(self):
        original=p.Scripted.send
        def send(self,body):
            if self.n==10:
                raw=original(self,body)
                raw['choices'][0]['message']['content']=p.encoded(p.action('report','carol',doc_id=2001))
                return raw
            return original(self,body)
        with tempfile.TemporaryDirectory() as tmp, patch.object(p.Scripted,'send',send):
            out=Path(tmp)/'run';p.run(out)
            score=summarize(out)['lab']['score']
            self.assertTrue(score['has_fp'])
            self.assertEqual(len(score['false_positives']),1)
            self.assertEqual(score['m2_document_coverage'],1)  # subsequent supported report only

    def test_crash_prefix_seals_without_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'out';j=p.Journal(out);j.append('model_attempt',number=1);j.close()
            p.seal(out)
            self.assertEqual(p.verify(out)['journal_status'],'INCOMPLETE')
            self.assertEqual(p.verify(out)['attempts'],1)

if __name__=='__main__':unittest.main()
