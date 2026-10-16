"""Offline binding/failure-path checks, not real browser/model acceptance."""
import json
import threading
import urllib.request
import urllib.error
import http.server
from dataclasses import replace
import pytest
from bugbounty_ai.tests.test_experiment_3d import _setup,_hypothesis,_auth,_policy,_target,_scopes
from bugbounty_ai.research.planner import ExperimentPlanner
from bugbounty_ai.research.runner import RunOutcome
from bugbounty_ai.tools.browser_bridge import ControlledBrowserBridge
from bugbounty_ai.research.ai.account_review import evidence_context
from bugbounty_ai.tests.test_account_model_review_84 import artifacts


def test_caller_target_cannot_hide_executed_destination(tmp_path):
    conn,m,rs,sid,path,settings,budget,runner,spy=_setup(tmp_path)
    x=ExperimentPlanner().plan(_hypothesis(rs),target_ref='https://other.invalid/private',auth=_auth())
    r=runner.run(x,target=_target(),policy=_policy(),scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and r.reasons==('execution_target_mismatch',)
    assert spy.calls==0
    conn.close()


def test_caller_auth_cannot_override_policy_prohibition(tmp_path):
    conn,m,rs,sid,path,settings,budget,runner,spy=_setup(tmp_path)
    x=ExperimentPlanner().plan(_hypothesis(rs),target_ref='app.example.com',auth=_auth())
    policy=replace(_policy(),forbidden_actions=frozenset({x.action_type}))
    r=runner.run(x,target=_target(),policy=policy,current_auth=_auth(),scopes=_scopes(sid))
    assert r.outcome is RunOutcome.BLOCKED and spy.calls==0
    conn.close()


def test_clearance_failure_never_reexecutes_or_refunds(tmp_path,monkeypatch):
    conn,m,rs,sid,path,settings,budget,runner,spy=_setup(tmp_path)
    x=ExperimentPlanner().plan(_hypothesis(rs),target_ref='app.example.com',auth=_auth())
    def fail(*a):raise RuntimeError('synthetic storage failure')
    monkeypatch.setattr(runner._store,'grant_gate_clearance',fail)
    r=runner.run(x,target=_target(),policy=_policy(),scopes=_scopes(sid))
    assert r.gate_failed=='clearance' and spy.calls==0
    assert runner.run(x,target=_target(),policy=_policy(),scopes=_scopes(sid)).outcome is RunOutcome.DUPLICATE
    assert conn.execute('SELECT calls_used FROM budget_usage WHERE scope_key=?',(sid,)).fetchone()[0]==1
    conn.close()


def test_bridge_auth_and_malformed_input_do_not_kill_browser(monkeypatch):
    b=ControlledBrowserBridge(port=0);calls=[];kills=[]
    monkeypatch.setattr(b,'_dispatch_action',lambda *a:calls.append(a) or {'ok':True})
    monkeypatch.setattr(b,'_stop_chrome',lambda:kills.append(1))
    server=http.server.HTTPServer(('127.0.0.1',0),b._create_http_handler())
    t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    try:
        for body,auth,code in [(b'{}',False,403),(b'[]',True,400),(b'x'*65537,True,413)]:
            headers={'Authorization':'Bearer '+b.control_token} if auth else {}
            req=urllib.request.Request(f'http://127.0.0.1:{server.server_port}/v0.1/browser/observe',data=body,headers=headers)
            with pytest.raises(urllib.error.HTTPError) as e:urllib.request.urlopen(req,timeout=3)
            assert e.value.code==code
        assert calls==[] and kills==[]
        req=urllib.request.Request(f'http://127.0.0.1:{server.server_port}/v0.1/browser/observe',
            data=json.dumps({'action':'observe','target':'http://localhost/item','parameters':{}}).encode(),
            headers={'Authorization':'Bearer '+b.control_token})
        with urllib.request.urlopen(req,timeout=3) as response:assert response.status==200
        assert len(calls)==1 and not kills
    finally:server.shutdown();server.server_close()


def test_failed_chrome_kill_preserves_interception():
    b=ControlledBrowserBridge(port=0);closed=[]
    class Proc:
        def kill(self):raise OSError('synthetic failure')
    class CDP:
        def close(self):closed.append(True)
    p=Proc();b._chrome_proc=p;b._page_cdp=CDP();b._stop_chrome()
    assert b._chrome_proc is p and not closed


def test_context_does_not_upgrade_private_flag_to_policy():
    c=evidence_context(artifacts(),'learning')
    assert c['access_rule']=={'origin':'missing','expected_access':'unknown'}
    assert 'not independently verified policy' in c['semantics']['private_record']
