"""Opt-in owned localhost real Chrome acceptance; never uses Kali or user profiles."""
import json
import os
import urllib.request
import urllib.error
import uuid
from dataclasses import replace
import pytest
from bugbounty_ai.tests.test_network_wire_44 import CounterServer,pipeline
from bugbounty_ai.tools.browser_bridge import ControlledBrowserBridge,find_chrome_executable
from bugbounty_ai.tools.browser_executor import BrowserRequestInterceptor,BrowserConnectionSpec,RealBrowserTransport,BrowserControlledExecutor
from bugbounty_ai.tools.execution_backend import BrowserExecutionConfig
from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard
from bugbounty_ai.scope.guard import Target
from bugbounty_ai.budget.limits import BudgetScope
from tools.evaluate_matrix_86 import memory,unsafe


def test_owned_browser_auth_action_and_runner_bindings(tmp_path):
    if os.environ.get('NOVA_TEST_OWNED_BROWSER')!='1':pytest.skip('Owned Chrome opt-in required')
    sample=memory()
    if unsafe(sample,sample):pytest.skip('Resource safety: memory pressure, no Chrome launched')
    assert find_chrome_executable()
    def page(h):
        h.send_response(200);h.send_header('Content-Type','text/html');h.end_headers()
        h.wfile.write(b'<html><head><link rel="icon" href="data:,"></head><body>owned acceptance</body></html>')
    target=CounterServer(page);outside=CounterServer()
    conn,machine,runner,policy,experiment=pipeline(tmp_path,target.url)
    guard=NetworkRequestGuard(machine.settings,machine.session_id,max_requests=10)
    bridge=ControlledBrowserBridge(port=0,interceptor=BrowserRequestInterceptor(policy=policy,session_id=machine.session_id,request_guard=guard))
    try:
        bridge.start();proc=bridge._chrome_proc
        def rejected(token,action='browser.observe'):
            req=urllib.request.Request(f'http://127.0.0.1:{bridge.port}/v0.1/browser/observe',
                data=json.dumps({'action':action,'target':target.url,'parameters':{'_nova_experiment_id':experiment.experiment_id}}).encode(),
                headers={'Authorization':'Bearer '+token} if token else {})
            with pytest.raises(urllib.error.HTTPError) as e:urllib.request.urlopen(req,timeout=3)
            assert e.value.code==403
            assert proc.poll() is None and not bridge._page_cdp._closed
        rejected(None);rejected('invalid-local-control-value')
        class CheckThenObserve(BrowserControlledExecutor):
            def execute(self,x):
                rejected(bridge.control_token,'unsupported-action')
                assert target.hits==[]
                return super().execute(x)
        spec=BrowserConnectionSpec(port=bridge.port)
        runner._executor=CheckThenObserve(config=BrowserExecutionConfig(spec=spec,session_id=machine.session_id,
            enabled=True,transport=RealBrowserTransport(spec=spec,control_token=bridge.control_token),policy=policy),machine=machine,conn=conn)
        scopes=[(BudgetScope.SESSION,machine.session_id)]
        wrong=replace(experiment,experiment_id=str(uuid.uuid4()),idempotency_key=str(uuid.uuid4()),target_ref=outside.url)
        r=runner.run(wrong,target=Target.from_url(target.url),policy=policy,scopes=scopes)
        assert r.gate_failed=='scope' and not outside.hits and not target.hits
        forbidden=replace(policy,forbidden_actions=frozenset({'observe.response'}))
        another=replace(experiment,experiment_id=str(uuid.uuid4()),idempotency_key=str(uuid.uuid4()))
        r=runner.run(another,target=Target.from_url(target.url),policy=forbidden,current_auth=policy.authorization(),scopes=scopes)
        assert r.gate_failed=='scope' and not outside.hits and not target.hits
        r=runner.run(experiment,target=Target.from_url(target.url),policy=policy,scopes=scopes)
        assert r.outcome.value=='EXECUTED'
        assert target.hits==[('GET','/')] and outside.hits==[]
        print('owned counts: unauthorized=0 wrong-token=0 invalid-action=0 target-mismatch=0 policy-mismatch=0 valid=1 outside=0')
    finally:
        bridge.stop();conn.close();target.close();outside.close()
