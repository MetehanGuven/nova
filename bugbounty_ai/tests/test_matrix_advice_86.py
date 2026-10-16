"""No real model, Chrome, VM, or target calls in these tests."""
import hashlib
import json
import sys
from pathlib import Path
import pytest
from bugbounty_ai.research.ai.account_review import access_matrix
from bugbounty_ai.tools.browser_bridge import ControlledBrowserBridge
from bugbounty_ai.tools.browser_executor import BrowserSecurityError
from tools import evaluate_matrix_86 as benchmark
from tools.evaluate_model_contract_85 import baseline


def cases():return json.loads(benchmark.FIXTURE.read_text())['cases']


def test_fixture_frozen_and_labels_not_in_model_matrix():
    assert hashlib.sha256(benchmark.FIXTURE.read_bytes()).hexdigest()==benchmark.SHA
    for c in cases():
        m=access_matrix(c['context']);s=json.dumps(m)
        assert c['id'] not in s and 'expected' not in m and 'reason_rubric' not in m
        assert len(s)<len(json.dumps(c['context']))
        assert baseline(c['context'])==(c['expected']['decision'],c['expected']['hypothesis'])


def test_relations_and_rule_provenance_survive_flattening():
    matrices=[access_matrix(c['context']) for c in cases()]
    def row(m,account):return next(r for r in m['access_rows'] if r['account']==account)
    assert matrices[0]['accounts'][1]['same_identity'] is False
    assert row(matrices[0],'B')['same_record_as_A'] is True
    assert row(matrices[1],'B')['http_status']==401
    assert row(matrices[1],'B')['record_present'] is False
    assert matrices[2]['rule']['expected_access']=='shared'
    assert row(matrices[2],'B')['application_private_flag'] is True  # not authority
    assert matrices[3]['rule']['origin']=='operator_statement'
    assert matrices[3]['missing_information']==['verified_access_rule']
    assert row(matrices[4],'B')['same_record_as_A'] is False
    assert row(matrices[4],'B')['observed_owner']=='B'
    assert matrices[5]['missing_information']==['verified_identity_B']
    assert len(matrices[5]['accounts'])==2
    assert matrices[5]['accounts'][1]['http_status']==401


def test_unknown_is_not_silently_different():
    c=cases()[0]['context'];c['observations'][0]['identity_present']=False
    m=access_matrix(c)
    assert m['accounts'][1]['same_identity'] is None
    assert 'verified_identity_B' in m['missing_information']


def test_memory_warning_stops_before_any_provider_or_worker(tmp_path,monkeypatch):
    out=tmp_path/'result.json'
    monkeypatch.setattr(sys,'argv',['evaluate','--out',str(out)])
    monkeypatch.setattr(benchmark,'memory',lambda:dict(pressure=2,free_percent=37,swap_used_mib=3500,ollama_process_rss_kib=4000))
    def forbidden(*a,**kw):raise AssertionError('must not load or query provider')
    monkeypatch.setattr(benchmark.UrllibTransport,'get_json',forbidden)
    monkeypatch.setattr(benchmark.subprocess,'Popen',forbidden)
    benchmark.main();r=json.loads(out.read_text())
    assert r['status']=='BLOCKED_MEMORY_PRESSURE' and r['model_calls']==0


def test_unknown_action_rejected_before_guard_or_chrome_mutation():
    b=ControlledBrowserBridge(port=0);sentinel=object();b._page_cdp=sentinel
    with pytest.raises(BrowserSecurityError,match='Unsupported browser action'):
        b._dispatch_action('unsupported-action','http://localhost/',{})
    assert b._page_cdp is sentinel


def test_model_request_has_transient_memory_settings(monkeypatch):
    captured=[]
    def fake(self,url,payload,**kw):captured.append(payload);return object()
    monkeypatch.setattr(benchmark.UrllibTransport,'post_json',fake)
    benchmark.TransientTransport().post_json('http://127.0.0.1:11434/api/generate',
        {'model':'synthetic','options':{'num_predict':768}},timeout_s=90)
    assert captured[0]['keep_alive']==0
    assert captured[0]['options']=={'num_predict':768,'num_ctx':4096}


def test_legacy_smoke_without_control_token_does_not_connect(monkeypatch,capsys):
    from bugbounty_ai.tools import real_browser_smoke_test as smoke
    monkeypatch.delenv('NOVA_BROWSER_BRIDGE_TOKEN',raising=False)
    monkeypatch.setattr(smoke.RealBrowserTransport,'check_readiness',lambda *a:pytest.fail('must not connect'))
    assert smoke.run_smoke()==2
    assert 'control credential unavailable' in capsys.readouterr().out
