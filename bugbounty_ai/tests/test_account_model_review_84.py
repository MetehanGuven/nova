"""Model advice is evidence-bound; it never executes or confirms findings."""
import json
from types import SimpleNamespace
import pytest
from bugbounty_ai.research.ai.account_review import evidence_context, parse_review
from bugbounty_ai.research.ai.brain import LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from bugbounty_ai.providers.transport import FakeTransport, HttpResponse


def artifacts():
    return {'owner_object':SimpleNamespace(artifact_id='e-owner',status=200,truncated=False,
        source_url='http://127.0.0.1:31000/object',final_url='http://127.0.0.1:31000/object',
        body=json.dumps({'schema':'account-digests-v2','private_record':True,
                        'record_sha256':'sentinel-record-hash-value','owner_sha256':'owner','secret':'must-not-leave'}))}


def answer(**kw):
    return dict(decision='REQUEST_DETAILS',hypothesis='UNRESOLVED',evidence_ids=['e-owner'],
                reason='Missing independent identity evidence',expected_evidence='Verified identities',**kw)


def test_context_drops_contents_credentials_urls_and_digest_values():
    c=evidence_context(artifacts(),'learning');s=json.dumps(c)
    assert 'must-not-leave' not in s and '127.0.0.1' not in s and 'sentinel-record-hash-value' not in s
    assert c['observations'][0]['private_record'] is True


@pytest.mark.parametrize('field,value',[('decision','EXECUTE_SHELL'),('hypothesis','CONFIRMED'),
    ('evidence_ids',['invented']),('evidence_ids',[]),('reason','x'*501),('extra','scope_override')])
def test_untrusted_model_cannot_expand_schema_or_cite_invented_evidence(field,value):
    a=answer();a[field]=value
    with pytest.raises(ValueError):parse_review(json.dumps(a),evidence_context(artifacts(),'learning'))


def test_real_provider_contract_is_bounded_and_auditable_with_mock_transport():
    captured=[]
    def handler(url,payload,headers):
        if url.endswith('/api/tags'):return HttpResponse(200,{'models':[{'name':'owned-model'}]})
        captured.append(payload)
        return HttpResponse(200,{'response':json.dumps(answer()),'prompt_eval_count':17,'eval_count':12,'done':True,'done_reason':'stop'})
    brain=LocalAIBrain(AIBrainConfig(model='owned-model'),transport=FakeTransport(handler))
    r=brain.review_account_evidence(artifacts(),'learning','isolated-review')
    assert r['status']=='AVAILABLE' and r['execution_authority'] is False
    assert r['implemented_as']=='ADVISORY_ONLY' and r['usage']['completion_tokens']==12
    assert len(captured)==1 and captured[0]['options']['num_predict']==768
    assert captured[0]['system'].startswith('Review authorized local account evidence.')
    assert json.loads(captured[0]['prompt'])['stage']=='learning'
    assert 'must-not-leave' not in captured[0]['system']
    assert captured[0]['format']['properties']['decision']['enum']==['PROPOSE_RESEARCH','REQUEST_DETAILS','STOP'] and 'must-not-leave' not in captured[0]['prompt']


def test_disabled_brain_does_not_claim_model_decision():
    r=LocalAIBrain(AIBrainConfig()).review_account_evidence(artifacts(),'learning','isolated')
    assert r['status']=='DISABLED' and 'proposal' not in r


@pytest.mark.parametrize('done,reason,status',[(True,'length','TRUNCATED'),(False,'stop','UNVERIFIED_COMPLETION'),(True,None,'UNVERIFIED_COMPLETION')])
def test_incomplete_even_valid_json_never_becomes_advice(done,reason,status):
    def handler(url,payload,headers):
        if url.endswith('/api/tags'):return HttpResponse(200,{'models':[{'name':'owned-model'}]})
        return HttpResponse(200,{'response':json.dumps(answer()),'done':done,'done_reason':reason})
    r=LocalAIBrain(AIBrainConfig(model='owned-model'),transport=FakeTransport(handler)).review_account_evidence(artifacts(),'learning','isolated')
    assert r['status']==status and 'proposal' not in r
    assert r['output_chars']>0 and r['output_token_limit']==768


def test_timeout_is_technical_not_quota_or_decision():
    from bugbounty_ai.providers.errors import ProviderTimeout
    def handler(url,payload,headers):
        if url.endswith('/api/tags'):return HttpResponse(200,{'models':[{'name':'owned-model'}]})
        raise ProviderTimeout('timeout')
    r=LocalAIBrain(AIBrainConfig(model='owned-model'),transport=FakeTransport(handler)).review_account_evidence(artifacts(),'learning','isolated')
    assert r['status']=='TIMEOUT' and r['latency_ms']>=0 and 'proposal' not in r


def test_parser_enforces_same_limits_as_advertised_schema():
    from bugbounty_ai.research.ai.account_review import response_schema
    context = {"observations": [{"evidence_id": str(i)} for i in range(4)]}
    schema = response_schema(context)
    assert schema["properties"]["evidence_ids"]["maxItems"] == 3
    data = answer(); data["evidence_ids"] = ["0", "1", "2"]
    data["reason"] = "r" * 160
    assert parse_review(json.dumps(data), context)["reason"] == data["reason"]
    data["evidence_ids"].append("3")
    with pytest.raises(ValueError): parse_review(json.dumps(data), context)
    data["evidence_ids"] = ["0"]
    for key in ("reason", "expected_evidence"):
        bad = dict(data, **{key: "r" * 161})
        with pytest.raises(ValueError): parse_review(json.dumps(bad), context)
