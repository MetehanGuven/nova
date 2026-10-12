"""Mocked platform transport; never counts as live document acceptance."""
import json
from types import SimpleNamespace
import urllib.error
import pytest
from bugbounty_ai.scope.rules_acquisition import RulesAcquisitionClient, AcquisitionStatus, SSRFGuard
from bugbounty_ai.scope.platform_documents import match_hackerone, QUERY
from bugbounty_ai.scope.rules_bundle import acquire_bundle
from bugbounty_ai.tools.task_interpreter import IntentInterpreter


class Reply:
    status=200
    def __init__(self, value):self.raw=json.dumps(value).encode()
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def read(self,count):return self.raw[:count]


def document():
    return {'data':{'team':{'handle':'owned_program', 'policy':'Only use your own accounts.\nMaximum 5 requests per second.\n[external rules](https://example.org/rules)',
        'structured_scopes':{'edges':[{'node':{'asset_identifier':'example.org','asset_type':'URL',
            'eligible_for_submission':True,'eligible_for_bounty':False,'instruction':'Only approved paths; no customer data'}}],
            'pageInfo':{'hasNextPage':False,'endCursor':None}}}}}


def client(value=None,error=None):
    calls=[]
    def open(req,timeout):
        calls.append(req)
        if error:raise error
        return Reply(value or document())
    c=RulesAcquisitionClient(SSRFGuard(resolver=lambda _:['93.184.216.34']))
    c._opener=SimpleNamespace(open=open)
    return c,calls


def test_fixed_read_only_query_and_source_facts_never_become_authority():
    c,calls=client()
    b=acquire_bundle(c,'https://hackerone.com/owned_program')
    assert len(calls)==2 and len(b.sources)==2
    assert not b.candidate.candidate_assets and not b.candidate.testing_rules and b.candidate.ambiguities
    for req in calls:
        assert req.full_url=='https://hackerone.com/graphql' and req.method=='POST'
        assert json.loads(req.data)=={'query':QUERY,'variables':{'handle':'owned_program'}}
        assert not {'authorization','cookie'} & {k.lower() for k in req.headers}
    assert all(f['content_hash'] and f['fetched_at'] and f['location'].startswith('graphql:') for r in b.sources for f in r['review']['facts'])
    assert b.sources[0]['review']['references'][0]['read'] is False
    p=IntentInterpreter(rules_client=c).interpret('https://hackerone.com/owned_program program kurallarını oku')
    assert p.requires_approval is False and p.capability=='program.rules_read'
    assert p.status.value=='INFORMATION'


@pytest.mark.parametrize('case',['partial','errors','identity','missing','invalid_flag'])
def test_incomplete_or_wrong_platform_data_is_not_permission(case):
    data=document();team=data['data']['team']
    if case=='partial':team['structured_scopes']['pageInfo']['hasNextPage']=True
    elif case=='errors':data['errors']=[{'message':'unavailable'}]
    elif case=='identity':team['handle']='different_program'
    elif case=='missing':team.pop('policy')
    else:team['structured_scopes']['edges'][0]['node']['eligible_for_submission']='true'
    c,calls=client(data)
    r=c.fetch_rules('https://hackerone.com/owned_program')
    assert r.status is not AcquisitionStatus.SUCCESS and r.raw_content is None and len(calls)==1


@pytest.mark.parametrize('code',[301,302,401,403,429,500])
def test_access_and_redirect_stop_without_retry(code):
    c,calls=client(error=urllib.error.HTTPError('https://hackerone.com/graphql',code,'denied',{},None))
    result=c.fetch_rules('https://hackerone.com/owned_program')
    assert result.status is not AcquisitionStatus.SUCCESS and len(calls)==1


@pytest.mark.parametrize('url',['http://hackerone.com/x','https://hackerone.com.evil/x',
    'https://hackerone.com:444/x','https://user@hackerone.com/x','https://hackerone.com/x?redirect=foo',
    'https://hackerone.com/reports/123','https://hackerone.com/login'])
def test_adapter_dispatch_is_platform_document_only(url):assert match_hackerone(url) is None


def test_size_and_ssrf_boundaries():
    c,calls=client()
    assert c.fetch_rules('https://hackerone.com/owned_program',max_bytes=1).status is AcquisitionStatus.PARSING_FAILED
    c.guard=SSRFGuard(resolver=lambda _:['127.0.0.1'])
    assert c.fetch_rules('https://hackerone.com/owned_program').status is AcquisitionStatus.SSRF_BLOCKED
    assert len(calls)==1


@pytest.mark.parametrize('data',[[],[{'data':{}}],{'data':None}])
def test_malformed_top_level_document_is_closed(data):
    c,calls=client()
    c._opener=SimpleNamespace(open=lambda req,timeout:Reply(data))
    assert c.fetch_rules('https://hackerone.com/owned_program').status is AcquisitionStatus.PARSING_FAILED
