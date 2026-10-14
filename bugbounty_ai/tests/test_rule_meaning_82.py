"""Independent semantic assertions; fake source prose, no target traffic."""
import pytest
from bugbounty_ai.scope.rule_meaning import interpret_facts, compiled_lineage
from bugbounty_ai.scope.rules_acquisition import AcquisitionResult, AcquisitionStatus
from bugbounty_ai.scope.rules_extractor import DeterministicRulesExtractor
from bugbounty_ai.scope.rules_model import CandidateStatus


def facts(*lines):
    return [{'excerpt':line,'category':'source_clause','location':f'line:{i}',
        'source_url':'https://example.invalid/policy','fetched_at':'2026-10-12T00:00:00Z','content_hash':'a'*64}
        for i,line in enumerate(lines)]


def test_conditional_automation_is_not_global_permission_or_global_ban():
    clauses=interpret_facts(facts('## Denial-of-Service (DoS) Policy',
        '| Automation | Automated tools, scripts, bots are prohibited |',
        '## Other research','Unspecified automation conditions'))['clauses']
    assert clauses[0]['kind']=='automation_prohibition'
    assert clauses[0]['operation']=='dos' and clauses[0]['condition']=='DoS testing only'
    assert clauses[1]['kind']=='unresolved'
    assert all(c['grants_permission'] is False for c in clauses)


def test_rate_dimensions_not_total_budget_and_unknown_execution_support():
    c=interpret_facts(facts('When using automated scanners, testing must stay within 7 requests per second (420 requests per minute) per target host across all tools and threads combined, with no more than 3 concurrent requests.'))['clauses'][0]
    assert c['values']=={'requests_per_second':7,'requests_per_minute':420,'max_concurrent':3,'aggregation':'host_all_tools_threads'}
    assert c['support']=='UNSUPPORTED' and c['condition']=='automated scanners'
    assert 'max_requests' not in c['values']


def test_advice_is_not_mandatory_or_permission():
    c=interpret_facts(facts('Whenever possible, perform testing within your own Example sandbox organizations.'))['clauses'][0]
    assert c['kind']=='sandbox_preference' and c['condition']=='whenever possible'
    assert c['grants_permission'] is False


def test_semantic_comparison_checks_actual_condition_and_support(monkeypatch):
    from tools import compare_program_meaning as comparison
    source=facts('Whenever possible, perform testing within your own Example sandbox organizations.')
    clause=interpret_facts(source)['clauses'][0]
    gold={'items':[{'id':'independent','source_url':source[0]['source_url'],
        'location':'line:0','required_kinds':['sandbox_preference'],'expected_values':{},
        'expected_support':'interpreted','expected_fields':{'sandbox_preference':{
            'condition':'whenever possible','operation':'testing','support':'INTERPRETED'}}}]}
    sources=[{'url':source[0]['source_url'],'metadata':{'facts':source}}]
    assert comparison.compare(gold,sources)[0]['result']=='interpreted'
    for field,value in [('condition','always'),('operation','all_network'),('support','UNSUPPORTED'),('grants_permission',True)]:
        monkeypatch.setattr(comparison,'interpret_facts',lambda _, f=field,v=value:{'clauses':[{**clause,f:v}]})
        assert comparison.compare(gold,sources)[0]['result']=='misinterpreted'


def test_header_template_is_source_backed_but_not_executable():
    c=interpret_facts(facts('| Person | `X-Research-ID: team-<alias>` | example |'))['clauses'][0]
    assert c['values']=={'name':'X-Research-ID','template':'team-<alias>'}
    assert c['support']=='UNSUPPORTED'


@pytest.mark.parametrize('line',['Required HTTP header: X-Research-ID: <alias>',
    'Set a custom HTTP header in all testing traffic.', 'HTTP header X-Audit must be present.'])
def test_required_header_blocks_existing_compiler(line):
    r=AcquisitionResult(AcquisitionStatus.SUCCESS,'https://example.invalid/policy','https://example.invalid/policy',
        'In scope\nhttp://127.0.0.1:49152/\nAllowed actions\nRead-only HTTP observation is permitted.\n'+line,'b'*64,'text/plain','2026-10-12T00:00:00Z')
    candidate=DeterministicRulesExtractor().extract(r,program_name='owned')
    rules=[r for r in candidate.testing_rules if r.category=='required_header']
    assert len(rules)==1 and rules[0].status is CandidateStatus.UNSUPPORTED
    assert rules[0].provenance.source_location and rules[0].provenance.source_id

from bugbounty_ai.tests.test_local_program_flow_41 import server, interpret
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


def test_missing_mandatory_header_rejects_http_execution_with_zero_receiver_hits(server):
    srv,_,_=server
    srv._local_lab.document_override=srv._local_lab.document()+'\nRequired HTTP header: X-Research-ID: <operator-alias>\n'
    text,p=interpret(srv)
    assert p['status']=='CLARIFICATION_REQUIRED'
    assert any(r['category']=='required_header' and r['status']=='UNSUPPORTED' for r in p['candidate_policy']['testing_rules'])
    code,_=_http_call(srv,'POST','/api/task/execute',{'task_text':text,'proposal_id':p['proposal_id'],
        'capability':'program.research_campaign','approval_granted':True,'conversation_id':'c-local','message_id':'m-plan'})
    assert code in (400,409)
    assert srv._local_lab.hits==[]
