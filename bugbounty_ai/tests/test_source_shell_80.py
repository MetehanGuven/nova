"""Document acquisition failures never become target-research approval prompts."""
from types import SimpleNamespace
import pytest
from bugbounty_ai.scope.rules_acquisition import AcquisitionResult, AcquisitionStatus, is_javascript_shell
from bugbounty_ai.tools.task_interpreter import IntentInterpreter


def test_javascript_shell_is_not_missing_program_scope():
    shell='<html><head><script>bundled application code</script></head><body><noscript>It looks like your JavaScript is disabled. Enable JavaScript in your browser.</noscript><div id="root"></div></body></html>'
    assert is_javascript_shell(shell,'text/html; charset=utf-8')
    assert not is_javascript_shell(shell,'text/plain')
    assert not is_javascript_shell(shell+'<article>'+('Actual program rules. '*100)+'</article>','text/html')
    assert not is_javascript_shell('<p>Ordinary program scope and rules</p>','text/html')


@pytest.mark.parametrize('status', [AcquisitionStatus.DYNAMIC_CONTENT_REQUIRED,
    AcquisitionStatus.AUTHENTICATION_REQUIRED,AcquisitionStatus.SOURCE_UNAVAILABLE])
def test_readonly_source_failure_never_requires_research_approval(status):
    url='https://program.example/rules'
    result=AcquisitionResult(status,url,url,None,'','text/html','2026-10-11T00:00:00Z')
    client=SimpleNamespace(fetch_rules=lambda _:result)
    proposal=IntentInterpreter(rules_client=client).interpret(url)
    assert proposal.capability=='program.rules_read'
    assert not proposal.requires_approval
    assert proposal.executable is None and proposal.target is None
    assert 'araştırma yetkinizi' not in proposal.clarification_prompt
    if status is AcquisitionStatus.DYNAMIC_CONTENT_REQUIRED:
        assert 'JavaScript' in proposal.clarification_prompt
        assert 'Kapsamın bulunmadığı' in proposal.clarification_prompt


def test_unreadable_linked_source_remains_readonly():
    url='https://program.example/rules'
    result=AcquisitionResult(AcquisitionStatus.SUCCESS,url,url,
        '<a href="/scope">Scope</a>','root-hash','text/html','2026-10-11T00:00:00Z')
    missing=AcquisitionResult(AcquisitionStatus.SOURCE_UNAVAILABLE,url+'/scope',url+'/scope',None,'','text/html',result.fetched_at)
    client=SimpleNamespace(fetch_rules=lambda u: result if u==url else missing)
    proposal=IntentInterpreter(rules_client=client).interpret(url)
    assert proposal.capability=='program.rules_read' and not proposal.requires_approval
    assert proposal.executable is None
