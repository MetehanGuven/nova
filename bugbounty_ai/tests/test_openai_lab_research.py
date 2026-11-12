"""Offline tests for the explicit OpenAI LAB provider in the main research loop.

The provider is always fake. The only HTTP server below is an owned loopback
fixture used by Nova's existing LAB execution path; no external target/API is
contacted.
"""
from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest

from bugbounty_ai.app.commands import CreateResearch, StartResearch
from bugbounty_ai.app.research_report import _model_lineage_lines
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.providers.errors import ProviderTimeout, ProviderUnavailable
from bugbounty_ai.providers.openai_responses import (
    API_URL, INPUT_TOKENS_URL, INPUT_TOKEN_CAP, MODEL_ID, OUTPUT_TOKEN_CAP,
    OpenAIResponsesHttpTransport,
)
from bugbounty_ai.providers.transport import FakeTransport, HttpResponse
from bugbounty_ai.research.ai.brain import AIBrainStatus, LocalAIBrain
from bugbounty_ai.research.ai.config import (
    AIBrainConfig, ENV_OPENAI_LAB_ENABLED, ENV_PROVIDER, OPENAI_LAB_MODEL,
    OPENAI_LAB_CALL_CAP, OPENAI_LAB_INPUT_TOKEN_CAP, OPENAI_LAB_OUTPUT_TOKEN_CAP,
    OPENAI_LAB_TIMEOUT_S, PROVIDER_OPENAI_LAB,
)
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.http_observer import FixtureHttpTransport

TEST_KEY = "sk-test-not-a-real-credential"


def _session(tmp_path, *, target="http://127.0.0.1/"):
    sid = "openai-lab-" + uuid.uuid4().hex[:10]
    path = str(tmp_path / (sid + ".db"))
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "control" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:local")
    auth = AuthorizationContext(
        program="lab:local", program_version="p1", scope_version="s1",
        policy_version="p1", authorization_source="lab:local")
    rs = ResearchSession.create(conn, machine, auth, objective="offline lab", target=target)
    machine.start()
    BudgetStore(path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    policy = ProgramPolicy(
        program="lab:local", policy_version="p1", scope_version="s1",
        authorization_source="lab:local",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True),))
    return conn, settings, rs, policy, sid


def _cfg(**overrides):
    values = dict(provider=PROVIDER_OPENAI_LAB, model=OPENAI_LAB_MODEL,
                  openai_lab_enabled=True, max_consultations=OPENAI_LAB_CALL_CAP,
                  timeout_s=8.0, max_output_tokens=OPENAI_LAB_OUTPUT_TOKEN_CAP)
    values.update(overrides)
    return AIBrainConfig(**values)


def _proposal(target):
    return {
        "proposals": [{
            "vuln_class": "PUBLIC_RESOURCE",
            "target_ref": target,
            "proposed_action": "observe.response",
            "hypothesis_statement": "Inspect this in-scope local resource.",
            "rationale": "It is a candidate for a read-only observation.",
            "expected_observation": "A locally recorded HTTP response.",
        }]
    }


def _response_body(document, *, status="completed", usage=None):
    return {
        "id": "resp_fake_1", "model": MODEL_ID, "status": status,
        "output": [{
            "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": json.dumps(document)}],
        }],
        "usage": usage or {"input_tokens": 41, "output_tokens": 27},
    }


def _response_transport(document, *, handler_override=None):
    def handler(url, payload, headers):
        if handler_override:
            overridden = handler_override(url, payload, headers)
            if overridden is not None:
                return overridden
        if url == INPUT_TOKENS_URL:
            return HttpResponse(200, {
                "object": "response.input_tokens", "input_tokens": 41,
            })
        if url == API_URL:
            return HttpResponse(200, _response_body(document))
        raise AssertionError(f"unexpected provider URL: {url}")
    return FakeTransport(handler)


def test_openai_is_disabled_by_default_and_fixed_to_selected_model(monkeypatch):
    monkeypatch.delenv(ENV_PROVIDER, raising=False)
    monkeypatch.delenv(ENV_OPENAI_LAB_ENABLED, raising=False)
    cfg = AIBrainConfig.from_environment()
    assert cfg.provider == "ollama"
    assert not cfg.enabled
    monkeypatch.setenv(ENV_PROVIDER, "openai_lab")
    cfg = AIBrainConfig.from_environment()
    assert cfg.model == "gpt-6.1-sol"
    assert not cfg.enabled
    with pytest.raises(Exception):
        AIBrainConfig(provider=PROVIDER_OPENAI_LAB, model="another-model",
                      openai_lab_enabled=True)


def test_responses_request_is_structured_fixed_and_credential_stays_in_header(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, policy, _ = _session(tmp_path)
    transport = _response_transport(_proposal("http://127.0.0.1/synthetic"))
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2])))
    assert brain.status() is AIBrainStatus.AVAILABLE
    result = brain.propose(rs, policy)
    assert result.status == AIBrainStatus.AVAILABLE.value
    assert result.model_id == MODEL_ID
    assert (result.prompt_tokens, result.completion_tokens) == (41, 27)
    assert result.usage_known and result.cost_estimate_usd is not None
    assert len(transport.calls) == 2
    count_call, generation_call = transport.calls
    assert count_call["url"] == INPUT_TOKENS_URL
    assert count_call["payload"]["input"] == generation_call["payload"]["input"]
    assert count_call["payload"]["text"] == generation_call["payload"]["text"]
    assert count_call["payload"]["reasoning"] == generation_call["payload"]["reasoning"]
    call = generation_call
    assert call["url"] == API_URL
    assert call["headers"]["Authorization"] == "Bearer " + TEST_KEY
    body = call["payload"]
    assert body["model"] == "gpt-6.1-sol"
    assert body["reasoning"] == {"effort": "medium"}
    assert "temperature" not in body and "tools" not in body
    assert body["store"] is False and body["stream"] is False
    assert body["max_output_tokens"] == OUTPUT_TOKEN_CAP == OPENAI_LAB_OUTPUT_TOKEN_CAP
    assert body["truncation"] == "disabled"
    assert body["text"]["format"]["type"] == "json_schema"
    assert body["text"]["format"]["strict"] is True
    assert [item["role"] for item in body["input"]][0] == "developer"
    assert TEST_KEY not in json.dumps(body)
    assert TEST_KEY not in json.dumps(result.audit_details())
    conn.close()


def test_http_transport_uses_the_requested_count_and_generation_urls(monkeypatch):
    class _Response:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return None
        def read(self, _limit):
            return b'{"object":"response.input_tokens","input_tokens":7}'

    class _Opener:
        def __init__(self):
            self.urls = []
        def open(self, request, timeout):
            self.urls.append((request.full_url, timeout))
            return _Response()

    opener = _Opener()
    monkeypatch.setattr("bugbounty_ai.providers.openai_responses.urllib.request.build_opener",
                        lambda *_handlers: opener)
    transport = OpenAIResponsesHttpTransport()
    transport.post_json(INPUT_TOKENS_URL, {"model": MODEL_ID}, timeout_s=3)
    transport.post_json(API_URL, {"model": MODEL_ID}, timeout_s=4)
    assert opener.urls == [(INPUT_TOKENS_URL, 3), (API_URL, 4)]


def test_non_lab_policy_is_blocked_before_provider_transport(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, _, _ = _session(tmp_path)
    outside = ProgramPolicy(
        program="lab:local", policy_version="p1", scope_version="s1",
        authorization_source="lab:local",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, "example.invalid", True),))
    transport = _response_transport(_proposal("http://127.0.0.1/x"))
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2])))
    result = brain.propose(rs, outside)
    assert result.status == AIBrainStatus.LAB_POLICY_BLOCKED.value
    assert transport.calls == []
    conn.close()


def test_emergency_stop_blocks_provider_call(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, policy, _ = _session(tmp_path)
    rs.machine.emergency_stop(actor=Actor.HUMAN, reason="offline test")
    transport = _response_transport(_proposal("http://127.0.0.1/x"))
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2])))
    result = brain.propose(rs, policy)
    assert result.status == AIBrainStatus.STOPPED.value
    assert transport.calls == []
    conn.close()


class _RecordingFixtureTransport(FixtureHttpTransport):
    """The existing HTTP observer fixture transport with a request trace."""
    def __init__(self, fixtures, default=None):
        super().__init__(fixtures=fixtures, default=default)
        self.requests = []

    def observe(self, request, limits):
        self.requests.append(request.url)
        return super().observe(request, limits)


def _run_lab(tmp_path, monkeypatch, *, proposal_path, fixtures, budget=30,
             scope_path=None, provider_error=False, max_consultations=1):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    target = f"http://127.0.0.1{scope_path or '/'}"
    proposal_url = f"http://127.0.0.1{proposal_path}"
    path = str(tmp_path / "integrated.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "control"))
    policy_rule = (ScopeRule(ScopeRuleKind.URL_PREFIX,
                             "http://127.0.0.1/app", True)
                   if scope_path else ScopeRule(ScopeRuleKind.DOMAIN, "127.0.0.1", True))
    policy = ProgramPolicy(
        program="lab:local", policy_version="p1", scope_version="s1",
        authorization_source="lab:local", rules=(policy_rule,))
    if provider_error:
        def fail(url, payload, headers):
            if url == INPUT_TOKENS_URL:
                return HttpResponse(200, {"object": "response.input_tokens", "input_tokens": 41})
            raise ProviderUnavailable("fake provider unavailable")
        transport = FakeTransport(fail)
    else:
        transport = _response_transport(_proposal(proposal_url))
    brain = LocalAIBrain(_cfg(max_consultations=max_consultations), transport=transport,
                         openai_lab_allowed=True, budget_store=BudgetStore(path))
    lab_transport = _RecordingFixtureTransport(fixtures, default={
        "status": 200, "content_type": "text/html", "body": "synthetic fixture page"})
    metric = MetricValue.ok
    snapshot = HostSnapshot(memory_pressure=metric(0.1), free_memory_gb=metric(8.0),
                            total_memory_gb=metric(16.0), swap_used_gb=metric(0.0),
                            cpu_load_ratio=metric(0.2), thermal_pressure=metric(0.1))
    service = NovaApplicationService.build(
        conn, settings, policy=policy,
        resource_governor=ResourceGovernor(FakeMetricProvider(snapshot)),
        loop_config=LoopConfig(max_iterations=18, max_depth=1, max_pages=8,
                               max_candidates=40, vuln_classes=("PUBLIC_RESOURCE",),
                               max_ai_consultations=max_consultations),
        budget_call_limit=budget, web_discovery=True, transport=lab_transport,
        ai_brain=brain)
    summary = service.create_research(CreateResearch.from_input(
        target=target, objective="controlled synthetic lab", scope="127.0.0.1"))
    service.start_research(StartResearch(session_id=summary.session_id))
    service._worker.wait(30)
    return service, conn, settings, summary.session_id, lab_transport, transport


def test_main_loop_executes_valid_suggestion_and_records_separate_decisions(tmp_path, monkeypatch):
    service, conn, settings, sid, site, transport = _run_lab(
        tmp_path, monkeypatch, proposal_path="/hidden",
        fixtures={"http://127.0.0.1/": {
            "status": 200, "content_type": "text/html",
            "body": '<a href="/linked">next</a>'},
            "http://127.0.0.1/hidden": {
                "status": 200, "content_type": "text/html", "body": "synthetic hidden page"}},
        max_consultations=2)
    try:
        assert transport.calls and len(transport.calls) == 4  # count + generation, twice
        assert [call["url"] for call in transport.calls] == [
            INPUT_TOKENS_URL, API_URL, INPUT_TOKENS_URL, API_URL]
        assert "http://127.0.0.1/hidden" in site.requests
        second_input = json.dumps(transport.calls[3]["payload"]["input"])
        assert "previous_observation" in second_input
        machine = SessionMachine.load(conn, settings, sid)
        rs = ResearchSession.load(conn, machine)
        events = rs.audit.events(sid)
        proposals = [event for event in events if event.action == "ai.proposal"]
        validations = [event for event in events if event.action == "ai.proposal.validation"]
        assert len(proposals) == 2
        assert any(event.details["outcome"] == "accepted_as_candidate" for event in validations)
        assert any(event.details["outcome"] == "rejected_by_validator"
                   and event.details["reason_code"] == "duplicate" for event in validations)
        assert any(event.action == "experiment.gate" for event in events)
        # The report links a model candidate to real experiment/evidence rows or
        # explicitly labels it unverified; it does not infer support.
        lines = _model_lineage_lines(conn, sid)
        assert any("Model çıktısı yalnız öneridir" in line for line in lines)
        assert any("bağlı özgün gözlem kanıtı:" in line for line in lines)
    finally:
        conn.close()


def test_scope_denial_and_existing_http_budget_are_not_bypassed(tmp_path, monkeypatch):
    service, conn, settings, sid, site, transport = _run_lab(
        tmp_path, monkeypatch, proposal_path="/admin", scope_path="/app/",
        fixtures={"http://127.0.0.1/app/": {
            "status": 200, "content_type": "text/html", "body": "in scope"}}, budget=1)
    try:
        assert len(transport.calls) == 2
        assert [call["url"] for call in transport.calls] == [INPUT_TOKENS_URL, API_URL]
        assert len(site.requests) <= 1  # existing session HTTP budget
        assert "http://127.0.0.1/admin" not in site.requests
        rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
        validations = [event for event in rs.audit.events(sid)
                       if event.action == "ai.proposal.validation"]
        assert any(event.details.get("reason_code") == "scope_denied" for event in validations)
    finally:
        conn.close()


def test_provider_error_is_recorded_without_retry_or_fallback(tmp_path, monkeypatch):
    service, conn, settings, sid, site, transport = _run_lab(
        tmp_path, monkeypatch, proposal_path="/hidden",
        fixtures={"http://127.0.0.1/": {"status": 200, "content_type": "text/html", "body": "page"}},
        provider_error=True)
    try:
        assert len(transport.calls) == 2
        assert [call["url"] for call in transport.calls] == [INPUT_TOKENS_URL, API_URL]
        assert "http://127.0.0.1/hidden" not in site.requests
        rs = ResearchSession.load(conn, SessionMachine.load(conn, settings, sid))
        calls = [event for event in rs.audit.events(sid) if event.action == "ai.call"]
        assert len(calls) == 1
        assert calls[0].details["status"] == AIBrainStatus.UNAVAILABLE.value
        assert TEST_KEY not in json.dumps(calls[0].details)
    finally:
        conn.close()


def test_counted_input_above_cap_is_blocked_without_generation(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, policy, _ = _session(tmp_path)
    def too_large(url, payload, headers):
        if url == INPUT_TOKENS_URL:
            return HttpResponse(200, {"object": "response.input_tokens",
                                      "input_tokens": INPUT_TOKEN_CAP + 1})
        raise AssertionError("generation must not be sent")
    transport = FakeTransport(too_large)
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2])))
    result = brain.propose(rs, policy)
    assert result.status == AIBrainStatus.BUDGET_BLOCKED.value
    assert result.provider_metadata["input_tokens_counted"] == INPUT_TOKEN_CAP + 1
    assert len(transport.calls) == 1 and transport.calls[0]["url"] == INPUT_TOKENS_URL
    conn.close()


def test_emergency_stop_during_count_blocks_generation(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, policy, _ = _session(tmp_path)
    def stop_after_count(url, payload, headers):
        if url == INPUT_TOKENS_URL:
            rs.machine.emergency_stop(actor=Actor.HUMAN, reason="offline race test")
            return HttpResponse(200, {"object": "response.input_tokens", "input_tokens": 41})
        raise AssertionError("generation sent after emergency stop")
    transport = FakeTransport(stop_after_count)
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2])))
    result = brain.propose(rs, policy)
    assert result.status == AIBrainStatus.STOPPED.value
    assert result.provider_metadata["generation_request_sent"] is False
    assert len(transport.calls) == 1 and transport.calls[0]["url"] == INPUT_TOKENS_URL
    conn.close()


def test_two_production_calls_are_durable_and_third_is_blocked_before_count(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, settings, rs, policy, _ = _session(tmp_path)
    path = settings.db_path
    transport = _response_transport(_proposal("http://127.0.0.1/synthetic"))
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=BudgetStore(path))
    assert brain.propose(rs, policy).status == AIBrainStatus.AVAILABLE.value
    assert brain.propose(rs, policy).status == AIBrainStatus.AVAILABLE.value
    assert len(transport.calls) == 4
    # A new brain/provider instance still sees the same persisted CALL scope.
    restarted = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                             budget_store=BudgetStore(path))
    blocked = restarted.propose(rs, policy)
    assert blocked.status == AIBrainStatus.BUDGET_BLOCKED.value
    assert blocked.detail == "openai_lab_production_call_cap_reached"
    assert len(transport.calls) == 4
    conn.close()


def test_openai_lab_configuration_has_fixed_two_call_and_reasoning_reserves(monkeypatch):
    monkeypatch.setenv(ENV_PROVIDER, "openai_lab")
    monkeypatch.setenv(ENV_OPENAI_LAB_ENABLED, "1")
    monkeypatch.delenv("NOVA_AI_MAX_CONSULTATIONS", raising=False)
    monkeypatch.delenv("NOVA_AI_MAX_OUTPUT_TOKENS", raising=False)
    monkeypatch.delenv("NOVA_AI_TIMEOUT", raising=False)
    cfg = AIBrainConfig.from_environment()
    assert cfg.max_consultations == OPENAI_LAB_CALL_CAP == 2
    assert cfg.max_output_tokens == OUTPUT_TOKEN_CAP == 25_000
    assert cfg.timeout_s == OPENAI_LAB_TIMEOUT_S == 120.0
    with pytest.raises(Exception):
        _cfg(max_consultations=3)
    with pytest.raises(Exception):
        _cfg(max_output_tokens=24_999)


def test_generation_timeout_is_recorded_as_technical_and_never_retried(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, policy, _ = _session(tmp_path)
    def timeout_on_generation(url, payload, headers):
        if url == INPUT_TOKENS_URL:
            return HttpResponse(200, {"object": "response.input_tokens", "input_tokens": 41})
        raise ProviderTimeout("fake generation timeout")
    transport = FakeTransport(timeout_on_generation)
    store = BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2]))
    brain = LocalAIBrain(_cfg(), transport=transport, openai_lab_allowed=True,
                         budget_store=store)
    result = brain.propose(rs, policy)
    assert result.status == AIBrainStatus.TIMEOUT.value
    assert [call["url"] for call in transport.calls] == [INPUT_TOKENS_URL, API_URL]
    used = store.get_usage(BudgetScope.CALL, f"openai-lab:{rs.session_id}")
    unknown = conn.execute(
        "SELECT tokens_unknown_calls,cost_unknown_calls FROM budget_usage WHERE scope=? AND scope_key=?",
        (BudgetScope.CALL.value, f"openai-lab:{rs.session_id}"),
    ).fetchone()
    assert used.calls_used == 1 and tuple(unknown) == (1, 1)
    conn.close()


@pytest.mark.parametrize(
    ("content", "expected_status"),
    [
        ([{"type": "refusal", "refusal": "synthetic refusal"}],
         AIBrainStatus.PROVIDER_REFUSED.value),
        ([{"type": "output_text", "text": "{not-json"}],
         AIBrainStatus.INVALID_RESPONSE.value),
    ],
)
def test_refusal_and_malformed_final_are_distinct_non_executing_results(
        tmp_path, monkeypatch, content, expected_status):
    monkeypatch.setenv("OPENAI_API_KEY", TEST_KEY)
    conn, _, rs, policy, _ = _session(tmp_path)
    def response_by_url(url, payload, headers):
        if url == INPUT_TOKENS_URL:
            return HttpResponse(200, {"object": "response.input_tokens", "input_tokens": 41})
        return HttpResponse(200, {
            "id": "resp_fake", "model": MODEL_ID, "status": "completed",
            "output": [{"type": "message", "role": "assistant", "status": "completed",
                        "content": content}],
            "usage": {"input_tokens": 41, "output_tokens": 9},
        })
    transport = FakeTransport(response_by_url)
    brain = LocalAIBrain(
        _cfg(), transport=transport, openai_lab_allowed=True,
        budget_store=BudgetStore(str(conn.execute("PRAGMA database_list").fetchone()[2])))
    result = brain.propose(rs, policy)
    assert result.status == expected_status
    assert result.proposals == ()
    assert [call["url"] for call in transport.calls] == [INPUT_TOKENS_URL, API_URL]
    conn.close()


def test_report_marks_candidate_without_evidence_as_unverified(tmp_path):
    conn, _, rs, _, sid = _session(tmp_path)
    try:
        rs.audit.record(Actor.MODEL, "ai.proposal", sid, {
            "proposal_ref": "proposal-digest", "target_ref_sha256": "target-digest",
            "proposed_action": "observe.response", "vuln_class": "PUBLIC_RESOURCE"})
        rs.audit.record(Actor.SYSTEM, "ai.proposal.validation", sid, {
            "proposal_ref": "proposal-digest", "outcome": "accepted_as_candidate",
            "hypothesis_id": "candidate-without-experiment"})
        report_lines = _model_lineage_lines(conn, sid)
        text = "\n".join(report_lines)
        assert "Henüz yürütülmüş deney veya bağlı kanıt yok" in text
        assert "doğrulanmamış adaydır" in text
    finally:
        conn.close()
