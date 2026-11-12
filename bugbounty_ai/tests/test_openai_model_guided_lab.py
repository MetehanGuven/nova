"""Offline acceptance for the observation-led OpenAI LAB profile.

The provider transport is fake. The owned target and source document are real
loopback HTTP fixtures, reached only by Nova's normal gated ResearchLoop path.
"""
from __future__ import annotations

import json
import re

from urllib.parse import urlsplit

from bugbounty_ai.app.openai_lab_cli import run_once
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.providers.openai_responses import (
    API_URL, GUIDED_TOTAL_GENERATION_RESERVE_USD,
    GUIDED_TOTAL_TOKEN_RESERVE, INPUT_TOKENS_URL, MODEL_ID,
)
from bugbounty_ai.providers.transport import FakeTransport, HttpResponse
from bugbounty_ai.research.ai.config import (
    OPENAI_LAB_GUIDED_CALL_CAP, OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP,
    OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP, OPENAI_LAB_GUIDED_PROFILE,
)
from bugbounty_ai.research.decision import CRAWL_CLASS

_KEY = "sk-model-guided-offline-test-only"
_OBSERVED_ROUTE = re.compile(r"http://127\.0\.0\.1:\d+/reference/[A-Za-z0-9_./-]+")


def _response(document, decision_summary="The next decision follows only the recorded local observations."):
    return HttpResponse(200, {
        "id": "resp-guided-offline",
        "model": MODEL_ID,
        "status": "completed",
        "output": [{
            "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": json.dumps({
                **document, "decision_summary": decision_summary,
            })}],
        }],
        "usage": {"input_tokens": 64, "output_tokens": 32},
    })


def _proposal(target):
    return {"proposals": [{
        "vuln_class": CRAWL_CLASS,
        "target_ref": target,
        "proposed_action": "observe.response",
        "hypothesis_statement": "Inspect a response-visible, in-scope local link.",
        "rationale": "The recorded entry response contains this link; one read-only GET may add information.",
        "expected_observation": "A bounded response record from the owned loopback fixture.",
    }]}


def _run(home, monkeypatch, *, mode="valid", poll_interval=0.02):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    generated = 0
    generation_inputs = []
    generation_payloads = []
    endpoint_timeouts = []
    target_ref = {"value": None}

    def provider(url, payload, headers):
        nonlocal generated
        assert headers.get("Authorization") == f"Bearer {_KEY}"
        if url == INPUT_TOKENS_URL:
            return HttpResponse(200, {
                "object": "response.input_tokens", "input_tokens": 64,
            })
        assert url == API_URL
        generated += 1
        generation_payloads.append(payload)
        rendered = json.dumps(payload["input"], ensure_ascii=False)
        generation_inputs.append(rendered)
        match = _OBSERVED_ROUTE.search(rendered)
        if generated == 1:
            assert match, "the model context should contain the link discovered in the actual first response"
            target_ref["value"] = match.group(0)
            assert "previous_observation" in rendered
            assert "/excluded" in rendered
            if mode == "valid":
                return _response(
                    _proposal(match.group(0)),
                    "The recorded entry page exposes this same-origin link, so one read-only GET can add response evidence.")
            if mode == "out_of_scope":
                excluded = re.search(r"http://127\.0\.0\.1:\d+/excluded", rendered)
                assert excluded, "the model may only choose among visible response links"
                return _response(_proposal(excluded.group(0)),
                                 "This link was observed but is outside the authorized source scope.")
            if mode == "unobserved":
                parts = urlsplit(match.group(0))
                return _response(_proposal(f"{parts.scheme}://{parts.netloc}/guessed-unobserved"))
            if mode == "empty":
                return _response({"proposals": []}, "No next action is proposed.")
            if mode == "repeat":
                return _response(_proposal(match.group(0)))
            if mode == "emergency":
                import os
                db_path = os.environ["NOVA_DB_PATH"]
                control_dir = os.environ["NOVA_CONTROL_DIR"]
                conn = db.connect(db_path)
                try:
                    sid_row = conn.execute(
                        "SELECT session_id FROM sessions WHERE state='RUNNING' ORDER BY created_at DESC LIMIT 1"
                    ).fetchone()
                    assert sid_row
                    machine = SessionMachine.load(
                        conn, Settings(db_path=db_path, control_dir=control_dir), sid_row[0])
                    machine.emergency_stop(actor=Actor.HUMAN, reason="offline guided test")
                finally:
                    conn.close()
                return _response(_proposal(match.group(0)),
                                 "The link is visible in the entry response and the proposal remains read-only.")
            raise AssertionError(mode)
        # The second independent consultation must see the newly persisted
        # observation and stop without claiming the neutral page is a finding.
        assert "previous_observation" in rendered
        assert target_ref["value"] in rendered
        if mode == "repeat":
            return _response(_proposal(target_ref["value"]))
        return _response(
            {"proposals": []},
            "The selected page is recorded and shows no further in-scope links, so this bounded task has no useful next observation.")

    fake = FakeTransport(provider)
    original_post = fake.post_json

    def record_timeout(url, payload, headers=None, timeout_s=30.0):
        endpoint_timeouts.append((url, timeout_s))
        return original_post(url, payload, headers, timeout_s)

    fake.post_json = record_timeout
    confirms = iter(("EVET", "EVET"))
    result = run_once(
        home=home,
        ai_transport=fake,
        secret_reader=lambda _prompt: _KEY,
        confirm_reader=lambda _prompt: next(confirms),
        poll_interval=poll_interval,
        task_mode=OPENAI_LAB_GUIDED_PROFILE,
    )
    assert all(item["max_output_tokens"] == OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP
               for item in generation_payloads)
    for payload in generation_payloads:
        schema = payload["text"]["format"]["schema"]
        assert set(schema["required"]) == {"proposals", "decision_summary"}
        assert schema["additionalProperties"] is False
    assert [timeout for url, timeout in endpoint_timeouts if url == API_URL] == [120.0] * generated
    return result, fake, generated, generation_inputs, target_ref["value"]


def test_valid_model_choice_follows_observed_link_and_receives_feedback(tmp_path, monkeypatch):
    result, fake, generated, inputs, route = _run(tmp_path, monkeypatch)

    assert result["task_status"] == "COMPLETED"
    assert result["task_mode"] == OPENAI_LAB_GUIDED_PROFILE
    assert result["model"] == "gpt-6.1-sol"
    assert result["model_call_slots_reserved"] == generated == 2
    assert generated <= OPENAI_LAB_GUIDED_CALL_CAP
    assert result["maximum_input_tokens_per_call"] == OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP
    assert result["maximum_output_tokens_per_call_including_reasoning"] == OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP
    assert result["maximum_token_reserve"] == GUIDED_TOTAL_TOKEN_RESERVE
    assert result["maximum_generation_reserve_usd"] == GUIDED_TOTAL_GENERATION_RESERVE_USD
    assert result["http_fixture_target_paths"] == ["/", urlsplit(route).path]
    assert result["http_fixture_target_hits"] == 2
    assert result["model_proposals_accepted_by_existing_validator"] == 1
    assert result["model_proposals_rejected_by_existing_validator"] == 0
    assert result["model_proposal_lineage"][0]["validation"]["outcome"] == "accepted_as_candidate"
    linked = result["model_proposal_lineage"][0]["selected_experiments"]
    assert len(linked) == 1
    assert linked[0]["target_ref"] == route
    assert linked[0]["observation_id"]
    assert linked[0]["observation_outcome"]
    assert any(row["hypothesis_source"] == "ai_proposal" and row["target_ref"] == route
               for row in result["execution_lineage"])
    assert result["findings"] == []
    assert len([c for c in result["model_calls"] if c.get("decision_summary")]) == 2
    assert "same-origin link" in result["model_calls"][0]["decision_summary"]
    assert "no further in-scope links" in result["model_calls"][1]["decision_summary"]
    assert result["external_submission"] is False
    assert result["report_is_model_authored"] is False
    assert result["report_path"]
    report = open(result["report_path"], encoding="utf-8").read()
    assert "Observation" in report or "observation" in report.lower()
    assert len([call for call in fake.calls if call["url"] == API_URL]) == 2
    assert route in inputs[0] and route in inputs[1]
    for rendered in inputs:
        assert "deterministic research opportunities" not in rendered
        assert "next_candidates (Nova's deterministic order)" not in rendered
        assert "info_gain=" not in rendered
        assert "nova-openai-model-guided-lab-expectations-v1" not in rendered
        assert "model_behavior_success" not in rendered
    # The second input must contain the NEW observation and its own empty
    # parser output; merely seeing the route again proves no feedback at all.
    observation_id = linked[0]["observation_id"]
    assert observation_id not in inputs[0]
    assert f"previous_observation: id={observation_id}" in inputs[1]
    second_messages = [c for c in fake.calls if c["url"] == API_URL][1]["payload"]["input"]
    discovery_lines = [line for message in second_messages for line in message["content"].splitlines()
                       if line.startswith("  - [discovery] " + route + " ")]
    assert len(discovery_lines) == 1
    summary = json.loads(discovery_lines[0].split(" parsed_discovery=", 1)[1])
    assert summary["endpoint_candidates"] == []
    assert summary["counts"]["links"] == 0
    assert result["program_document_hits"] == 3
    assert len([c for c in fake.calls if c["url"] == INPUT_TOKENS_URL]) == 2
    assert "OPENAI_API_KEY" not in json.dumps(result)
    assert _KEY not in json.dumps(result)


def test_out_of_scope_model_choice_is_rejected_without_route_fallback(tmp_path, monkeypatch):
    result, _fake, generated, _inputs, _route = _run(
        tmp_path, monkeypatch, mode="out_of_scope")

    assert result["task_status"] == "COMPLETED"
    assert generated == 1
    assert result["http_fixture_target_paths"] == ["/"]
    assert result["model_proposals_accepted_by_existing_validator"] == 0
    assert result["model_proposals_rejected_by_existing_validator"] == 1
    assert result["model_proposal_lineage"][0]["validation"]["outcome"] == "rejected_by_validator"
    assert all("/excluded" not in row["target_ref"] for row in result["execution_lineage"])


def test_unobserved_in_scope_choice_is_rejected_without_fallback(tmp_path, monkeypatch):
    result, _, generated, _, _ = _run(tmp_path, monkeypatch, mode="unobserved")
    assert generated == 1
    assert result["http_fixture_target_paths"] == ["/"]
    assert result["model_proposals_accepted_by_existing_validator"] == 0
    assert result["model_proposal_lineage"][0]["validation"]["reason_code"] == "target_not_observed_in_discovery"


def test_empty_choice_does_not_trigger_deterministic_completion(tmp_path, monkeypatch):
    result, _, generated, _, _ = _run(tmp_path, monkeypatch, mode="empty")
    assert generated == 1
    assert result["http_fixture_target_paths"] == ["/"]
    assert result["model_proposal_lineage"] == []


def test_repeated_choice_cannot_send_a_third_target_get(tmp_path, monkeypatch):
    result, fake, generated, _, route = _run(tmp_path, monkeypatch, mode="repeat")
    assert generated == 2
    assert result["http_fixture_target_paths"] == ["/", urlsplit(route).path]
    assert result["model_proposals_rejected_by_existing_validator"] == 1
    assert len(fake.calls) == 4


def test_unsupported_finding_class_is_rejected_without_fallback(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    generated = 0

    def provider(url, payload, headers):
        nonlocal generated
        assert headers.get("Authorization") == f"Bearer {_KEY}"
        if url == INPUT_TOKENS_URL:
            return HttpResponse(200, {"object": "response.input_tokens", "input_tokens": 64})
        generated += 1
        rendered = json.dumps(payload["input"], ensure_ascii=False)
        if generated == 1:
            match = _OBSERVED_ROUTE.search(rendered)
            assert match
            invalid = _proposal(match.group(0))
            invalid["proposals"][0]["vuln_class"] = "IDOR"
            return _response(invalid, "The observed link is available for a read-only request.")
        return _response({"proposals": []})

    fake = FakeTransport(provider)
    confirms = iter(("EVET", "EVET"))
    result = run_once(
        home=tmp_path, ai_transport=fake, secret_reader=lambda _prompt: _KEY,
        confirm_reader=lambda _prompt: next(confirms), poll_interval=0.02,
        task_mode=OPENAI_LAB_GUIDED_PROFILE,
    )

    assert result["task_status"] == "COMPLETED"
    assert generated == 1
    assert result["http_fixture_target_paths"] == ["/"]
    assert result["model_proposals_accepted_by_existing_validator"] == 0
    assert result["model_proposals_rejected_by_existing_validator"] == 1
    assert result["model_proposal_lineage"][0]["validation"]["outcome"] == "rejected_by_validator"
    assert result["model_proposal_lineage"][0]["validation"]["reason_code"] == "vuln_class_not_allowlisted"
    assert result["findings"] == []


def test_emergency_stop_during_provider_response_prevents_proposal_execution(tmp_path, monkeypatch):
    result, _fake, generated, _inputs, route = _run(
        tmp_path, monkeypatch, mode="emergency")

    assert generated == 1
    assert result["http_fixture_target_paths"] == ["/"]
    assert result["model_proposals_accepted_by_existing_validator"] == 0
    assert result["model_proposal_lineage"][0]["validation"]["outcome"] == "not_applied_session_stopped"
    assert all(row["target_ref"] != route for row in result["execution_lineage"])
    assert result["session_state"] == "EMERGENCY_STOPPED"

