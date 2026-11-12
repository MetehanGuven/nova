"""Offline CLI acceptance through Nova's real task API and owned loopback lab.

The provider is fake. When Chrome is installed, Nova's normal controlled
browser reaches only the command-created 127.0.0.1 fixture.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from bugbounty_ai.app.openai_lab_cli import (
    _audit_and_evidence_summary, main, run_once, stop_command,
)
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.budget.usage import Usage
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.providers.openai_responses import (
    API_URL, INPUT_TOKENS_URL, MODEL_ID, OUTPUT_TOKEN_CAP,
)
from bugbounty_ai.providers.transport import FakeTransport, HttpResponse
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.tools.browser_bridge import find_chrome_executable


_TEST_KEY = "sk-cli-offline-test-secret"


def _provider_response(document):
    return HttpResponse(200, {
        "id": "resp-cli-offline", "model": MODEL_ID, "status": "completed",
        "output": [{"type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": json.dumps(document)}]}],
        "usage": {"input_tokens": 64, "output_tokens": 32},
    })


@pytest.mark.skipif(not find_chrome_executable(), reason="Owned local-browser acceptance requires installed Chrome/Chromium")
def test_terminal_cli_runs_main_path_with_fake_model_and_real_loopback_fixture(
        tmp_path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    generated = 0
    requests = []
    generation_inputs = []
    timeouts = []

    def fake_provider(url, payload, headers):
        nonlocal generated
        assert headers.get("Authorization") == f"Bearer {_TEST_KEY}"
        if url == INPUT_TOKENS_URL:
            requests.append("count")
            return HttpResponse(200, {
                "object": "response.input_tokens", "input_tokens": 64,
            })
        assert url == API_URL
        requests.append("generate")
        generation_inputs.append(json.dumps(payload["input"], ensure_ascii=False))
        generated += 1
        if generated == 1:
            # Propose the source-visible fixed private path and public control,
            # without reading the fixture object's hidden path/state.
            urls = re.findall(r"http://127\.0\.0\.1:\d+(?:/[A-Za-z0-9_./-]*)?",
                              generation_inputs[-1])
            targets = {
                suffix: next((item for item in urls if item.endswith(suffix)), None)
                for suffix in ("/protected", "/public")
            }
            assert all(targets.values()), "both source-visible local controls must be in model context"
            doc = {"proposals": [
                {
                    "vuln_class": "PUBLIC_RESOURCE", "target_ref": target,
                    "proposed_action": "observe.response",
                    "hypothesis_statement": f"Inspect source-visible local path {suffix}.",
                    "rationale": "A bounded response observation can add local evidence.",
                    "expected_observation": "A recorded loopback HTTP response.",
                }
                for suffix, target in targets.items()
            ]}
        else:
            doc = {"proposals": []}
        return _provider_response(doc)

    fake = FakeTransport(fake_provider)
    original_post_json = fake.post_json

    def record_timeout(url, payload, headers=None, timeout_s=30.0):
        timeouts.append((url, timeout_s))
        return original_post_json(url, payload, headers, timeout_s)

    fake.post_json = record_timeout
    confirmations = iter(("EVET", "EVET"))
    captured_child_envs = []
    import bugbounty_ai.tools.browser_bridge as browser_bridge
    real_popen = browser_bridge.subprocess.Popen

    def popen_without_credential(args, **kwargs):
        child_env = kwargs.get("env")
        assert isinstance(child_env, dict)
        captured_child_envs.append(child_env.copy())
        return real_popen(args, **kwargs)

    monkeypatch.setattr(browser_bridge.subprocess, "Popen", popen_without_credential)
    result = run_once(
        home=tmp_path, ai_transport=fake,
        secret_reader=lambda _prompt: _TEST_KEY,
        confirm_reader=lambda _prompt: next(confirmations),
        poll_interval=0.05,
    )

    assert result["task_status"] == "COMPLETED"
    assert result["model_call_slots_reserved"] == 2
    assert result["generation_responses_returned_to_brain"] == 2
    assert result["input_token_count_success_records"] == 2
    assert requests == ["count", "generate", "count", "generate"]
    assert [timeout for url, timeout in timeouts if url == API_URL] == [120.0, 120.0]
    assert all(call["payload"].get("max_output_tokens") == OUTPUT_TOKEN_CAP
               for call in fake.calls if call["url"] == API_URL)
    assert "previous_observation" in generation_inputs[1]
    assert result["http_fixture_target_hits"] > 0
    paths = result["http_fixture_target_paths"]
    # Three unique ResearchLoop observations (landing, private, public) plus
    # the separate fresh Experiment/clearance used by the owned validator.
    assert paths.count("/") == 1
    assert paths.count("/public") == 1
    assert paths.count("/protected") == 2
    assert "/excluded" not in paths
    assert result["http_fixture_target_hits"] == 4
    assert result["research_iteration_cap"] == 3
    assert result["loop_target_observation_plan"] == 3
    assert result["post_loop_independent_private_recheck_plan"] == 1
    assert result["target_http_observation_plan_max"] == 4
    assert result["model_proposals_accepted_by_existing_validator"] >= 2
    assert result["external_submission"] is False
    assert result["report_is_model_authored"] is False
    assert result["report_path"] and Path(result["report_path"]).is_file()
    assert result["metadata_request_fee"] == "unknown_not_included"
    assert all(_TEST_KEY not in json.dumps(call) for call in result["model_calls"])
    assert captured_child_envs and all("OPENAI_API_KEY" not in env
                                      for env in captured_child_envs)
    assert not list(tmp_path.rglob("*" + _TEST_KEY + "*"))
    assert "OPENAI_API_KEY" not in os.environ
    run_dirs = list((tmp_path / ".nova" / "openai-lab-runs").glob("run-*"))
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    run_json = (run_dir / "run.json").read_text()
    result_json = (run_dir / "result.json").read_text()
    assert _TEST_KEY not in run_json and _TEST_KEY not in result_json


def test_stop_command_uses_existing_session_emergency_latch(tmp_path):
    root = tmp_path / ".nova" / "openai-lab-runs"
    run_dir = root / "run-test"
    run_dir.mkdir(parents=True, mode=0o700)
    db_path = run_dir / "nova.db"
    control_dir = run_dir / "control"
    control_dir.mkdir(mode=0o700)
    settings = Settings(db_path=str(db_path), control_dir=str(control_dir))
    conn = db.connect(str(db_path))
    try:
        machine = SessionMachine.create(conn, settings, "cli-stop-test", program="lab:local")
        machine.start()
    finally:
        conn.close()
    (run_dir / "run.json").write_text(json.dumps({
        "schema": "nova-openai-lab-run-v1", "run_id": "run-test",
        "db_path": str(db_path.resolve()), "control_dir": str(control_dir),
        "session_id": "cli-stop-test", "status": "RUNNING",
    }))

    result = stop_command(str(run_dir), home=tmp_path)
    assert result["session_state"] == "EMERGENCY_STOPPED"
    assert result["backend_process_stopped"] is False


def test_run_directory_symlink_is_rejected(tmp_path):
    root = tmp_path / ".nova" / "openai-lab-runs"
    root.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    link = root / "run-link"
    link.symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(Exception, match="symbolic link"):
        stop_command(str(link), home=tmp_path)


def test_summary_uses_durable_usage_and_keeps_unknown_cost_explicit(tmp_path):
    sid = "cli-summary-test"
    db_path = str(tmp_path / "summary.db")
    settings = Settings(db_path=db_path, control_dir=str(tmp_path / "control"))
    conn = db.connect(db_path)
    try:
        machine = SessionMachine.create(conn, settings, sid, program="lab:local")
        auth = AuthorizationContext(
            program="lab:local", program_version="p1", scope_version="s1",
            policy_version="p1", authorization_source="lab:local")
        rs = ResearchSession.create(
            conn, machine, auth, objective="synthetic", target="http://127.0.0.1/")
        machine.start()
        key = f"openai-lab:{sid}"
        store = BudgetStore(db_path)
        store.set_limit(BudgetScope.CALL, key, LimitSet(
            token_limit=74_000, cost_limit=0.56, call_limit=2))
        scope = [(BudgetScope.CALL, key)]
        assert store.reserve(scope).granted
        store.commit(scope, Usage.of(64, 32, 0.00048))
        assert store.reserve(scope).granted
        store.commit(scope, Usage.unknown())

        # Provider usage from the malformed response was durably committed,
        # while the AI call event correctly has no accepted usage details.
        rs.audit.record(Actor.SYSTEM, "ai.call", sid, {
            "status": "INVALID_RESPONSE", "provider": None,
            "usage_known": False, "cost_basis": "unknown",
        })
        rs.audit.record(Actor.SYSTEM, "ai.call", sid, {
            "status": "TIMEOUT", "provider": None,
            "usage_known": False, "cost_basis": "unknown",
        })
        conn.commit()
    finally:
        conn.close()

    summary = _audit_and_evidence_summary(
        db_path, sid, {"status": "FAILED", "task_id": "task-summary"}, [], [])
    assert summary["model_call_slots_reserved"] == 2
    assert summary["model_call_audit_records"] == 2
    assert summary["generation_cost_known_subtotal_usd"] == 0.00048
    assert summary["generation_cost_known_subtotal_in_ai_audit_usd"] == 0.0
    assert summary["generation_cost_unknown_calls_in_budget_ledger"] == 1
    assert summary["generation_cost_total_complete"] is False
    assert summary["metadata_request_fee"] == "unknown_not_included"


def test_run_cli_returns_failure_for_non_completed_task(monkeypatch):
    import bugbounty_ai.app.openai_lab_cli as cli
    monkeypatch.setattr(cli, "run_once", lambda: {
        "status": "FINISHED", "task_status": "FAILED"})
    assert main(["run"]) == 1
