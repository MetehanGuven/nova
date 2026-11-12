"""Regression tests for truthful OpenAI LAB completion/reporting (offline only)."""
from dataclasses import replace
from types import SimpleNamespace
import json

from bugbounty_ai.app.research_report import (
    _model_lineage_lines, _task_terminal_status, finish_campaign,
)
from bugbounty_ai.app.worker import ResearchWorker
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor, utc_now_iso
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.persistence.chat import ChatStore
from bugbounty_ai.research.decision import (
    ResearchScheduler, _request_identity, candidate_hypothesis_id,
)
from bugbounty_ai.research.experiment import Experiment, ExperimentStatus
from bugbounty_ai.research.hypothesis import Hypothesis, HypothesisStore
from bugbounty_ai.scope.program import ProgramStore
from bugbounty_ai.tests.test_network_wire_44 import pipeline
from bugbounty_ai.tests.test_research_prioritization_16 import (
    _seed_discovery, _seed_hypothesis, _unit,
)


def test_scheduler_does_not_repeat_completed_same_target_and_action(tmp_path):
    conn, _settings, rs, sid = _unit(tmp_path)
    try:
        root = _seed_discovery(rs, "http://h/", depth=0)
        seed_id = candidate_hypothesis_id(sid, root)
        _seed_hypothesis(rs, "PUBLIC_RESOURCE", target=root,
                         key="A second hypothesis for the same read")
        idor_id = _seed_hypothesis(rs, "IDOR", target=root,
                                  key="A distinct typed access comparison")

        candidates = ResearchScheduler(conn, sid).candidates()
        root_reads = [c for c in candidates
                      if c.canonical_url == root
                      and c.inputs.action_type == "observe.response"]
        assert len(root_reads) == 1

        rs.experiments().create(Experiment(
            experiment_id="completed-root-read", session_id=sid,
            hypothesis_id=seed_id, target_ref=root,
            action_type="observe.response", idempotency_key="completed-root-read",
            status=ExperimentStatus.COMPLETED))
        after = ResearchScheduler(conn, sid).candidates()
        assert not any(c.canonical_url == root
                       and c.inputs.action_type == "observe.response" for c in after)
        # A distinct typed action at the same endpoint remains a separate path.
        assert any(c.hypothesis_id == idor_id
                   and c.inputs.action_type == "compare.resource_access" for c in after)
    finally:
        conn.close()


def test_scheduler_operation_identity_keeps_distinct_request_contexts(tmp_path):
    target = "http://127.0.0.1:39217/protected"
    anonymous_get = _request_identity("session-a", target, "observe.response", {})
    # Changing only the hypothesis id is deliberately not an identity input;
    # changing method, principal/auth context, resource state, or session is.
    assert anonymous_get == _request_identity("session-a", target, "observe.response", {})
    assert anonymous_get != _request_identity(
        "session-a", target, "observe.response", {"method": "HEAD"})
    assert anonymous_get != _request_identity(
        "session-a", target, "observe.response", {"account_ref": "acct-7"})
    assert anonymous_get != _request_identity(
        "session-a", target, "observe.response", {"auth_session_ref": "auth-2"})
    assert anonymous_get != _request_identity(
        "session-a", target, "observe.response", {"state_version": "etag-v2"})
    assert anonymous_get != _request_identity(
        "session-b", target, "observe.response", {})
    assert anonymous_get != _request_identity(
        "session-a", target + "?view=full", "observe.response", {})
    # The approved validator's purpose is explicit and distinct even when
    # target, method, principal and current session match.
    assert anonymous_get != _request_identity(
        "session-a", target, "observe.response",
        {"verification_purpose": "independent_private_recheck"})


def test_parameterized_completed_operation_does_not_block_default_candidate(tmp_path):
    conn, _settings, rs, sid = _unit(tmp_path)
    try:
        root = _seed_discovery(rs, "http://h/protected", depth=0)
        seed_id = candidate_hypothesis_id(sid, root)
        _seed_hypothesis(rs, "PUBLIC_RESOURCE", target=root,
                         key="Same route, different request context")
        rs.experiments().create(Experiment(
            experiment_id="completed-accounted-read", session_id=sid,
            hypothesis_id=seed_id, target_ref=root,
            action_type="observe.response", idempotency_key="completed-accounted-read",
            parameters={"method": "GET", "account_ref": "acct-7",
                        "auth_session_ref": "auth-2", "state_version": "etag-v2"},
            status=ExperimentStatus.COMPLETED))
        # The planned candidate is an anonymous GET with no matching account,
        # auth-session, or state reference; it must remain eligible.
        assert any(c.canonical_url == root
                   and c.inputs.action_type == "observe.response"
                   for c in ResearchScheduler(conn, sid).candidates())
    finally:
        conn.close()


def test_normal_loop_return_closes_session_but_emergency_latch_wins(tmp_path):
    from bugbounty_ai.config.settings import Settings
    from bugbounty_ai.persistence import db

    db_path = str(tmp_path / "lifecycle.db")
    settings = Settings.lab(db_path=db_path)
    settings = replace(settings, control_dir=str(tmp_path / "control"))
    conn = db.connect(db_path)
    try:
        def add_running_campaign(task_id, conversation_id, message_id, session_id):
            conn.execute("INSERT INTO chat_projects VALUES (?,?,?,?)",
                         ("p-" + task_id, "isolated", "lab:local", "p1"))
            conn.execute("INSERT INTO chat_conversations VALUES (?,?,?,?)",
                         (conversation_id, "p-" + task_id, "isolated", utc_now_iso()))
            conn.execute("INSERT INTO chat_messages VALUES (?,?,?,?,?,?,?,?)",
                         (conversation_id, message_id, 0, "nova", "isolated", utc_now_iso(), None, None))
            conn.execute("INSERT INTO chat_tasks VALUES (?,?,?,?,?,?,?)",
                         (task_id, conversation_id, message_id, session_id,
                          "program.research_campaign", "RUNNING", "{}"))
            conn.commit()

        normal = __import__("bugbounty_ai.control.state_machine", fromlist=["SessionMachine"]).SessionMachine.create(
            conn, settings, "normal-stop", program="lab:local")
        normal.start()
        add_running_campaign("task-normal", "conv-normal", "msg-normal", normal.session_id)
        worker = ResearchWorker(settings, policy=None, resource_governor=None)
        worker._close_session_after_loop(conn, normal.session_id, "MAX_ITERATIONS")
        assert normal.state is SessionState.STOPPED

        emergency = __import__("bugbounty_ai.control.state_machine", fromlist=["SessionMachine"]).SessionMachine.create(
            conn, settings, "emergency-stop", program="lab:local")
        emergency.start()
        add_running_campaign("task-emergency", "conv-emergency", "msg-emergency", emergency.session_id)
        emergency.emergency_stop(actor=Actor.HUMAN, reason="test latch")
        worker._close_session_after_loop(conn, emergency.session_id, "EMERGENCY_STOP")
        assert emergency.state is SessionState.EMERGENCY_STOPPED
        assert emergency.kill_switch_engaged()
    finally:
        conn.close()


def test_task_status_separates_incomplete_technical_and_success():
    max_iterations = SimpleNamespace(stop_reason="MAX_ITERATIONS", error_category=None)
    provider_error = SimpleNamespace(stop_reason="MAX_ITERATIONS", error_category="ProviderError")
    emergency = SimpleNamespace(stop_reason="EMERGENCY_STOP", error_category=None)
    assert _task_terminal_status(max_iterations, False, "STOPPED") == "INCOMPLETE"
    assert _task_terminal_status(provider_error, False, "FAILED") == "FAILED"
    assert _task_terminal_status(emergency, False, "EMERGENCY_STOPPED") == "INTERRUPTED"
    assert _task_terminal_status(max_iterations, True, "STOPPED") == "COMPLETED"


def test_report_uses_only_recorded_paths_and_usage(tmp_path):
    conn, machine, _runner, policy, experiment = pipeline(
        tmp_path, "http://127.0.0.1:39217/")
    try:
        metadata = {
            "source_url": "http://127.0.0.1:39218/program",
            "source_content_hash": "synthetic-source-hash",
            "lifecycle_state": "ACTIVE",
            "local_auth_boundary": "fixed",
            "local_fixture_oracle": {
                "private_path": "/protected", "public_path": "/public",
            },
        }
        policy = replace(policy, metadata=metadata)
        ProgramStore(conn).save(policy)
        now = utc_now_iso()
        ChatStore(conn).record_result("c-wire", "m-wire", {
            "task_id": "t-wire", "session_id": machine.session_id,
            "capability": "program.research_campaign", "status": "RUNNING",
            "started_at": now,
        })
        rows = (
            ("obs-root-1", "http://127.0.0.1:39217/", 200),
            ("obs-root-2", "http://127.0.0.1:39217/", 200),
            ("obs-protected", "http://127.0.0.1:39217/protected", 403),
        )
        for obs_id, target, status_code in rows:
            conn.execute(
                """INSERT INTO observations
                   (observation_id,session_id,experiment_id,hypothesis_id,target_ref,
                    action_type,outcome,detail,result_ref,idempotency_key,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (obs_id, machine.session_id, experiment.experiment_id, None, target,
                 "observe.response", "access_differs",
                 json.dumps({"status": status_code, "url": target}),
                 obs_id, obs_id, now),
            )
        audit = AuditLog(conn)
        audit.record(Actor.SYSTEM, "fixture.auth_boundary_assessment", machine.session_id,
                     {"status": "INCONCLUSIVE", "reason": "initial_or_control_missing",
                      "artifact_ids": []})
        for ref, input_tokens, output_tokens, cost in (
            ("call-1", 1605, 316, "0.0071725"),
            ("call-2", 3539, 257, "0.0114175"),
        ):
            audit.record(Actor.SYSTEM, "ai.call", machine.session_id, {
                "provider": "openai-gpt-6.1-sol-lab", "model": "gpt-6.1-sol",
                "status": "AVAILABLE", "usage_known": True,
                "prompt_tokens": input_tokens, "completion_tokens": output_tokens,
                "cost_estimate_usd": cost, "cost_basis": "reported_usage_not_invoice",
                "call_ref": ref,
            })
        audit.record(Actor.MODEL, "ai.proposal", machine.session_id, {
            "proposal_ref": "proposal-public", "proposed_action": "observe.response",
            "vuln_class": "PUBLIC_RESOURCE",
        })
        audit.record(Actor.SYSTEM, "ai.proposal.validation", machine.session_id, {
            "proposal_ref": "proposal-public", "outcome": "accepted_as_candidate",
            "hypothesis_id": "unexecuted-public-candidate",
        })
        machine.stop(actor=Actor.SYSTEM)

        finish_campaign(conn, machine.settings, machine.session_id,
                        SimpleNamespace(stop_reason="MAX_ITERATIONS", error_category=None))
        result = ChatStore(conn).task_result("t-wire")
        report = result["report"]
        assert result["status"] == "INCOMPLETE"
        assert conn.execute("SELECT state FROM sessions WHERE session_id=?",
                            (machine.session_id,)).fetchone()[0] == "STOPPED"
        assert "MAX_ITERATIONS" in report and "session=STOPPED" in report
        assert "Kayda geçmiş gözlemler (3)" in report
        assert "GET /public" not in report or "Bu koşuda /public için gözlem kaydı yok" in report
        assert "iki ayrı anonim GET ile karşılaştırıldı" not in report
        assert "Açık kontrolü kullanıldı." not in report
        assert "Henüz yürütülmüş deney veya bağlı kanıt yok" in report
        assert "Model kullanımı/maliyeti: bu rapor hattında ölçülmedi" not in report
        assert "0.01859" in report
        assert result["report_data"]["model_cost"] == 0.01859
        assert result["report_data"]["model_usage"]["metadata_request_fee"] == "unknown_not_included"
        assert result["outcome_assessment"]["verified_finding_count"] == 0
    finally:
        conn.close()


def test_report_distinguishes_same_target_execution_from_model_proposal_lineage(tmp_path):
    from bugbounty_ai.research.evidence import EvidenceStore
    from bugbounty_ai.research.observation import ObservationStore

    conn, _machine, _runner, _policy, _base_experiment = pipeline(
        tmp_path, "http://127.0.0.1:39227/")
    try:
        sid = conn.execute("SELECT session_id FROM research_sessions").fetchone()[0]
        target = "http://127.0.0.1:39227/protected"
        proposed_hypothesis_id = "accepted-model-proposal"
        scheduler_hypothesis_id = "deterministic-scheduler-hypothesis"
        hypotheses = HypothesisStore(conn, sid)
        for hid, statement in (
            (proposed_hypothesis_id, "Model candidate for the protected path"),
            (scheduler_hypothesis_id, "Deterministic candidate for the same path"),
        ):
            hypotheses.create(Hypothesis(
                hypothesis_id=hid, session_id=sid, vuln_class="PUBLIC_RESOURCE",
                statement=statement, target_ref=target))

        AuditLog(conn).record(Actor.MODEL, "ai.proposal", sid, {
            "proposal_ref": "model-proposal-protected",
            "proposed_action": "observe.response", "vuln_class": "PUBLIC_RESOURCE",
        })
        AuditLog(conn).record(Actor.SYSTEM, "ai.proposal.validation", sid, {
            "proposal_ref": "model-proposal-protected", "outcome": "accepted_as_candidate",
            "hypothesis_id": proposed_hypothesis_id,
        })

        execution = Experiment(
            experiment_id="scheduler-protected-experiment", session_id=sid,
            hypothesis_id=scheduler_hypothesis_id, target_ref=target,
            action_type="observe.response", idempotency_key="scheduler-protected-idem",
            status=ExperimentStatus.COMPLETED)
        # Persist the completed operation separately from the model's accepted
        # candidate, as in the real local run's scheduler selection.
        from bugbounty_ai.research.experiment import ExperimentStore
        ExperimentStore(conn, sid).create(execution)
        observation_id = "scheduler-protected-observation"
        now = utc_now_iso()
        conn.execute(
            """INSERT INTO observations
               (observation_id,session_id,experiment_id,hypothesis_id,target_ref,
                action_type,outcome,detail,result_ref,idempotency_key,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (observation_id, sid, execution.experiment_id, scheduler_hypothesis_id,
             target, "observe.response", "no_difference", "HTTP 403 fixture observation",
             "result-protected", execution.idempotency_key, now),
        )
        conn.commit()
        observation = ObservationStore(conn, sid).get(observation_id)
        evidence = EvidenceStore(conn, sid).create_from_observation(observation)

        rendered = "\n".join(_model_lineage_lines(conn, sid))
        assert "Bu önerinin kendi hipotez kimliği altında yürütme kaydı yok" in rendered
        assert execution.experiment_id in rendered
        assert observation_id in rendered
        assert evidence.evidence_id in rendered
        assert "model önerisinin yürütmeyi veya scheduler seçimini tetiklediğine" in rendered
        assert "Henüz yürütülmüş deney veya bağlı kanıt yok" not in rendered
    finally:
        conn.close()
