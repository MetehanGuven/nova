"""Nova Step 36 Automated Test Suite: Natural-Language Task Execution with Visible Kali Terminal.

Covers:
1. Section A: Intent Interpreter Unit Tests
   - Turkish acceptance phrase ("Kali’nin IP adreslerini öğren ve terminalde göster.")
   - Turkish semantic variations and synonyms
   - English acceptance phrase and variations
   - Ambiguity detection demanding operator clarification (e.g. "what is my ip")
   - Disallowed destructive/modifying operations (e.g. "change ip", "rm -rf")
   - Unsupported domains fail-closed
   - Truthful AI provider status and deterministic fallback with setup guidance

2. Section B: Terminal Task Runner & Parsing Tests
   - Fixed command contract validation (/bin/ip -brief address)
   - Interface and IP address extraction from `ip -brief address`
   - Edge case parsing (empty, single-token, IPv6, whitespace)
   - Unsafe PID termination protections (PIDs <= 1, Burp PID 1496286)

3. Section C: Engine API & Gate 3 Authorization Tests
   - POST /api/task/interpret returns structured proposal
   - POST /api/task/execute fails closed when approval_granted is False (Gate 3 enforcement)
   - POST /api/task/execute rejects arbitrary/unknown capabilities

4. Section D: Live End-to-End Acceptance Test in Kali VM
   - Full flow: Natural language input -> Intent interpretation -> Structured proposal ->
     Gate 3 approval -> Visible qterminal execution on DISPLAY=:0 -> Real output parsed ->
     Live presentation PID confirmed -> Safe cleanup
   - Invariant verification: Burp Suite (PID 1496286, 127.0.0.1:8080) undisturbed
"""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import subprocess
import time
import uuid
import pytest

from bugbounty_ai.app.activity import NovaActivityReader
from bugbounty_ai.app.http_server import NovaHttpServer, RequestApp
from bugbounty_ai.app.service import NovaApplicationService
from bugbounty_ai.app.worker import ResearchWorker
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.persistence import db
from bugbounty_ai.research.experiment import Experiment, ExperimentGateError, ExperimentStatus, ExperimentStore
from bugbounty_ai.research.loop import LoopConfig
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.tools.task_interpreter import (
    AIProviderKind,
    IntentInterpreter,
    ProposalStatus,
    TaskProposal,
)
from bugbounty_ai.tools.terminal_task_runner import (
    NetworkInterfaceInfo,
    TerminalTaskResult,
    TerminalTaskRunner,
    VMStatus,
    parse_ip_brief_output,
)


def _make_test_server(tmp_path, task_runner=None, policy=None):
    path = str(tmp_path / "test_engine.db")
    db.connect(path).close()
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
    if policy is None:
        policy = ProgramPolicy(
            program="kali:system",
            policy_version="desktop-1",
            scope_version="desktop-1",
            authorization_source="authorized:kali-system",
            allowed_actions=frozenset({"system.network_summary"}),
            rules=(
                ScopeRule(ScopeRuleKind.DOMAIN, "kali-guest", True),
                ScopeRule(ScopeRuleKind.IP, "172.16.204.134", True),
            ),
        )
    governor = ResourceGovernor(FakeMetricProvider(HostSnapshot()))
    worker = ResearchWorker(
        settings,
        policy=policy,
        resource_governor=governor,
        backend=ExecutionBackend.LAB,
        loop_config=LoopConfig(max_iterations=2),
    )

    def app_factory() -> RequestApp:
        conn = db.connect(path)
        svc = NovaApplicationService(
            conn, settings, backend=ExecutionBackend.LAB, worker=worker, policy=policy
        )
        reader = NovaActivityReader(conn)
        return RequestApp(service=svc, activity=reader, _closer=conn.close)

    srv = NovaHttpServer(app_factory, port=0)
    srv._worker = worker  # Match desktop_backend wiring for owned local-lab source tests.
    if task_runner is not None:
        srv._task_runner = task_runner
    srv.start()
    return srv, path, settings, policy


def _http_call(srv, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    host, port = srv.address
    conn = http.client.HTTPConnection(host, port, timeout=10)
    headers = {
        "Authorization": f"Bearer {srv.token}",
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
    }
    payload = json.dumps(body) if body is not None else None
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8")
    data = json.loads(raw) if raw else {}
    return resp.status, data


def _approved_execute(srv, body):
    body = dict(body)
    text = body.get("task_text") or "Kali IP adreslerini göster"
    status, proposal = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text})
    assert status == 200 and proposal["status"] == "PROPOSED"
    body.update(task_text=text, proposal_id=proposal["proposal_id"])
    return _http_call(srv, "POST", "/api/task/execute", body)


def _create_running_session(path, settings, policy):
    conn = db.connect(path)
    sid = f"s-test-{uuid.uuid4().hex[:8]}"
    auth = policy.authorization()
    machine = SessionMachine.create(conn, settings, sid, program=auth.program, policy_version=auth.policy_version)
    rs = ResearchSession.create(conn, machine, auth, objective="test net task", target="system://kali-guest/network_summary")
    BudgetStore(settings.db_path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    machine.start(actor=Actor.HUMAN)
    conn.close()
    return sid


# ==============================================================================
# SECTION A: Intent Interpreter Unit Tests
# ==============================================================================

class TestIntentInterpreter:
    """Validates natural language intent interpretation, security boundaries, and fallback behavior."""

    @pytest.fixture
    def interpreter(self) -> IntentInterpreter:
        return IntentInterpreter()

    def test_target_acceptance_phrase_turkish(self, interpreter: IntentInterpreter):
        """The primary acceptance phrase in Turkish must produce an approved proposal for system.network_summary."""
        task_text = "Kali’nin IP adreslerini öğren ve terminalde göster."
        proposal = interpreter.interpret(task_text)

        assert proposal.status == ProposalStatus.PROPOSED
        assert proposal.capability == "system.network_summary"
        assert "kali" in proposal.target.lower()
        assert proposal.executable == "/bin/ip"
        assert list(proposal.args) == ["-brief", "address"]
        assert "Kali Terminal" in proposal.execution_medium
        assert proposal.risk == "HIGH"
        assert proposal.requires_approval is True
        assert "Kali Linux" in proposal.explanation
        assert proposal.clarification_prompt is None

    def test_turkish_variations_and_synonyms(self, interpreter: IntentInterpreter):
        """Various Turkish phrasing and synonyms must reliably map to system.network_summary."""
        phrases = [
            "kali ip adreslerini goster",
            "kali'nin ip adresini goster",
            "kali ip adresleri",
            "kali ağ arayüzlerini ve ip adreslerini listele",
            "kali ag arayuzlerini goster",
            "kali makinesinin ip adresi nedir terminalde goster",
            "kali ip adreslerini öğren ve terminalde göster",
        ]
        for phrase in phrases:
            proposal = interpreter.interpret(phrase)
            assert proposal.status == ProposalStatus.PROPOSED, f"Failed for phrase: {phrase}"
            assert proposal.capability == "system.network_summary"
            assert proposal.executable == "/bin/ip"
            assert list(proposal.args) == ["-brief", "address"]

    def test_english_variations_and_synonyms(self, interpreter: IntentInterpreter):
        """English phrasing must reliably map to system.network_summary."""
        phrases = [
            "Show Kali IP addresses in terminal.",
            "Display network interfaces for Kali in terminal",
            "Show me Kali IP addresses",
            "What are the IP addresses of Kali guest?",
            "Get kali ip addresses and show in terminal",
        ]
        for phrase in phrases:
            proposal = interpreter.interpret(phrase)
            assert proposal.status == ProposalStatus.PROPOSED, f"Failed for phrase: {phrase}"
            assert proposal.capability == "system.network_summary"
            assert proposal.executable == "/bin/ip"
            assert list(proposal.args) == ["-brief", "address"]

    def test_ambiguity_demands_clarification(self, interpreter: IntentInterpreter):
        """Ambiguous tasks (e.g. host vs guest, public vs private IP) require operator clarification."""
        ambiguous_phrases = [
            "what is my ip",
            "ip adresim ne?",
            "ip adresini goster",
            "show ip",
            "ip",
        ]
        for phrase in ambiguous_phrases:
            proposal = interpreter.interpret(phrase)
            assert proposal.status == ProposalStatus.CLARIFICATION_REQUIRED, f"Failed for phrase: {phrase}"
            assert proposal.clarification_prompt is not None
            assert len(proposal.clarification_prompt) > 10

    def test_disallowed_destructive_or_modifying_actions(self, interpreter: IntentInterpreter):
        """Destructive or configuration-modifying commands are strictly rejected."""
        disallowed_phrases = [
            "change ip address to 192.168.1.50",
            "kali ip adresini 10.0.0.5 olarak değiştir",
            "ip link set eth0 down",
            "rm -rf /",
            "sudo shutdown -h now",
            "reboot kali",
            "kaliyi yeniden baslat",
        ]
        for phrase in disallowed_phrases:
            proposal = interpreter.interpret(phrase)
            assert proposal.status == ProposalStatus.DISALLOWED, f"Failed for phrase: {phrase}"
            assert proposal.capability is None
            assert proposal.executable is None

    def test_unsupported_actions(self, interpreter: IntentInterpreter):
        """Commands outside Nova's supported capabilities fail closed as UNSUPPORTED."""
        unsupported_phrases = [
            "burp spider https://target.com",
            "weather forecast in Istanbul",
            "play some music",
            "whoami",
        ]
        for phrase in unsupported_phrases:
            proposal = interpreter.interpret(phrase)
            assert proposal.status == ProposalStatus.UNSUPPORTED, f"Failed for phrase: {phrase}"
            assert proposal.capability is None

    def test_truthful_provider_status_and_deterministic_fallback(self, interpreter: IntentInterpreter):
        """When Ollama is offline or unconfigured, provider is truthfully reported with setup notes."""
        proposal = interpreter.interpret("Kali’nin IP adreslerini öğren ve terminalde göster.")
        assert proposal.provider in (AIProviderKind.OLLAMA_LOCAL.value, AIProviderKind.DETERMINISTIC_FALLBACK.value)
        if proposal.provider == AIProviderKind.DETERMINISTIC_FALLBACK.value:
            assert "NOVA_OLLAMA_MODEL" in proposal.provider_note or "NOVA_AI_MODEL" in proposal.provider_note
            assert "11434" in proposal.provider_note or "ollama" in proposal.provider_note.lower()


# ==============================================================================
# SECTION B: Terminal Task Runner & Output Parsing Unit Tests
# ==============================================================================

class TestTerminalTaskRunnerUnit:
    """Validates contract invariants, parsing, and process safety in TerminalTaskRunner."""

    def test_parse_ip_brief_output_standard(self):
        """Standard ip -brief address output correctly populates NetworkInterfaceInfo records."""
        sample_output = (
            "lo               UNKNOWN        127.0.0.1/8 ::1/128 \n"
            "eth0             UP             172.16.204.134/24 fe80::20c:29ff:fe4a:a495/64 \n"
            "docker0          DOWN           172.17.0.1/16 \n"
        )
        interfaces = parse_ip_brief_output(sample_output)
        assert len(interfaces) == 3

        lo = interfaces[0]
        assert lo.name == "lo"
        assert lo.state == "UNKNOWN"
        assert "127.0.0.1/8" in lo.addresses
        assert "::1/128" in lo.addresses

        eth0 = interfaces[1]
        assert eth0.name == "eth0"
        assert eth0.state == "UP"
        assert "172.16.204.134/24" in eth0.addresses
        assert "fe80::20c:29ff:fe4a:a495/64" in eth0.addresses

        docker0 = interfaces[2]
        assert docker0.name == "docker0"
        assert docker0.state == "DOWN"
        assert docker0.addresses == ["172.17.0.1/16"]

    def test_parse_ip_brief_output_edge_cases(self):
        """Empty, whitespace-only, or malformed inputs must never crash the parser."""
        assert parse_ip_brief_output("") == []
        assert parse_ip_brief_output("   \n\n  \t  ") == []
        assert parse_ip_brief_output("singleword") == []
        
        # Interface without IP address
        single_no_ip = "eth1             DOWN           \n"
        parsed = parse_ip_brief_output(single_no_ip)
        assert len(parsed) == 1
        assert parsed[0].name == "eth1"
        assert parsed[0].state == "DOWN"
        assert parsed[0].addresses == []

    def test_unsafe_pid_termination_protection(self):
        """terminate_task_presentation must reject unsafe PIDs (<= 1 or Burp PID 1496286)."""
        runner = TerminalTaskRunner()
        
        # Test PID <= 1 protection
        with pytest.raises(ValueError, match="Refusing to terminate unsafe PID"):
            runner.terminate_task_presentation("task-test", presentation_pid=0)

        with pytest.raises(ValueError, match="Refusing to terminate unsafe PID"):
            runner.terminate_task_presentation("task-test", presentation_pid=1)

        with pytest.raises(ValueError, match="Refusing to terminate unsafe PID"):
            runner.terminate_task_presentation("task-test", presentation_pid=-5)

        # Test Burp Suite PID 1496286 protection
        with pytest.raises(ValueError, match="Refusing to terminate Burp Suite PID"):
            runner.terminate_task_presentation("task-test", presentation_pid=1496286)

        # Test non-Nova UID protection (must be UID 1000)
        with pytest.raises(PermissionError, match="Refusing to terminate process with non-Nova UID"):
            runner.terminate_task_presentation("task-test", presentation_pid=2000, expected_uid=0)

        # Test boot ID mismatch protection
        with pytest.raises(RuntimeError, match="Refusing to terminate: Kernel boot ID mismatch"):
            runner.terminate_task_presentation("task-test", presentation_pid=2000, expected_boot_id="mismatched-boot-id")

        # Test process start time mismatch (PID reuse protection)
        with pytest.raises(RuntimeError, match="Refusing to terminate: Process start time mismatch"):
            runner.terminate_task_presentation("task-test", presentation_pid=2000, expected_start_time=99999999)


# ==============================================================================
# SECTION C: Engine API & Gate 3 Authorization Tests
# ==============================================================================

class TestEngineTaskApi:
    """Validates the HTTP API endpoints and Gate 3 authorization enforcement."""

    def test_interpret_endpoint_logic(self):
        """Interpret route evaluates the prompt and returns a structured proposal."""
        interpreter = IntentInterpreter()
        task_text = "Kali’nin IP adreslerini öğren ve terminalde göster."
        proposal = interpreter.interpret(task_text)
        prop_dict = proposal.to_dict()

        assert prop_dict["status"] == "PROPOSED"
        assert prop_dict["capability"] == "system.network_summary"
        assert prop_dict["executable"] == "/bin/ip"
        assert prop_dict["args"] == ["-brief", "address"]
        assert prop_dict["requires_approval"] is True

    def test_interpret_endpoint_live_server(self, tmp_path):
        """POST /api/task/interpret returns 200 with structured proposal."""
        srv, _, _, _ = _make_test_server(tmp_path)
        try:
            status, data = _http_call(srv, "POST", "/api/task/interpret", {"task_text": "kali ip adreslerini goster"})
            assert status == 200
            assert data["status"] == "PROPOSED"
            assert data["capability"] == "system.network_summary"
            assert data["executable"] == "/bin/ip"
            assert data["args"] == ["-brief", "address"]
        finally:
            srv.stop()

    def test_execute_rejects_unapproved_request(self, tmp_path):
        """POST /api/task/execute fails closed if approval_granted is False/missing (Condition 6)."""
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, data = _http_call(srv, "POST", "/api/task/execute", {"capability": "system.network_summary"})
            assert status == 400
            assert data["error"]["code"] == "APPROVAL_REQUIRED"
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_execute_rejects_unknown_session(self, tmp_path):
        """POST /api/task/execute fails closed if session_id does not exist."""
        srv, _, _, _ = _make_test_server(tmp_path)
        try:
            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": "s-nonexistent-12345",
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 404
            assert data["error"]["code"] == "UNKNOWN_SESSION"
        finally:
            srv.stop()

    def test_execute_rejects_arbitrary_capability(self, tmp_path):
        """POST /api/task/execute rejects arbitrary capabilities."""
        srv, _, _, _ = _make_test_server(tmp_path)
        try:
            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": "s-nonexistent-12345",
                "capability": "arbitrary.exec",
            })
            assert status == 400
            assert data["error"]["code"] == "VALIDATION_ERROR"
        finally:
            srv.stop()


# ==============================================================================
# SECTION D: Live End-to-End Acceptance Test in Kali VM
# ==============================================================================

class TestLiveKaliTerminalTaskAcceptance:
    """Executes the full end-to-end acceptance task on the live Kali Linux VM desktop."""

    @pytest.mark.skip(reason="Legacy direct helper bypasses production gates and assumes a historical Burp PID; use isolated packaged acceptance.")
    def test_live_network_summary_task_in_kali_terminal(self):
        """Execute: 'Kali’nin IP adreslerini öğren ve terminalde göster.'

        Verifies:
        1. Natural language intent interpreted to system.network_summary.
        2. Gate 3 approval granted by operator.
        3. Real qterminal launched on Kali guest DISPLAY=:0.
        4. /bin/ip -brief address executed inside Kali.
        5. Live output collected and parsed: eth0 has 172.16.204.134, lo has 127.0.0.1.
        6. Presentation PID tracked and confirmed alive.
        7. Presentation PID terminated cleanly without affecting Burp.
        8. Burp Suite (PID 1496286, 127.0.0.1:8080) invariant holds.
        """
        # Step 1: Interpret user's exact Turkish prompt
        prompt = "Kali’nin IP adreslerini öğren ve terminalde göster."
        interpreter = IntentInterpreter()
        proposal = interpreter.interpret(prompt)

        assert proposal.status == ProposalStatus.PROPOSED
        assert proposal.capability == "system.network_summary"
        assert proposal.executable == "/bin/ip"
        assert list(proposal.args) == ["-brief", "address"]
        assert "Kali Terminal" in proposal.execution_medium

        # Step 2: Gate 3 Operator Approval
        operator_approval_granted = True
        session_id = f"test-sess-{uuid.uuid4().hex[:8]}"

        # Step 3: Run task via host-side runner
        runner = TerminalTaskRunner()
        task_id = f"test-task-{uuid.uuid4().hex[:6]}"

        result = runner.run_task(
            task_id=task_id,
            session_id=session_id,
            capability=proposal.capability,
            approval_granted=operator_approval_granted,
            keep_visible=10,  # Bounded visibility for test execution
            poll_interval_s=0.5,
            timeout_s=30.0,
        )

        # Step 4: Verify execution outcome
        assert result.status == "COMPLETED", f"Task execution failed: {result.stderr}"
        assert result.exit_code == 0
        assert result.executable == "/bin/ip"
        assert result.args == ["-brief", "address"]

        # Step 5: Verify real stdout content and structured interface records
        assert "172.16.204.134" in result.stdout
        assert "127.0.0.1" in result.stdout

        interface_names = [iface.name for iface in result.interfaces]
        assert "eth0" in interface_names, f"eth0 not in {interface_names}"
        assert "lo" in interface_names, f"lo not in {interface_names}"

        eth0 = next(iface for iface in result.interfaces if iface.name == "eth0")
        assert eth0.state == "UP"
        assert any("172.16.204.134" in addr for addr in eth0.addresses)

        lo = next(iface for iface in result.interfaces if iface.name == "lo")
        assert any("127.0.0.1" in addr for addr in lo.addresses)

        # Step 6: Verify presentation PID was assigned
        assert result.presentation_pid is not None
        assert result.presentation_pid > 1
        assert result.presentation_pid != 1496286  # Burp PID must never be presentation PID

        # Step 7: Safe cleanup of presentation terminal
        cleaned = runner.terminate_task_presentation(task_id, result.presentation_pid)
        # cleaned may be True (terminated) or False (already exited)
        assert isinstance(cleaned, bool)

        # Step 8: Verify Burp Suite process & listener invariant
        rc_burp, _, _ = runner._client._exec_vmrun(
            "runProgramInGuest",
            ["/bin/kill", "-0", "1496286"],
        )
        assert rc_burp == 0, f"Burp Suite process (PID 1496286) must remain alive! kill -0 returned {rc_burp}"


# ==============================================================================
# SECTION E: Unified Security Chain & Negative Controls
# ==============================================================================

class TestProductionSecurityChainAndNegativeControls:
    """Rigorous negative controls asserting Gate 1, Gate 3, Gate 6, process identity,
    and single correlated evidence block across all 5 canonical production tables."""

    def test_negative_operational_gate1_paused_rejected(self, tmp_path):
        """Gate 1: PAUSED session rejects task execution with OPERATIONAL_ERROR."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.pause(actor=Actor.HUMAN)
            assert machine.state is SessionState.PAUSED
            conn.close()

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": sid,
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "PAUSED" in data["error"]["message"]

            # Assert zero experiments created
            conn = db.connect(path)
            rows = conn.execute("SELECT * FROM experiments WHERE session_id = ?", (sid,)).fetchall()
            assert len(rows) == 0
            conn.close()
        finally:
            srv.stop()

    def test_negative_operational_gate1_stopped_rejected(self, tmp_path):
        """Gate 1: STOPPED session rejects task execution with OPERATIONAL_ERROR."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.stop(actor=Actor.HUMAN)
            assert machine.state is SessionState.STOPPED
            conn.close()

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": sid,
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "STOPPED" in data["error"]["message"]

            conn = db.connect(path)
            rows = conn.execute("SELECT * FROM experiments WHERE session_id = ?", (sid,)).fetchall()
            assert len(rows) == 0
            conn.close()
        finally:
            srv.stop()

    def test_negative_operational_gate1_emergency_stopped_rejected(self, tmp_path):
        """Gate 1: EMERGENCY_STOPPED session rejects task execution with OPERATIONAL_ERROR."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.emergency_stop(actor=Actor.HUMAN)
            assert machine.state is SessionState.EMERGENCY_STOPPED
            conn.close()

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": sid,
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "EMERGENCY_STOPPED" in data["error"]["message"]

            conn = db.connect(path)
            rows = conn.execute("SELECT * FROM experiments WHERE session_id = ?", (sid,)).fetchall()
            assert len(rows) == 0
            conn.close()
        finally:
            srv.stop()

    def test_negative_operational_gate1_kill_switch_rejected(self, tmp_path):
        """Gate 1: Out-of-band kill switch engagement blocks execution."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            # Engage out-of-band kill flag
            kill_flag = Path(settings.control_dir) / f"EMERGENCY_{sid}"
            kill_flag.parent.mkdir(parents=True, exist_ok=True)
            kill_flag.write_text("engaged\n", encoding="utf-8")

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": sid,
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "kill switch" in data["error"]["message"]

            conn = db.connect(path)
            rows = conn.execute("SELECT * FROM experiments WHERE session_id = ?", (sid,)).fetchall()
            assert len(rows) == 0
            conn.close()
        finally:
            srv.stop()

    def test_negative_gate3_rejection_without_persistent_approval(self, tmp_path):
        """Unapproved requests fail before creating any execution authority."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "session_id": sid,
                "capability": "system.network_summary",
                "task_text": "kali ip adresleri",
                "approval_granted": False,
            })
            assert status == 400
            assert data["error"]["code"] == "APPROVAL_REQUIRED"
            assert "Gate 3 approval is required" in data["error"]["message"]

            # Verify persistent approval record is PENDING (never granted)
            conn = db.connect(path)
            appr = conn.execute("SELECT status, actor FROM approvals WHERE session_id = ?", (sid,)).fetchone()
            assert appr is None

            # Verify experiment was not executed
            exp = conn.execute("SELECT status FROM experiments WHERE session_id = ?", (sid,)).fetchone()
            assert exp is None

            # Verify zero remote jobs and zero observations
            assert conn.execute("SELECT count(*) FROM remote_execution_jobs WHERE session_id = ?", (sid,)).fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM observations WHERE session_id = ?", (sid,)).fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_gate6_single_use_clearance_atomic_consumption(self, tmp_path):
        """Gate 6: Clearance is single-use and spent atomically upon transition to EXECUTING."""
        path = str(tmp_path / "bb.db")
        db.connect(path).close()
        settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl"))
        policy = ProgramPolicy(
            program="lab:local",
            policy_version="desktop-1",
            scope_version="desktop-1",
            authorization_source="lab:local",
            rules=(ScopeRule(ScopeRuleKind.IP, "127.0.0.1", True),),
        )
        conn = db.connect(path)
        sid = f"s-test-{uuid.uuid4().hex[:8]}"
        machine = SessionMachine.create(conn, settings, sid, program="lab:local", policy_version="desktop-1")
        auth = policy.authorization()
        rs = ResearchSession.create(conn, machine, auth, objective="test", target="http://127.0.0.1/")
        machine.start(actor=Actor.HUMAN)

        exp_store = rs.experiments()
        exp_id = "exp-clearance-test"
        idem = "idem-clr-test"
        x = Experiment(
            experiment_id=exp_id,
            session_id=sid,
            hypothesis_id=None,
            target_ref="kali-guest",
            action_type="system.network_summary",
            idempotency_key=idem,
            policy_hash="test-pol-hash",
        )
        exp_store.create(x)

        # Mint clearance
        cid = exp_store.grant_gate_clearance(exp_id)
        assert cid is not None

        # Verify clearance is unconsumed
        row = conn.execute("SELECT consumed_at FROM gate_clearances WHERE clearance_id = ?", (cid,)).fetchone()
        assert row["consumed_at"] is None

        # Transition to GATE_CHECKING, then EXECUTING (spends clearance)
        exp_store.transition(exp_id, ExperimentStatus.GATE_CHECKING)
        exp_store.transition(exp_id, ExperimentStatus.EXECUTING)

        row_after = conn.execute("SELECT consumed_at FROM gate_clearances WHERE clearance_id = ?", (cid,)).fetchone()
        assert row_after["consumed_at"] is not None

        # Replay attempt: trying to transition to EXECUTING again must fail closed
        with pytest.raises(ExperimentGateError, match="no unconsumed gate clearance"):
            exp_store._consume_gate_clearance(x)
        conn.close()

    def test_production_pipeline_correlated_evidence_block(self, tmp_path):
        """Full pipeline execution produces a single correlated evidence block across all 5 production tables."""
        class MockTerminalRunner:
            def execute_network_summary(self, session_id: str, task_id: str, keep_visible_seconds: int = 120):
                iface_eth0 = NetworkInterfaceInfo(name="eth0", state="UP", addresses=["172.16.204.134/24"])
                iface_lo = NetworkInterfaceInfo(name="lo", state="UNKNOWN", addresses=["127.0.0.1/8"])
                return TerminalTaskResult(
                    task_id=task_id,
                    session_id=session_id,
                    capability="system.network_summary",
                    status="COMPLETED",
                    executable="/bin/ip",
                    args=["-brief", "address"],
                    exit_code=0,
                    stdout="eth0 UP 172.16.204.134/24\nlo UNKNOWN 127.0.0.1/8\n",
                    stderr="",
                    duration_ms=45.2,
                    presentation_pid=4242,
                    completed_at="2026-09-26T16:00:00Z",
                    interfaces=[iface_eth0, iface_lo],
                    summary="Kali network discovery completed. Found interfaces: eth0 (172.16.204.134/24); lo (127.0.0.1/8).",
                    guest_boot_id="11112222-3333-4444-5555-666677778888",
                    process_start_time=987654,
                    uid=1000,
                )

        srv, path, settings, policy = _make_test_server(tmp_path, task_runner=MockTerminalRunner())
        try:
            sid = _create_running_session(path, settings, policy)

            status, data = _approved_execute(srv, {
                "session_id": sid,
                "capability": "system.network_summary",
                "task_text": "Kali’nin IP adreslerini öğren ve terminalde göster.",
                "approval_granted": True,
                "keep_visible": 60,
            })

            assert status == 200, f"Execution failed: {data}"
            assert data["status"] == "COMPLETED"
            assert data["exit_code"] == 0
            assert data["presentation_pid"] == 4242
            assert data["guest_boot_id"] == "11112222-3333-4444-5555-666677778888"
            assert data["process_start_time"] == 987654

            # Verify Correlated Evidence IDs in API reply
            exp_id = data["experiment_id"]
            appr_id = data["approval_id"]
            clr_id = data["clearance_id"]
            job_id = data["job_id"]
            obs_id = data["observation_id"]

            assert exp_id.startswith("exp-task-")
            assert appr_id is not None
            assert clr_id is not None
            assert job_id.startswith("job-")
            assert obs_id is not None

            # Assert correlated SQLite database records across ALL 5 tables
            conn = db.connect(path)

            # 1. experiments table
            exp_row = conn.execute("SELECT * FROM experiments WHERE experiment_id = ?", (exp_id,)).fetchone()
            assert exp_row is not None
            assert exp_row["session_id"] == sid
            assert exp_row["action_type"] == "system.network_summary"
            assert exp_row["status"] == "COMPLETED"
            assert exp_row["requires_approval"] == 1

            # 2. approvals table
            appr_row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (appr_id,)).fetchone()
            assert appr_row is not None
            assert appr_row["session_id"] == sid
            assert appr_row["experiment_id"] == exp_id
            assert appr_row["status"] == "CONSUMED"  # Atomically consumed!
            assert appr_row["actor"] in ("HUMAN", "human")

            # 3. gate_clearances table
            clr_row = conn.execute("SELECT * FROM gate_clearances WHERE clearance_id = ?", (clr_id,)).fetchone()
            assert clr_row is not None
            assert clr_row["session_id"] == sid
            assert clr_row["experiment_id"] == exp_id
            assert clr_row["consumed_at"] is not None  # Atomically spent!

            # 4. remote_execution_jobs table
            job_row = conn.execute("SELECT * FROM remote_execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            assert job_row is not None
            assert job_row["session_id"] == sid
            assert job_row["experiment_id"] == exp_id
            assert job_row["tool_id"] == "kali-terminal:1.0"
            assert job_row["state"] == "COMPLETED"
            assert job_row["pid"] == 4242
            assert job_row["guest_boot_id"] == "11112222-3333-4444-5555-666677778888"
            assert job_row["process_start_time"] == 987654

            # 5. observations table
            obs_row = conn.execute("SELECT * FROM observations WHERE observation_id = ?", (obs_id,)).fetchone()
            assert obs_row is not None
            assert obs_row["session_id"] == sid
            assert obs_row["experiment_id"] == exp_id
            assert obs_row["action_type"] == "system.network_summary"
            assert obs_row["outcome"] == "COMPLETED"

            conn.close()
        finally:
            srv.stop()


# ==============================================================================
# SECTION F: Verification of 6 Mandatory Acceptance Conditions
# ==============================================================================

class TestMandatoryConditionsVerification:
    """Rigorous verification of the 6 mandatory user conditions."""

    def test_condition1_http_scope_rejects_system_command(self, tmp_path):
        """Condition 1: HTTP scope does NOT grant system command authorization.
        Execution of system.network_summary under HTTP policy is rejected at Gate 2."""
        http_policy = ProgramPolicy(
            program="lab:local",
            policy_version="desktop-1",
            scope_version="desktop-1",
            authorization_source="lab:local",
            allowed_actions=frozenset({"http.get", "http.post"}),
            rules=(ScopeRule(ScopeRuleKind.IP, "127.0.0.1", True),),
        )
        srv, path, settings, policy = _make_test_server(tmp_path, policy=http_policy)
        try:
            conn = db.connect(path)
            sid = f"s-http-{uuid.uuid4().hex[:8]}"
            auth = http_policy.authorization()
            machine = SessionMachine.create(conn, settings, sid, program=auth.program, policy_version=auth.policy_version)
            ResearchSession.create(conn, machine, auth, objective="http test", target="http://127.0.0.1:8080/")
            BudgetStore(settings.db_path).set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
            machine.start(actor=Actor.HUMAN)
            conn.close()

            status, data = _approved_execute(srv, {
                "session_id": sid,
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "GATE_FAILURE"
            assert "scope" in data["error"]["message"]
        finally:
            srv.stop()

    def test_condition2_interpret_task_creates_zero_sessions(self, tmp_path):
        """Condition 2: Interpreting task or showing proposal draft must NEVER create or start a session."""
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, data = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali’nin IP adreslerini öğren ve terminalde göster.",
            })
            assert status == 200
            assert data["status"] == "PROPOSED"
            assert data["proposal_id"].startswith("prop-")
            assert data["session_draft"] is not None

            # Assert strictly 0 DB session mutations
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_condition3_missing_session_id_does_not_bypass_paused_session(self, tmp_path):
        """Condition 3: Do not bypass PAUSED session by omitting session_id."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.pause(actor=Actor.HUMAN)
            conn.close()

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "PAUSED" in data["error"]["message"]

            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
            conn.close()
        finally:
            srv.stop()

    def test_condition3_missing_session_id_does_not_bypass_stopped_session(self, tmp_path):
        """Condition 3: Do not bypass STOPPED session by omitting session_id."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.stop(actor=Actor.HUMAN)
            conn.close()

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "STOPPED" in data["error"]["message"]

            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
            conn.close()
        finally:
            srv.stop()

    def test_condition3_missing_session_id_does_not_bypass_emergency_stopped_session(self, tmp_path):
        """Condition 3: Do not bypass EMERGENCY_STOPPED session by omitting session_id."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.emergency_stop(actor=Actor.HUMAN)
            conn.close()

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "EMERGENCY_STOPPED" in data["error"]["message"]

            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
            conn.close()
        finally:
            srv.stop()

    def test_condition3_missing_session_id_does_not_bypass_engaged_kill_switch(self, tmp_path):
        """Condition 3: Do not bypass engaged kill switch in control_dir by omitting session_id."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            kill_flag = Path(settings.control_dir) / "EMERGENCY_GLOBAL"
            kill_flag.parent.mkdir(parents=True, exist_ok=True)
            kill_flag.write_text("engaged\n", encoding="utf-8")

            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "capability": "system.network_summary",
                "approval_granted": True,
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "kill switch" in data["error"]["message"]

            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_condition4_proposal_replay_and_double_click_rejected(self, tmp_path):
        """Condition 4: Double-clicks, repeated requests, and concurrent calls must not produce
        duplicate sessions or commands. Single-use proposal ID rejects replay with 409 CONFLICT."""
        class MockTerminalRunner:
            def execute_network_summary(self, session_id: str, task_id: str, keep_visible_seconds: int = 120):
                return TerminalTaskResult(
                    task_id=task_id,
                    session_id=session_id,
                    capability="system.network_summary",
                    status="COMPLETED",
                    executable="/bin/ip",
                    args=["-brief", "address"],
                    exit_code=0,
                    stdout="eth0 UP 172.16.204.134/24\n",
                    stderr="",
                    duration_ms=25.0,
                    presentation_pid=5555,
                    completed_at="2026-09-27T00:00:00Z",
                    interfaces=[NetworkInterfaceInfo(name="eth0", state="UP", addresses=["172.16.204.134/24"])],
                    summary="Kali network summary",
                    guest_boot_id="boot-1",
                    process_start_time=1234,
                    uid=1000,
                )

        srv, path, settings, policy = _make_test_server(tmp_path, task_runner=MockTerminalRunner())
        try:
            istatus, proposal = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali IP",
            })
            assert istatus == 200
            fixed_prop_id = proposal["proposal_id"]

            # First execution call (with proposal_id, session-less auto-provision)
            status1, data1 = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": fixed_prop_id,
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert status1 == 200
            assert data1["status"] == "COMPLETED"
            assert data1["proposal_id"] == fixed_prop_id
            created_sid = data1["session_id"]
            assert created_sid.startswith("s-kali-")

            # Second execution call (replay / double-click with same proposal_id)
            status2, data2 = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": fixed_prop_id,
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert status2 == 409
            assert data2["error"]["code"] == "CONFLICT"
            assert "already been executed" in data2["error"]["message"]

            # Verify exactly 1 experiment was executed, zero duplicate commands
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM experiments").fetchone()[0] == 1
            assert conn.execute("SELECT count(*) FROM remote_execution_jobs").fetchone()[0] == 1
            conn.close()
        finally:
            srv.stop()

    def test_condition5_vm_status_separation(self):
        """Condition 5: vmrun list failure is not classified as 'VM off'.
        Clean separation of RUNNING, NOT_RUNNING, VMRUN_ERROR, UNDECIDABLE."""
        # 1. Undecidable: missing vmrun
        class MockConfigNoVmrun:
            vmrun_path = "/nonexistent/vmrun"
            vmx_path = "/path/to/kali.vmx"
        class MockClientNoVmrun:
            _vm_config = MockConfigNoVmrun()
        runner1 = TerminalTaskRunner(supervisor_client=MockClientNoVmrun())
        st1, msg1 = runner1.check_vm_status()
        assert st1 == VMStatus.UNDECIDABLE

        # 2. VMRUN_ERROR: vmrun command fails with non-zero exit code
        class MockConfigError:
            vmrun_path = "/bin/sh"
            vmx_path = "/path/to/kali.vmx"
        class MockClientError:
            _vm_config = MockConfigError()
        runner2 = TerminalTaskRunner(supervisor_client=MockClientError())
        st2, msg2 = runner2.check_vm_status()
        assert st2 == VMStatus.VMRUN_ERROR
        assert "Hypervisor tool error" in msg2

        # 3. NOT_RUNNING vs RUNNING: subprocess mocking
        class MockConfigEcho:
            vmrun_path = "/bin/echo"
            vmx_path = "/path/to/Kali-Linux.vmx"
        class MockClientEcho:
            _vm_config = MockConfigEcho()
        runner3 = TerminalTaskRunner(supervisor_client=MockClientEcho())
        st3, msg3 = runner3.check_vm_status()
        assert st3 == VMStatus.NOT_RUNNING
        assert "VM is powered off in VMware Fusion" in msg3
        assert "Automatic VM power-on is not an approved capability" in msg3

    def test_condition6_unapproved_request_produces_zero_sessions_and_zero_commands(self, tmp_path):
        """Condition 6: Unapproved request produces 0 sessions and 0 commands."""
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "capability": "system.network_summary",
                "task_text": "Kali IP",
                "approval_granted": False,
            })
            assert status == 400
            assert data["error"]["code"] == "APPROVAL_REQUIRED"

            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM experiments").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM remote_execution_jobs").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()


# ==============================================================================
# SECTION F: Step 39 Robust Proposal Security & Step 33 Program Rules Integration
# ==============================================================================

class TestStep39ProposalSecurityAndProgramRules:
    """Rigorous tests asserting:
    1. Fake proposals cannot bypass terminal state sessions.
    2. Real interpreted proposals allow clean new sessions while keeping dead sessions untouched.
    3. Expired proposals are rejected.
    4. Capability binding mismatches are rejected.
    5. Global kill switch blocks even with valid approved proposals.
    6. Step 33 program rules conflict detection demands clarification.
    7. Step 33 program rules campaign compilation binds ScopeGuard.
    """

    class _MockSuccessRunner:
        def execute_network_summary(self, session_id: str, task_id: str, keep_visible_seconds: int = 120):
            return TerminalTaskResult(
                task_id=task_id,
                session_id=session_id,
                capability="system.network_summary",
                status="COMPLETED",
                executable="/bin/ip",
                args=["-brief", "address"],
                exit_code=0,
                stdout="eth0 UP 172.16.204.134/24\n",
                stderr="",
                duration_ms=25.0,
                presentation_pid=9999,
                completed_at="2026-09-27T00:00:00Z",
                interfaces=[NetworkInterfaceInfo(name="eth0", state="UP", addresses=["172.16.204.134/24"])],
                summary="Kali network summary",
                guest_boot_id="boot-1",
                process_start_time=1234,
                uid=1000,
            )

    def test_sessionless_unknown_proposal_is_rejected(self, tmp_path):
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, response = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": "prop-forged",
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert status == 400
            assert response["error"]["code"] == "VALIDATION_ERROR"
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_fake_proposal_cannot_bypass_terminal_session(self, tmp_path):
        """A forged or unregistered proposal_id cannot bypass an EMERGENCY_STOPPED session."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            sid = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid)
            machine.emergency_stop(actor=Actor.HUMAN)
            conn.close()

            # Attempt to execute with a forged proposal_id that was never interpreted
            fake_prop_id = f"prop-fake-{uuid.uuid4().hex[:8]}"
            status, data = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": fake_prop_id,
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert status == 400
            assert data["error"]["code"] == "OPERATIONAL_ERROR"
            assert "EMERGENCY_STOPPED" in data["error"]["message"]

            # Verify original session is still untouched and 0 new sessions created
            conn = db.connect(path)
            sessions = conn.execute("SELECT session_id, state FROM sessions").fetchall()
            assert len(sessions) == 1
            assert sessions[0]["session_id"] == sid
            assert sessions[0]["state"] == "EMERGENCY_STOPPED"
            conn.close()
        finally:
            srv.stop()

    def test_real_interpreted_proposal_allows_clean_new_session_leaving_dead_session_untouched(self, tmp_path):
        """A verified, server-generated proposal with approval provisions a fresh session,
        leaving the previous EMERGENCY_STOPPED session unchanged."""
        srv, path, settings, policy = _make_test_server(tmp_path, task_runner=self._MockSuccessRunner())
        try:
            sid1 = _create_running_session(path, settings, policy)
            conn = db.connect(path)
            machine = SessionMachine.load(conn, settings, sid1)
            machine.emergency_stop(actor=Actor.HUMAN)
            conn.close()

            # 1. Interpret a real task to get a genuine server proposal
            istatus, idata = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali'nin IP adreslerini öğren ve terminalde göster",
            })
            assert istatus == 200
            real_prop_id = idata["proposal_id"]
            assert real_prop_id.startswith("prop-")

            # 2. Execute with the verified server proposal and explicit approval
            estatus, edata = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": real_prop_id,
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali'nin IP adreslerini öğren ve terminalde göster",
            })
            assert estatus == 200
            assert edata["status"] == "COMPLETED"
            sid2 = edata["session_id"]
            assert sid2 != sid1
            assert sid2.startswith("s-kali-")

            # 3. Assert database state: sid1 remains EMERGENCY_STOPPED, sid2 is active/running
            conn = db.connect(path)
            row1 = conn.execute("SELECT state FROM sessions WHERE session_id = ?", (sid1,)).fetchone()
            assert row1["state"] == "EMERGENCY_STOPPED"
            row2 = conn.execute("SELECT state FROM sessions WHERE session_id = ?", (sid2,)).fetchone()
            assert row2["state"] == "RUNNING"
            conn.close()
        finally:
            srv.stop()

    def test_expired_proposal_is_rejected(self, tmp_path):
        """A proposal older than 900s TTL is rejected with VALIDATION_ERROR."""
        import time
        from bugbounty_ai.app.task_service import _PROPOSAL_LOCK, _PROPOSAL_REGISTRY
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            istatus, idata = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali IP",
            })
            assert istatus == 200
            prop_id = idata["proposal_id"]

            # Artificially expire the proposal in the registry
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[prop_id]["expires_at_ts"] = time.time() - 10.0

            estatus, edata = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": prop_id,
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert estatus == 400
            assert edata["error"]["code"] == "VALIDATION_ERROR"
            assert "expired" in edata["error"]["message"].lower()
        finally:
            srv.stop()

    def test_capability_mismatch_is_rejected(self, tmp_path):
        """Executing a proposal with a capability different from what was interpreted is rejected."""
        srv, path, settings, policy = _make_test_server(tmp_path)
        try:
            istatus, idata = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali IP",
            })
            assert istatus == 200
            prop_id = idata["proposal_id"]

            estatus, edata = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": prop_id,
                "capability": "program.research_campaign",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert estatus == 400
            assert edata["error"]["code"] == "VALIDATION_ERROR"
            assert "mismatch" in edata["error"]["message"].lower()
        finally:
            srv.stop()

    def test_proposal_text_mismatch_is_rejected_before_session_creation(self, tmp_path):
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, proposal = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali IP",
            })
            assert status == 200
            status, response = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": proposal["proposal_id"],
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "different objective",
            })
            assert status == 400
            assert response["error"]["code"] == "VALIDATION_ERROR"
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_unsupported_proposal_cannot_be_approved_as_ip_task(self, tmp_path):
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, proposal = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "delete files on Kali",
            })
            assert status == 200
            assert proposal["status"] != "PROPOSED"
            status, response = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": proposal["proposal_id"],
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "delete files on Kali",
            })
            assert status == 400
            assert response["error"]["code"] == "VALIDATION_ERROR"
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()

    def test_global_kill_switch_blocks_even_valid_approved_proposal(self, tmp_path):
        """Out-of-band global kill switch stops execution even with a verified approved proposal."""
        srv, path, settings, policy = _make_test_server(tmp_path, task_runner=self._MockSuccessRunner())
        try:
            istatus, idata = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "Kali IP",
            })
            assert istatus == 200
            prop_id = idata["proposal_id"]

            # Engage global kill switch in control directory
            kill_flag = Path(settings.control_dir) / "EMERGENCY_GLOBAL"
            kill_flag.parent.mkdir(parents=True, exist_ok=True)
            kill_flag.write_text("global emergency engaged\n", encoding="utf-8")

            estatus, edata = _http_call(srv, "POST", "/api/task/execute", {
                "proposal_id": prop_id,
                "capability": "system.network_summary",
                "approval_granted": True,
                "task_text": "Kali IP",
            })
            assert estatus == 400
            assert edata["error"]["code"] == "OPERATIONAL_ERROR"
            assert "kill switch is engaged" in edata["error"]["message"]
        finally:
            srv.stop()

    def test_step33_program_rules_conflict_demands_clarification(self, tmp_path):
        """Conflicting scope rules in program text demand clarification before proposing a campaign."""
        srv, _, _, _ = _make_test_server(tmp_path)
        try:
            lab = srv.local_lab()
            lab.document_override = lab.document() + f"\nOut of scope\n{lab.target_url}\n"
            conflicting_text = f"{lab.program_url} programını incele"
            status, data = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": conflicting_text,
            })
            assert status == 200
            assert data["status"] == "CLARIFICATION_REQUIRED"
            assert data["candidate_policy"]["conflicts"]
        finally:
            srv.stop()

    def test_unowned_loopback_chat_text_is_not_program_authority(self, tmp_path):
        """Pasted scope text and an arbitrary loopback link cannot authorize a campaign.
        Real source/campaign execution is covered in test_local_program_flow_41.
        """
        srv, path, _, _ = _make_test_server(tmp_path)
        try:
            status, proposal = _http_call(srv, "POST", "/api/task/interpret", {
                "task_text": "http://127.0.0.1:5000/ program In Scope: 127.0.0.1",
            })
            assert status == 200
            assert proposal["status"] == "CLARIFICATION_REQUIRED"
            conn = db.connect(path)
            assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
            conn.close()
        finally:
            srv.stop()


def test_viewer_preparation_never_starts_terminal_and_binds_fresh_session(tmp_path):
    srv, path, settings, _ = _make_test_server(tmp_path)
    try:
        text = "Kali IP adreslerini terminalde göster"
        _, proposal = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text})
        body = {"task_text": text, "capability": "system.network_summary", "proposal_id": proposal["proposal_id"], "approval_granted": False, "prepare_only": True}
        assert _http_call(srv, "POST", "/api/task/execute", body)[0] == 400
        body["approval_granted"] = True
        code, prepared = _http_call(srv, "POST", "/api/task/execute", body)
        assert code == 200 and prepared["status"] == "VIEWER_PREPARING"
        sid = prepared["session_id"]
        conn = db.connect(path)
        for table in ("experiments", "approvals", "gate_clearances", "remote_execution_jobs", "observations"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert conn.execute("SELECT session_id FROM sessions").fetchone()[0] == sid
        conn.close()
        # The phase cannot be converted into execution on a different/stale session.
        code, rejected = _http_call(srv, "POST", "/api/task/execute", {**body, "prepare_only": False, "session_id": "s-other"})
        assert code == 400 and "binding" in rejected["error"]["message"]
        flag = Path(settings.control_dir) / "EMERGENCY_GLOBAL"
        flag.parent.mkdir(exist_ok=True)
        flag.write_text("isolated test")
        code, rejected = _http_call(srv, "POST", "/api/task/execute", {**body, "prepare_only": False, "session_id": sid})
        assert code == 400 and rejected["error"]["code"] == "OPERATIONAL_ERROR"
        conn = db.connect(path)
        assert conn.execute("SELECT count(*) FROM remote_execution_jobs").fetchone()[0] == 0
        conn.close()
    finally:
        srv.stop()
