"""Goal/capability/evidence contracts. Disposable HTTP fixtures, never user DB."""
from dataclasses import replace
import json
import pytest

from bugbounty_ai.tools.task_plan import plan_request, assess_network_result
from bugbounty_ai.tools.task_interpreter import IntentInterpreter
from bugbounty_ai.tools.terminal_task_runner import TerminalTaskResult
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _make_test_server, _http_call
from bugbounty_ai.tests.test_local_program_flow_41 import server, interpret, execute
from bugbounty_ai.persistence import db


def test_environment_reply_fills_only_the_missing_slot_in_its_conversation(server):
    srv, path, _ = server
    _, pending = _http_call(srv, "POST", "/api/task/interpret", {"task_text": "IP adreslerimi göster", "conversation_id": "c-local"})
    conn = db.connect(path)
    conn.execute("UPDATE chat_messages SET proposal_json=? WHERE conversation_id=? AND message_id=?", (json.dumps(pending), "c-local", "m-plan"))
    conn.commit()
    conn.close()
    _, resolved = _http_call(srv, "POST", "/api/task/interpret", {"task_text": "Kali", "conversation_id": "c-local"})
    assert resolved["status"] == "PROPOSED" and resolved["task_plan"]["goal"] == "interface_addresses"
    assert resolved["task_plan"]["environment"] == "KALI" and resolved["task_text"] == "Kali"
    # A new unsupported command and assent never inherit the previous IP goal.
    for text in ("Kali terminalinde whoami çalıştır", "evet"):
        _, result = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text, "conversation_id": "c-local"})
        assert result["status"] != "PROPOSED"
    _, elsewhere = _http_call(srv, "POST", "/api/task/interpret", {"task_text": "Kali", "conversation_id": "other-chat"})
    assert elsewhere["status"] != "PROPOSED"
    assert srv._local_lab.hits == []


@pytest.mark.parametrize("text,goal,status", [
    ("Şu an bağlı olduğum ağdaki cihazları göster", "network_devices", "CLARIFICATION_REQUIRED"),
    ("Kali'nin bulunduğu ağdaki diğer bilgisayarları listele", "network_devices", "UNSUPPORTED"),
    ("Discover neighboring hosts from Kali", "network_devices", "UNSUPPORTED"),
    ("Kali arayüzlerinin IP adreslerini öğren", "interface_addresses", "PROPOSED"),
    ("Show the Kali guest's local interface addresses", "interface_addresses", "PROPOSED"),
    ("Kali terminalinden https://target.invalid/ IP adresini öğren", "remote_address", "UNSUPPORTED"),
    ("From Kali show the target server's IP address", "remote_address", "UNSUPPORTED"),
    ("Kali ile target.invalid IP adresini öğren", "remote_address", "UNSUPPORTED"),
    ("Kali IP adresim 192.0.2.10 mu?", "address_verification", "UNSUPPORTED"),
    ("Kali üzerinden IP sahibi WHOIS bilgilerini göster", "address_attribution", "UNSUPPORTED"),
    ("macOS ağ adreslerimi göster", "interface_addresses", "UNSUPPORTED"),
    ("IP adreslerim nedir?", "interface_addresses", "CLARIFICATION_REQUIRED"),
    ("Kali public IP adresimi göster", "public_address", "UNSUPPORTED"),
    ("Kali ağ geçidini öğren", "network_routes", "UNSUPPORTED"),
    ("Kali MAC adresimi göster", "link_addresses", "UNSUPPORTED"),
    ("Kali terminalinde whoami çalıştır", "terminal_action", "UNSUPPORTED"),
    ("Kali üzerinden kaydedilmiş raporu göster", "saved_report", "UNSUPPORTED"),
    ("https://target.invalid/ üzerinde SQL injection testi yap", "active_web_test", "CLARIFICATION_REQUIRED"),
    ("Kali IP adreslerimi ve ağdaki cihazları göster", "compound_unresolved", "CLARIFICATION_REQUIRED"),
    ("Kali IP adreslerini ve raporu göster", "compound_unresolved", "CLARIFICATION_REQUIRED"),
    ("https://target.invalid/ kurallarını oku ve SQL injection testi yap", "active_web_test", "CLARIFICATION_REQUIRED"),
    ("https://target.invalid/ sayfasını aç", "unresolved", "UNSUPPORTED"),
    ("https://target.invalid/ terminalden curl ile indir", "terminal_action", "CLARIFICATION_REQUIRED"),
])
def test_semantic_goal_is_not_substituted_by_nearest_tool(text, goal, status):
    plan = plan_request(text)
    proposal = IntentInterpreter().interpret(text)
    assert plan.goal == goal
    assert proposal.status.value == status
    if status != "PROPOSED":
        assert proposal.capability != "system.network_summary"
    assert plan.expected_output and plan.environment and plan.scope


def test_exit_zero_is_not_task_completion():
    result = TerminalTaskResult(task_id="t", session_id="s", capability="system.network_summary", status="COMPLETED",
        executable="/bin/ip", args=["-brief", "address"], exit_code=0, stdout="eth0 UP 192.0.2.10/24\n", stderr="",
        duration_ms=1, presentation_pid=None, completed_at="now")
    ip = plan_request("Kali IP adreslerimi göster")
    assert assess_network_result(ip, result)["status"] == "SATISFIED"
    device = plan_request("Kali ağındaki cihazları göster")
    assert assess_network_result(device, result)["status"] == "UNVERIFIED"
    assert assess_network_result(ip, replace(result, stdout="done"))["status"] == "UNVERIFIED"
    assert assess_network_result(ip, replace(result, stdout="eth0 UP invalid-address"))["status"] == "UNVERIFIED"
    for wrong_plan in (replace(ip, target="target.invalid"), replace(ip, scope="EXTERNAL"), replace(ip, required_capability="network_devices")):
        assert assess_network_result(wrong_plan, result)["status"] == "UNVERIFIED"


def test_uncertain_or_unsupported_requests_cannot_be_approved_into_traffic(tmp_path):
    srv, path, _, _ = _make_test_server(tmp_path)
    try:
        for text in ("Ağdaki cihazları göster", "Kali ağındaki cihazları göster", "Kali terminalinde whoami çalıştır",
                     "https://target.invalid/ üzerinde XSS testi yap", "Kali üzerinden https://target.invalid/ IP adresini öğren"):
            _, p = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text})
            assert p["status"] != "PROPOSED"
            code, _ = _http_call(srv, "POST", "/api/task/execute", {"task_text": text, "proposal_id": p["proposal_id"],
                "capability": "system.network_summary", "approval_granted": True})
            assert code == 400
        conn = db.connect(path)
        for table in ("sessions", "remote_execution_jobs", "observations"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        conn.close()
    finally:
        srv.stop()


def test_rules_read_is_information_not_a_research_authorization(server):
    srv, path, _ = server
    text = f"{srv._local_lab.program_url} programının kapsam ve kurallarını oku"
    _, p = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text, "conversation_id": "c-local"})
    assert p["status"] == "INFORMATION" and p["capability"] == "program.rules_read"
    assert not p["requires_approval"]
    assert p["task_plan"]["scope"] == "READ_ONLY_SOURCE"
    assert p["candidate_policy"]["testing_rules"]
    assert srv._local_lab.hits == []
    assert execute(srv, text, p)[0] == 400
    conn = db.connect(path)
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
    conn.close()


def test_research_plan_exposes_environment_scope_and_evidence_contract(server):
    srv, _, _ = server
    _, p = interpret(srv)
    assert p["status"] == "PROPOSED"
    assert p["task_plan"]["goal"] == "bounded_research"
    assert p["task_plan"]["environment"] == "MACOS"
    assert p["task_plan"]["scope"] == "AWAITING_SOURCE_AND_APPROVAL"
    text = f"Kali browser ile {srv._local_lab.program_url} programını araştır"
    _, p = _http_call(srv, "POST", "/api/task/interpret", {"task_text": text, "conversation_id": "c-local"})
    assert p["status"] != "PROPOSED"
    assert srv._local_lab.hits == []


def test_saved_report_is_project_bound_and_does_not_create_a_new_task(server):
    srv, path, _ = server
    conn = db.connect(path)
    conn.execute("INSERT INTO chat_tasks VALUES (?,?,?,?,?,?,?)", ("t-report", "c-local", "m-plan", None,
        "program.research_campaign", "COMPLETED", json.dumps({"task_id": "t-report", "session_id": None,
        "status": "COMPLETED", "completed_at": "2026-09-28T00:00:00Z", "report": "Recorded evidence; 0 confirmed findings", "summary": "Saved local report"})))
    conn.commit(); conn.close()
    _, p = _http_call(srv, "POST", "/api/task/interpret", {"task_text": "Son araştırma raporunu göster", "conversation_id": "c-local"})
    assert p["status"] == "INFORMATION" and p["capability"] == "report.read"
    assert p["report_reference"]["task_id"] == "t-report"
    _, other = _http_call(srv, "POST", "/api/task/interpret", {"task_text": "Son araştırma raporunu göster"})
    assert other["status"] == "CLARIFICATION_REQUIRED" and "report_reference" not in other
    conn = db.connect(path)
    assert conn.execute("SELECT count(*) FROM chat_tasks").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0
    conn.close()


def test_specific_interface_and_ip_family_are_success_criteria():
    result = TerminalTaskResult(task_id="t", session_id="s", capability="system.network_summary", status="COMPLETED",
        executable="/bin/ip", args=["-brief", "address"], exit_code=0, stdout="eth0 UP 192.0.2.10/24\n", stderr="",
        duration_ms=1, presentation_pid=None, completed_at="now")
    assert assess_network_result(plan_request("Kali eth0 IPv4 adresini göster"), result)["status"] == "SATISFIED"
    assert assess_network_result(plan_request("Kali eth0 IPv6 adresini göster"), result)["status"] == "UNVERIFIED"
    assert assess_network_result(plan_request("Kali wlan0 IP adresini göster"), result)["status"] == "UNVERIFIED"
