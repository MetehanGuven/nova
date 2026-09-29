"""Approved local program task, routed through the existing worker and gates."""
from dataclasses import replace
import uuid

from ..core.actors import utc_now_iso
from ..persistence.chat import ChatStore
from ..scope.program import ProgramStore
from ..scope.rules_acquisition import AcquisitionStatus
from ..scope.rules_compiler import compile_active_policy
from ..scope.rules_model import HumanApprovalRecord, UserAuthorizationAttestation
from ..scope.guard import ScopeGuard, ScopeVerdict, Target
from .commands import CreateResearch, StartResearch


def execute_local_campaign(entry, body, service):
    candidate = entry.get("candidate_policy")
    client = entry.get("rules_client")
    target = entry.get("local_target")
    cid, pid = entry.get("conversation_id"), entry.get("project_id")
    if not candidate or not client or not target or not cid or not pid:
        raise ValueError("A source-backed local program proposal and project are required.")
    if not service._conn.execute("SELECT 1 FROM chat_messages WHERE conversation_id=? AND message_id=? AND role='nova'", (cid, body.get("message_id"))).fetchone():
        raise ValueError("Task proposal message must be persisted in the approved conversation.")
    if body.get("target") and body["target"] != target:
        raise ValueError("Approved target binding mismatch.")
    fresh = client.fetch_rules(candidate.source_url)
    if fresh.status is not AcquisitionStatus.SUCCESS or fresh.content_hash != candidate.source_content_hash:
        raise ValueError("Program source changed or is unavailable. Re-read and re-approve the program.")
    worker = service._require_worker()
    if worker.is_running():
        raise ValueError("Another research session is active.")
    project = service._conn.execute("SELECT p.program FROM chat_projects p JOIN chat_conversations c ON c.project_id=p.project_id WHERE c.conversation_id=? AND p.project_id=?", (cid, pid)).fetchone()
    if not project or (project[0] and project[0] != candidate.program):
        raise ValueError("Project policy binding changed. Re-interpret in the intended project.")
    now = utc_now_iso()
    approval = HumanApprovalRecord(approver_id="operator", approved_at=now, policy_hash=candidate.policy_hash)
    attestation = UserAuthorizationAttestation(user_id="operator", program=candidate.program, policy_hash=candidate.policy_hash,
        attested_at=now, authorized_actions=("observe.response",), attestation_statement="Operator attests ownership of the source-defined local target and approves bounded read-only observation in the proposed environment.")
    policy = compile_active_policy(candidate, approval, user_attestation=attestation,
        action_allowlist=frozenset({"observe.response"}))
    burp = entry.get("local_tool") == "burp"
    production_burp = entry.get("production_burp") is True
    if production_burp:
        from .local_burp_campaign import validate_local_target
        validate_local_target(target)
    policy = replace(policy, metadata={**(policy.metadata or {}), "local_browser_task": not burp,
        "local_burp_task": burp, "production_burp_task": production_burp,
        **({"guest_job_root": "/tmp/nova-campaign-" + uuid.uuid4().hex} if production_burp else {}),
        "source_rules": candidate.to_dict()})
    if ScopeGuard().check(Target.from_url(target), policy).verdict is not ScopeVerdict.ALLOWED:
        raise ValueError("Approved local target is outside source scope.")
    ProgramStore(service._conn).save(policy)
    service._conn.execute("UPDATE chat_projects SET program=?,policy_version=? WHERE project_id=?", (policy.program, policy.policy_version, pid))
    service._conn.commit()
    service._policy = policy  # request-local only; the worker reloads the persisted session policy
    command = CreateResearch.from_input(target=target, objective=entry["task_text"][:500], scope="127.0.0.1", backend="lab")
    summary = service.create_research(command)
    result = {"task_id": "task-program-" + uuid.uuid4().hex[:12], "session_id": summary.session_id,
        "capability": "program.research_campaign", "task_plan": entry["task_plan"].to_dict(), "status": "RUNNING", "executable": "Controlled Kali Burp" if burp else "Controlled browser",
        "args": ["observe.response"], "exit_code": 0, "stdout": "", "stderr": "", "duration_ms": 0,
        "presentation_pid": None, "completed_at": "", "interfaces": [], "target": target,
        "summary": "Kaynak onaylandı; yalnız bu projede bounded read-only Kali/Burp gözlemi çalışıyor." if burp else "Kaynak onaylandı; yalnız bu projede bounded read-only browser araştırması çalışıyor.",
        "sources": [{"url": candidate.source_url, "content_hash": candidate.source_content_hash, "fetched_at": candidate.fetch_timestamp}], "tool": "burp" if burp else "browser"}
    store = ChatStore(service._conn)
    store.record_result(cid, body.get("message_id"), result)
    try:
        service.start_research(StartResearch(session_id=summary.session_id))
    except Exception:
        result.update(status="FAILED", exit_code=1, error="Research worker could not start.")
        store.record_result(cid, body.get("message_id"), result)
        raise
    return result
