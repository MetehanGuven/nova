"""Approved local program task, routed through the existing worker and gates."""
from dataclasses import replace
import hashlib
import uuid

from ..core.actors import utc_now_iso
from ..persistence.chat import ChatStore
from ..scope.program import ProgramStore
from ..scope.rules_bundle import check_bundle_revision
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
    if not check_bundle_revision(client, candidate.source_url, candidate.source_content_hash):
        raise ValueError("Program source changed or is unavailable. Re-read and re-approve the program.")
    worker = service._require_worker()
    account = entry.get("account_contract")
    if account is not None:
        from .account_registration import load_project_contract
        current = load_project_contract(service._conn, service._settings.control_dir, candidate.source_url, pid)
        if current is None or current.public != account.public or current.credentials != account.credentials:
            raise ValueError("Account contract changed; review and approve again")
        account.validate_source(candidate)
        if account.public.get('version') == 3:
            if entry.get('account_stage') not in ('learning','research'):
                raise ValueError('A fresh staged V3 approval is required')
            if entry['account_stage']=='research':
                from .account_learning import validate_receipt
                validate_receipt(service._conn,entry.get('learning_receipt'),account.sha256,candidate.source_content_hash,account.input_revision)
    if worker.is_running():
        raise ValueError("Another research session is active.")
    project = service._conn.execute("SELECT p.program FROM chat_projects p JOIN chat_conversations c ON c.project_id=p.project_id WHERE c.conversation_id=? AND p.project_id=?", (cid, pid)).fetchone()
    if not project or (project[0] and project[0] != candidate.program):
        raise ValueError("Project policy binding changed. Re-interpret in the intended project.")
    prepared_sid = entry.get("prepared_session_id")
    if prepared_sid:
        if body.get("prepare_only") or body.get("session_id") != prepared_sid:
            raise ValueError("Prepared campaign session binding mismatch.")
        row = service._conn.execute("SELECT state FROM sessions WHERE session_id=?", (prepared_sid,)).fetchone()
        if not row or row[0] != "CREATED":
            raise ValueError("Prepared campaign is no longer startable.")
        from .viewer_visibility import active
        if not active(service._settings.db_path, prepared_sid):
            raise ValueError("Kali Viewer is closed or has no recent visible frame; guest work was not started.")
        # The source revision is checked above again after Viewer preparation.
        summary_sid = prepared_sid
    else:
        summary_sid = None
    if summary_sid is None:
        now = utc_now_iso()
        approval = HumanApprovalRecord(approver_id="operator", approved_at=now, policy_hash=candidate.policy_hash)
        attestation = UserAuthorizationAttestation(user_id="operator", program=candidate.program, policy_hash=candidate.policy_hash,
        attested_at=now, authorized_actions=("observe.response",), attestation_statement="Operator attests ownership of the source-defined local target and approves bounded read-only observation in the proposed environment. Viewing mode: " + str(entry["task_plan"].viewing_mode or "existing contract"))
        policy = compile_active_policy(candidate, approval, user_attestation=attestation,
            action_allowlist=frozenset({"observe.response"}),
            execution_constraints=({"environment":"KALI", "viewing_mode":"HEADLESS_RESEARCH_V1", "capability":"program.research_campaign",
                **({"account_stage":entry["account_stage"],"learning_receipt":entry.get("learning_receipt")} if entry.get("account_stage") else {}),
                **({"operator_review":entry["operator_review"]} if entry.get("operator_review") else {})}
                if entry.get("local_tool") == "kali_browser" else None))
    burp = entry.get("local_tool") == "burp"
    kali_account = entry.get("local_tool") == "kali_browser"
    if kali_account and (not account or account.public.get("environment") != "KALI"):
        raise ValueError("Kali account contract unavailable; no fallback")
    production_burp = entry.get("production_burp") is True
    if production_burp:
        from .local_burp_campaign import validate_local_target
        validate_local_target(target)
    if summary_sid is None:
        if not burp:
            from .source_observation_plan import source_observation_urls
            from ..scope.rules_model import CandidateStatus
            if entry.get("local_task_mode") == "model_guided_choice":
                # The initial TargetSpec contains only the known landing page.
                # Linked paths remain discoveries from its recorded response;
                # no route is copied into the deterministic starting plan.
                observation_urls = (target,)
            else:
                observation_urls = tuple(account.public[k] for k in ('identity_url','object_url','public_url')) if account else source_observation_urls(candidate, policy, target)
            source_private_recheck = any(r.category == "private_resource_expectation" for r in candidate.testing_rules)
            if source_private_recheck:
                private = [r.action_or_condition.split(":anonymous:403")[0] for r in candidate.testing_rules
                    if r.category == "private_resource_expectation" and r.status is CandidateStatus.EXPLICIT
                    and r.action_or_condition.endswith(":anonymous:403")]
                public = [r.action_or_condition for r in candidate.testing_rules
                    if r.category == "public_control_expectation" and r.status is CandidateStatus.EXPLICIT]
                if len(private) != 1 or len(public) != 1 or \
                        target + private[0].lstrip("/") not in observation_urls or \
                        target + public[0].lstrip("/") not in observation_urls:
                    raise ValueError("Source-designated private and control paths require one approved local observation each")
        else:
            observation_urls = (target,)
            source_private_recheck = False
        fixture_oracle = None
        if entry.get("local_auth_boundary") in ("vulnerable", "fixed"):
            lab = getattr(worker, "_local_lab", None)
            if lab is None or lab.target_url != target or lab.auth_boundary != entry["local_auth_boundary"]:
                raise ValueError("Owned fixture identity changed before approval")
            fixture_oracle = {"private_path": lab.private_path, "public_path": lab.public_path,
                "record_sha256": hashlib.sha256(lab.private_record.encode()).hexdigest()}
        policy = replace(policy, metadata={**(policy.metadata or {}), "local_browser_task": not burp,
        "source_observation_urls": observation_urls,
        "source_private_recheck": source_private_recheck,
        "local_burp_task": burp, "production_burp_task": production_burp,
        "local_auth_boundary": entry.get("local_auth_boundary", "off"),
        "local_task_mode": entry.get("local_task_mode"),
        "local_model_guided_task": entry.get("local_task_mode") == "model_guided_choice",
        "local_fixture_oracle": fixture_oracle,
        "account_boundary_contract": account.public if account else None,
        "account_environment": "KALI" if kali_account else "MACOS",
        "viewing_mode": entry["task_plan"].viewing_mode,
        **({"guest_job_root": "/tmp/nova-campaign-" + uuid.uuid4().hex} if production_burp or kali_account else {}),
        "source_rules": candidate.to_dict(), "source_documents": list(candidate.source_documents)})
        if ScopeGuard().check(Target.from_url(target), policy).verdict is not ScopeVerdict.ALLOWED:
            raise ValueError("Approved local target is outside source scope.")
        ProgramStore(service._conn).save(policy)
        service._conn.execute("UPDATE chat_projects SET program=?,policy_version=? WHERE project_id=?", (policy.program, policy.policy_version, pid))
        service._conn.commit()
        service._policy = policy  # request-local only; the worker reloads the persisted session policy
        command = CreateResearch.from_input(target=target, objective=entry["task_text"][:500], scope="127.0.0.1", backend="lab")
        summary_sid = service.create_research(command).session_id
        if entry.get("local_task_mode") == "model_guided_choice":
            # This task has exactly two permitted target HTTP observations. The
            # durable session budget is the execution gate, not a prompt value.
            from ..budget.limits import BudgetScope, LimitSet
            from ..budget.store import BudgetStore
            from ..research.ai.config import OPENAI_LAB_GUIDED_HTTP_CAP
            BudgetStore(service._settings.db_path).set_limit(
                BudgetScope.SESSION, summary_sid,
                LimitSet(call_limit=OPENAI_LAB_GUIDED_HTTP_CAP))
        if body.get("prepare_only"):
            if not (burp or kali_account):
                raise ValueError("Viewer preparation applies only to Kali capabilities.")
            entry["prepared_session_id"] = summary_sid
            return {"status": "VIEWER_PREPARING", "session_id": summary_sid}
    result = {"task_id": "task-program-" + uuid.uuid4().hex[:12], "session_id": summary_sid,
        "capability": "program.research_campaign", "task_plan": entry["task_plan"].to_dict(), "status": "RUNNING", "executable": "Controlled Kali Burp" if burp else "Controlled Kali Chromium" if kali_account else "Nova HTTP Observer over owned loopback" if entry.get("local_task_mode") == "model_guided_choice" else "Controlled browser",
        "args": ["observe.response"], "exit_code": 0, "stdout": "", "stderr": "", "duration_ms": 0,
        "presentation_pid": None, "completed_at": "", "started_at": utc_now_iso(), "interfaces": [], "target": target,
        "summary": "Kaynak onaylandı; yalnız bu projede bounded read-only Kali/Burp gözlemi çalışıyor." if burp else "Kaynak onaylandı; model önerileri mevcut doğrulama ve yürütme kapılarından geçerek yalnız loopback HTTP Observer ile uygulanır." if entry.get("local_task_mode") == "model_guided_choice" else "Kaynak onaylandı; yalnız bu projede bounded read-only browser araştırması çalışıyor.",
        "sources": list(candidate.source_documents), "tool": "burp" if burp else "browser"}
    store = ChatStore(service._conn)
    store.record_result(cid, body.get("message_id"), result)
    if account is not None:
        if not hasattr(worker, "_account_contracts"):
            worker._account_contracts = {}
        worker._account_contracts[summary_sid] = account
    try:
        service.start_research(StartResearch(session_id=summary_sid))
    except Exception as exc:
        from .research_report import finish_campaign
        from .worker import WorkerStatus
        finish_campaign(service._conn, service._settings, summary_sid,
            WorkerStatus(summary_sid, False, error_category=type(exc).__name__))
        return store.task_result(result["task_id"])
    return result
