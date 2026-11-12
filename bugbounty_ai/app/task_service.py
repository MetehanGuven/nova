"""Nova Task Service -- Application layer orchestration for natural language terminal tasks.

Separates task interpretation and visible terminal execution from the HTTP transport
layer (http_server.py), keeping http_server.py clean of execution engine dependencies,
direct SQLite queries, and hypervisor/VM orchestration.
"""
from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from pathlib import Path
from dataclasses import replace
from typing import Any

from ..budget.limits import BudgetScope, LimitSet
from ..budget.store import BudgetStore
from ..control.state_machine import SessionMachine
from ..control.states import SessionState
from ..core.actors import Actor, utc_now_iso
from ..persistence.audit import AuditLog
from ..research.executor import ExperimentExecutor, SimulatedResult
from ..research.experiment import Experiment, clearance_id_for
from ..research.runner import ExperimentRunner, RunOutcome
from ..research.session import ResearchSession
from ..scope.guard import ScopeGuard, Target
from ..scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from ..tools.task_interpreter import IntentInterpreter, ProposalStatus
from ..tools.terminal_task_runner import TerminalTaskRunner

logger = logging.getLogger(__name__)

# In-memory registry for proposal idempotency and replay protection
_PROPOSAL_REGISTRY: dict[str, dict[str, Any]] = {}
_PROPOSAL_LOCK = threading.Lock()


class TaskServiceError(Exception):
    """Base class for task service errors with correlation IDs."""
    def __init__(self, message: str, correlation_id: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.correlation_id = correlation_id or f"err-{uuid.uuid4().hex[:12]}"


class TaskValidationError(TaskServiceError):
    pass


class TaskApprovalRequiredError(TaskServiceError):
    pass


class TaskConflictError(TaskServiceError):
    pass


class TaskOperationalError(TaskServiceError):
    pass


class TaskUnknownSessionError(TaskServiceError):
    pass


class TaskWorkerBusyError(TaskServiceError):
    pass


class TaskGateFailureError(TaskServiceError):
    pass


class TaskExecutionError(TaskServiceError):
    pass


class TaskService:
    """Orchestrates natural language task interpretation and execution."""

    @staticmethod
    def interpret(task_text: str, session_id: str | None, service: Any, *, conversation_id=None, rules_client=None, local_target=None, local_tool="browser", local_auth_boundary="off", local_task_mode=None) -> dict[str, Any]:
        """Interpret a natural language task into a structured proposal without executing or starting sessions."""
        ai_brain = getattr(service, "_ai_brain", None)
        from ..tools.task_plan import plan_request, resolve_environment_reply
        resolved_text = task_text
        if conversation_id:
            row = service._conn.execute("SELECT proposal_json FROM chat_messages WHERE conversation_id=? AND role='nova' AND proposal_json IS NOT NULL ORDER BY position DESC,rowid DESC LIMIT 1", (conversation_id,)).fetchone()
            if row:
                import json
                resolved_text = resolve_environment_reply(task_text, json.loads(row[0]))
        task_plan = plan_request(resolved_text)
        kali_browser = task_plan.goal == "bounded_research" and task_plan.environment == "KALI" and task_plan.preferred_tool == "browser"
        production_burp = task_plan.goal == "bounded_research" and task_plan.environment == "KALI" and not local_target and not kali_browser
        owned_host_browser = (task_plan.goal == "bounded_research" and task_plan.environment == "MACOS"
                              and not local_target and not production_burp)
        if owned_host_browser and rules_client is None:
            from urllib.parse import urlsplit
            from .local_burp_campaign import local_source_client
            if urlsplit(task_plan.source_url).hostname == "127.0.0.1":
                try:
                    rules_client = local_source_client(task_plan.source_url)
                except ValueError:
                    pass  # The normal acquisition guard still rejects invalid URLs.
        if (production_burp or kali_browser) and rules_client is None:
            from urllib.parse import urlsplit
            from .local_burp_campaign import local_source_client
            if urlsplit(task_plan.source_url).hostname == "127.0.0.1":
                try:
                    rules_client = local_source_client(task_plan.source_url)
                except ValueError:
                    pass  # Default SSRF guard will refuse this source.
            if rules_client is None:
                from ..scope.rules_acquisition import RulesAcquisitionClient
                rules_client = RulesAcquisitionClient()
        interpreter = IntentInterpreter(ai_brain=ai_brain, rules_client=rules_client)
        proposal = replace(interpreter.interpret(resolved_text, context={"session_id": session_id}), task_text=task_text.strip(), task_plan=task_plan.to_dict())
        if owned_host_browser and proposal.candidate_policy is not None and proposal.target:
            from .local_burp_campaign import validate_local_target
            try:
                local_target = validate_local_target(proposal.target)
            except ValueError:
                pass  # Unapproved/non-loopback targets remain non-executable.
        if (production_burp or owned_host_browser or kali_browser) and proposal.candidate_policy is not None:
            # Review/approve this version in the proposal, before compilation.
            # A later campaign must never overwrite an older job's namespace or
            # resurrect a revoked policy version with identical source content.
            candidate = proposal.candidate_policy
            proposal = replace(proposal, candidate_policy=replace(candidate,
                policy_version=candidate.policy_version + "-" + proposal.proposal_id))
        if task_plan.goal == "bounded_research":
            task_plan = replace(task_plan, target=proposal.target or "UNRESOLVED")
            proposal = replace(proposal, task_plan=task_plan.to_dict())
        project_id = None
        if conversation_id:
            row = service._conn.execute("SELECT project_id FROM chat_conversations WHERE conversation_id=?", (conversation_id,)).fetchone()
            project_id = row[0] if row else None
        if proposal.capability == "report.read" and conversation_id:
            query = """SELECT t.result_json FROM chat_tasks t JOIN chat_conversations c ON c.conversation_id=t.conversation_id
                       WHERE t.capability='program.research_campaign' AND t.status!='RUNNING' AND """
            query += "c.project_id=?" if project_id else "c.conversation_id=?"
            row = service._conn.execute(query + " ORDER BY json_extract(t.result_json,'$.completed_at') DESC, t.rowid DESC LIMIT 1", (project_id or conversation_id,)).fetchone()
            if row:
                import json
                result = json.loads(row[0])
                proposal = replace(proposal, status=ProposalStatus.INFORMATION, clarification_prompt=None,
                    explanation="Mevcut projenin kaydedilmiş kanıtlı raporu. Yeni test yapılmadı.",
                    report_reference={k: result.get(k) for k in ("task_id", "session_id", "status", "completed_at", "report", "summary", "outcome_assessment")})
        if proposal.capability == "program.research_campaign" and proposal.status is ProposalStatus.PROPOSED:
            problem = None
            if not project_id:
                problem = "Bu program için soldan bir proje oluşturup bağlantıyı aynı proje sohbetinde gönderin."
            elif kali_browser:
                local_target, local_tool = proposal.target, "kali_browser"
            elif task_plan.environment == "KALI" and local_target and local_tool != "burp":
                problem = "Bu kayıtlı kabul hedefi Mac Browser ortamına ait. Kali isteğini Mac'te çalıştırmayacağım; kendi Kali loopback hedefinizin program belgesini paylaşın."
            elif production_burp:
                from .local_burp_campaign import validate_local_target
                try:
                    validate_local_target(proposal.target)
                    local_target, local_tool = proposal.target, "burp"
                except (ValueError, TypeError):
                    problem = "Kali ortamında size ait tek bir HTTP 127.0.0.1:port hedefini kaynakta açıkça tanımlayın; 8080 proxy'dir. Dış hedef/HTTPS yürütülmez."
            elif not local_target or proposal.target != local_target:
                problem = "Bu teslimde yalnız Nova'nın ayrı yerel fixture hedefi yürütülebilir; dış hedef testi için ayrı yetki gerekir."
            if not problem and project_id:
                row = service._conn.execute("SELECT program FROM chat_projects WHERE project_id=?", (project_id,)).fetchone()
                if row and row[0] and row[0] != proposal.candidate_policy.program:
                    problem = "Bu proje başka bir program politikasına bağlı. Yeni program için ayrı proje oluşturun."
            if problem:
                proposal = replace(proposal, status=ProposalStatus.CLARIFICATION_REQUIRED, clarification_prompt=problem)

        account_contract = None
        account_stage = None
        learning_receipt = None
        if proposal.capability == "program.research_campaign" and proposal.candidate_policy:
            account_rules = [r for r in proposal.candidate_policy.testing_rules if r.category == "account_boundary_contract"]
            if account_rules:
                from .account_registration import load_project_contract
                try:
                    account_contract = load_project_contract(service._conn, service._settings.control_dir, proposal.candidate_policy.source_url, project_id)
                    if account_contract is None or local_tool not in ("browser", "kali_browser"):
                        raise ValueError("Operator-owned account contract is required for this Browser plan")
                    if (account_contract.public.get("environment") == "KALI") != kali_browser:
                        raise ValueError("Account environment mismatch; no fallback")
                    account_contract.validate_source(proposal.candidate_policy)
                    from ..scope.request_constraints import source_limits
                    limits = source_limits(proposal.candidate_policy, partial=True)
                    if limits and ('GET' not in limits.get('methods',['GET']) or limits.get('max_requests',100) < 8):
                        raise ValueError("The existing eight-leg GET plan cannot satisfy these source limits")
                    proposal = replace(proposal, explanation="Plan: iki ayrı test hesabının kimliğini doğrula; sahibi olan hesabın tek özel nesnesini diğer hesap ve anonim kontrolle karşılaştır; diğer hesabı yeni, ayrı bir Browser profilinde tekrar doğrula. En çok 8 salt okunur GET; kaynak/onay/bütçe/STOP her istekte denetlenir. Kimlik bilgileri sohbete veya rapora yazılmaz. Onay, yalnız bu yerel hedefteki iki test hesabı ve kaynak hash'iyle bağlı nesne sahipliği sözleşmesi içindir.")
                except (ValueError, OSError):
                    proposal = replace(proposal, status=ProposalStatus.CLARIFICATION_REQUIRED,
                        clarification_prompt="Kaynak iki hesaplı araştırma istiyor. Bu profile ait özel account-boundary.json sözleşmesini, kaynak hash'ini ve üç açık URL'yi doğrulayın; kimlik bilgilerini sohbete yazmayın.")

        if kali_browser and account_contract is not None and account_contract.public.get("version") == 3:
            from .account_learning import latest_receipt
            learning_receipt = latest_receipt(service._conn, conversation_id, account_contract, proposal.candidate_policy.source_content_hash)
            account_stage = "research" if learning_receipt else "learning"
            proposal = replace(proposal, explanation=(
                "Öğrenme planı: iki hesabın kimliği ve sahibin seçilmiş nesnesi için 3 GET. Karşı hesapla nesne erişimi yapılmaz; bulgu üretilmez. Öğrenilen aday için yeni öneri ve ayrı araştırma onayı gerekir."
                if account_stage == "learning" else
                "Araştırma planı: önceki kaynak-bağlı kimlik/sahiplik kanıtına bağlı aday yeniden doğrulanır; ayrı onayla mevcut 8 GET karşılaştırması yapılır. Nesne/kimlik değişirse durur. Öğrenme onayı bu aşamayı kapsamaz."))

        if kali_browser:
            if account_contract is None:
                proposal = replace(proposal, status=ProposalStatus.CLARIFICATION_REQUIRED,
                    clarification_prompt="Kali Browser için kaynağa bağlı v2/KALI iki hesap sözleşmesi gerekir; Mac/Burp fallback yok.")
            else:
                proposal = replace(proposal, explanation=proposal.explanation + " Kaynaklı trafik kotası aynı kaynak veya onaylanmış hedef origin'indeki kampanya, proje ve hesaplar arasında ortak sayılır; yeni sohbet/session kotayı yenilemez. Önceki daha dar sınır otomatik yükseltilmez.")
                task_plan = replace(task_plan, viewing_mode="HEADLESS_RESEARCH_V1")
                proposal = replace(proposal, task_plan=task_plan.to_dict(), executable="Controlled Kali Chromium / account comparison",
                    execution_medium="KALI · Görüntüsüz araştırma; canlı Viewer yok, arka plan Chromium istekleri")

        with _PROPOSAL_LOCK:
            if local_task_mode is not None:
                from urllib.parse import urlsplit
                local_host = urlsplit(str(local_target or "")).hostname
                if (local_task_mode != "model_guided_choice" or local_tool != "browser"
                        or local_auth_boundary != "off" or local_host != "127.0.0.1"
                        or not rules_client or proposal.capability != "program.research_campaign"):
                    raise TaskValidationError("Unsupported or unowned model-guided local fixture mode")
                proposal = replace(proposal, explanation=(
                    "Plan: yalnız gözlenen loopback sayfasındaki gerçek bağlantıyı değerlendiren, "
                    "GET-only yerel araştırma. İlk sayfa gözlenmeden araştırma modeline danışılmaz. "
                    "Model eylemi yetkilendirmez; öneri mevcut scope, bütçe, onay ve execution kapılarından geçer."))
            if local_auth_boundary != "off" and proposal.capability == "program.research_campaign" and local_target:
                if local_tool != "browser" or local_auth_boundary not in ("vulnerable", "fixed"):
                    raise TaskValidationError("Unsupported local auth-boundary fixture")
                proposal = replace(proposal,
                    explanation="Plan: kaynakta özel olduğu belirtilen yerel kaynağı anonim ve salt okunur GET ile gözlemle; ayrı bir yeni gated GET ile tekrarla; yanıtı beklenen 403 sınırı ve kaynakta belirtilen açık kontrolle karşılaştır. Yalnız sahip olunan yerel fixture için özel veri oracle'ı eşleşirse etki kanıtı değerlendirilecek. Her gönderim kapsam/bütçe/STOP kontrolünden geçer.")
            if local_tool == "burp" and proposal.capability == "program.research_campaign" and local_target:
                task_plan = replace(task_plan, environment="KALI")
                proposal = replace(proposal, executable="Controlled Kali Burp / read-only observation",
                    execution_medium="Kali loopback target → existing Burp HTTP proxy; authenticated host send authority",
                    explanation="Plan: kaynak ve proje onayı → tek bounded Kali/Burp HTTP gözlemi → kanıtlı yerel rapor. Burp proxy isteği arka planda gönderilir; Burp arayüzünde fare/tıklama kullanılmaz. Redirect ve retry yok; 2xx tek başına bulgu değildir.",
                    task_plan=task_plan.to_dict())
                if production_burp:
                    proposal = replace(proposal, explanation=proposal.explanation + " Onaylayarak kaynağın size ait yerel program belgesi olduğunu ve hedefin Kali içindeki kendi uygulamanız olduğunu doğrularsınız. Nova hedefi başlatmaz veya yönetmez.")
            _PROPOSAL_REGISTRY[proposal.proposal_id] = {
                "proposal_view": proposal.to_dict(),
                "account_contract": account_contract,
                "account_stage": account_stage,
                "learning_receipt": learning_receipt,
                "production_burp": production_burp,
                "local_tool": local_tool,
                "local_auth_boundary": local_auth_boundary,
                "local_task_mode": local_task_mode,
                "state": "INTERPRETED",
                "conversation_id": conversation_id,
                "project_id": project_id,
                "store_path": service._settings.db_path,
                "rules_client": rules_client,
                "local_target": local_target,
                "task_text": task_text.strip(),
                "capability": proposal.capability,
                "target": proposal.target,
                "executable": proposal.executable,
                "args": list(proposal.args),
                "status": proposal.status.value,
                "created_at": utc_now_iso(),
                "created_at_ts": time.time(),
                "expires_at_ts": time.time() + 900.0,
                "candidate_policy": getattr(proposal, "candidate_policy", None),
                "task_plan": task_plan,
                "command_executed": False,
            }

        try:
            audit = AuditLog(service._conn)
            audit.record(
                Actor.HUMAN,
                "task.interpreted",
                session_id,
                {
                    "status": proposal.status.value,
                    "capability": proposal.capability,
                    "task_text": task_text,
                    "provider": proposal.provider.value,
                    "proposal_id": proposal.proposal_id,
                },
            )
        except Exception:
            pass

        view = proposal.to_dict()
        if kali_browser and account_contract is not None:
            from .account_registration import safe_status
            view["account_setup"] = safe_status(account_contract)
            view["account_stage"] = account_stage
            if learning_receipt:
                view["learning_context"] = {"target":learning_receipt["target"], "source_revision":learning_receipt["source_revision"], "evidence_count":len(learning_receipt["artifacts"])}
        if kali_browser and conversation_id and proposal.candidate_policy:
            import json
            rows = service._conn.execute("SELECT task_id,result_json FROM chat_tasks WHERE conversation_id=? AND status='COMPLETED' ORDER BY rowid DESC", (conversation_id,)).fetchall()
            for row in rows:
                discovery = json.loads(row[1]).get('discovery') or {}
                if discovery.get('source_revision') == proposal.candidate_policy.source_content_hash:
                    view['discovery_context'] = {'task_id':row[0],'candidates':discovery['candidates']}
                    break
        with _PROPOSAL_LOCK:
            _PROPOSAL_REGISTRY[proposal.proposal_id]['proposal_view'] = view
        return view

    @staticmethod
    def operator_scope(body: dict[str, Any], service: Any) -> dict[str, Any]:
        """Amend a pending proposal's candidate scope with OPERATOR-entered assets.

        The operator completes missing scope in the same conversation. Entries are
        reconciled against the source's OWN structured assets (never raw text):
        an entry is promoted to EXPLICIT only if an official source document
        already yielded the same asset in-scope; a source-excluded value rejects
        the claim; everything else stays an OPERATOR_DRAFT (visible, not authority).
        The compiler maps only EXPLICIT in-scope assets, so drafts authorize
        nothing. Amending changes the policy hash, so any prior approval lapses.
        This method runs NO network and sends NO target request.
        """
        from dataclasses import replace as _replace
        from ..scope.operator_draft import (
            classify_for_card, operator_draft_asset, reconcile_against_index,
            source_asset_index)
        from ..scope.rules_extractor import ConflictAnalyzer
        from ..scope.rules_model import CandidateStatus

        proposal_id = body.get("proposal_id")
        with _PROPOSAL_LOCK:
            entry = _PROPOSAL_REGISTRY.get(proposal_id)
            if entry is None:
                raise TaskValidationError("Unknown or expired proposal.")
            if (entry.get("store_path") != service._settings.db_path
                    or entry.get("conversation_id") != body.get("conversation_id")):
                raise TaskValidationError("Proposal store or conversation binding mismatch.")
            if (entry.get("state") != "INTERPRETED" or entry.get("command_executed")
                    or time.time() > entry.get("expires_at_ts", 0)):
                raise TaskValidationError("Proposal is no longer pending; request a new review.")
            candidate = entry.get("candidate_policy")
            if candidate is None:
                raise TaskValidationError("This proposal has no program policy to amend.")

        if isinstance(body.get("review"), dict) and body["review"].get("phase") == "register_accounts":
            from .account_registration import register
            value = body["review"]
            if set(value) != {"phase", "private_file"} or entry.get("local_tool") != "kali_browser":
                raise TaskValidationError("Unsupported account registration request")
            with _PROPOSAL_LOCK:
                if entry.get("state") != "INTERPRETED":
                    raise TaskValidationError("Proposal is no longer pending")
                project = service._conn.execute("SELECT project_id FROM chat_conversations WHERE conversation_id=?", (entry["conversation_id"],)).fetchone()
                if not project or project[0] != entry.get("project_id"):
                    raise TaskValidationError("Project binding changed; review the source again")
                try:
                    register(service._conn, service._settings.control_dir, entry.get("project_id"), candidate, value["private_file"])
                except (ValueError, OSError):
                    raise TaskValidationError("Account import failed: use an owned 0600 v2/KALI file bound to this source; never paste credentials") from None
                for pending in _PROPOSAL_REGISTRY.values():
                    if (pending.get("store_path") == service._settings.db_path and
                            pending.get("project_id") == entry.get("project_id") and pending.get("state") == "INTERPRETED"):
                        pending["state"] = "SUPERSEDED"
            view = TaskService.interpret(entry["task_text"], None, service,
                conversation_id=entry["conversation_id"], rules_client=entry["rules_client"])
            return {"proposal_id":view["proposal_id"], "proposal":view,
                "policy_hash":view.get("candidate_policy", {}).get("policy_hash"),
                "scope_card":{"auto_verified":[],"operator_draft":[],"ambiguous":[],"excluded":[]},
                "ambiguities":[],"conflicts":[],"lifecycle_state":"AWAITING_HUMAN_APPROVAL"}

        if body.get("review") is not None:
            from .operator_review import review
            with _PROPOSAL_LOCK:
                if entry.get("state") != "INTERPRETED":
                    raise TaskValidationError("Proposal is no longer pending")
                try:
                    new_id, updated, view = review(entry, body["review"], service._conn)
                except ValueError as exc:
                    raise TaskValidationError(str(exc)) from None
                entry["state"] = "SUPERSEDED"
                _PROPOSAL_REGISTRY[new_id] = updated
            return {"proposal_id":new_id,"proposal":view,"policy_hash":updated["candidate_policy"].policy_hash,
                "scope_card":{"auto_verified":[],"operator_draft":[],"ambiguous":[],"excluded":[]},
                "ambiguities":[],"conflicts":[],"lifecycle_state":"AWAITING_HUMAN_APPROVAL"}

        operator_id = str(body.get("operator_id") or "operator")
        drafts = []
        for e in (body.get("entries") or []):
            raw = str((e or {}).get("value") or "").strip()
            if not raw:
                continue
            drafts.append(operator_draft_asset(
                raw, in_scope=bool(e.get("in_scope", True)),
                operator_id=operator_id, note=str(e.get("note") or "")))

        source_index = source_asset_index(candidate.candidate_assets)
        if any(d.in_scope and (match := source_index.get(d.normalized_value)) is not None
               and match.status is CandidateStatus.EXPLICIT and not match.in_scope
               for d in drafts):
            with _PROPOSAL_LOCK:
                if _PROPOSAL_REGISTRY.get(proposal_id) is entry and entry.get("state") == "INTERPRETED":
                    entry["state"] = "REJECTED"
                    entry["status"] = "CLARIFICATION_REQUIRED"
            raise TaskValidationError("The official source excludes this asset. Request a new proposal after correcting the scope claim.")
        reconciled = reconcile_against_index(drafts, source_index)
        seen = {(a.normalized_value, a.in_scope) for a in candidate.candidate_assets}
        merged = list(candidate.candidate_assets)
        for a in reconciled:
            key = (a.normalized_value, a.in_scope)
            if not a.normalized_value or key in seen:
                continue
            seen.add(key)
            merged.append(a)

        amended = ConflictAnalyzer.analyze(_replace(
            candidate, candidate_assets=tuple(merged),
            parser_version=candidate.parser_version + "+operator"))
        with _PROPOSAL_LOCK:
            # Recheck after preparation so execution cannot race this amendment.
            if (_PROPOSAL_REGISTRY.get(proposal_id) is not entry
                    or entry.get("state") != "INTERPRETED" or entry.get("command_executed")
                    or entry.get("candidate_policy") is not candidate):
                raise TaskValidationError("Proposal changed during scope review.")
            entry["candidate_policy"] = amended

        try:
            AuditLog(service._conn).record(
                Actor.HUMAN, "task.operator_scope", entry.get("session_id"),
                {"proposal_id": proposal_id, "entries": len(drafts),
                 "policy_hash": amended.policy_hash,
                 "lifecycle_state": amended.lifecycle_state.value})
        except Exception:
            pass

        return {
            "proposal_id": proposal_id,
            "policy_hash": amended.policy_hash,
            "lifecycle_state": amended.lifecycle_state.value,
            "scope_card": classify_for_card(amended.candidate_assets),
            "ambiguities": list(amended.ambiguities),
            "conflicts": list(amended.conflicts),
        }

    @staticmethod
    def execute(body: dict[str, Any], service: Any, runner: TerminalTaskRunner | None = None) -> dict[str, Any]:
        """Execute an approved proposal through Gates 0-6 in Kali Linux."""
        task_text = body.get("task_text", "")
        session_id = body.get("session_id")
        capability = body.get("capability", "system.network_summary")
        approval_granted = body.get("approval_granted") is True
        prepare_only = body.get("prepare_only") is True
        if prepare_only and capability not in ("system.network_summary", "program.research_campaign"):
            raise TaskValidationError("This capability does not support viewer preparation.")
        keep_visible = int(body.get("keep_visible", 120))
        proposal_id = body.get("proposal_id") or ""

        if capability not in ("system.network_summary", "program.research_campaign"):
            raise TaskValidationError(
                f"Capability {capability!r} is not supported.",
                correlation_id=f"err-{uuid.uuid4().hex[:12]}",
            )

        # 1. Unapproved session-less requests fail closed with ZERO sessions created (Condition 2 & 6)
        if not approval_granted:
            raise TaskApprovalRequiredError(
                "Gate 3 approval is required: approval_granted must be true to execute.",
                correlation_id=f"err-{uuid.uuid4().hex[:12]}",
            )

        # 2. Server Proposal Verification, Idempotency & Replay Protection
        now_ts = time.time()
        is_verified_server_proposal = False
        candidate_policy = None

        if not proposal_id:
            proposal_id = f"prop-exec-{uuid.uuid4().hex[:12]}"

        with _PROPOSAL_LOCK:
            prop_entry = _PROPOSAL_REGISTRY.get(proposal_id)
            if prop_entry and prop_entry.get("state") == "SUPERSEDED":
                raise TaskValidationError("Proposal superseded; review and explicitly approve the new plan")
            if prop_entry:
                if prop_entry.get("store_path") and prop_entry["store_path"] != service._settings.db_path:
                    raise TaskValidationError("Proposal belongs to a different Nova store.")
                if prop_entry.get("conversation_id") != body.get("conversation_id"):
                    raise TaskValidationError("Proposal conversation binding mismatch.")
                if prop_entry.get("command_executed") or prop_entry.get("state") == "COMPLETED":
                    raise TaskConflictError(
                        f"Proposal {proposal_id!r} has already been executed and cannot be re-executed.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )
                if prop_entry.get("state") == "EXECUTING":
                    raise TaskConflictError(
                        f"Proposal {proposal_id!r} is currently executing.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )
                if prop_entry.get("state") != "INTERPRETED":
                    raise TaskValidationError("Proposal is no longer pending; request a new review.")
                # Check expiration (15-minute TTL)
                if prop_entry.get("expires_at_ts") and now_ts > prop_entry["expires_at_ts"]:
                    raise TaskValidationError(
                        f"Proposal {proposal_id!r} has expired. Please re-interpret the task.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )
                # Execute exactly the proposed action and objective. An unsupported
                # interpretation must never become an approved executable task.
                if prop_entry.get("status") != "PROPOSED":
                    raise TaskValidationError(
                        f"Proposal {proposal_id!r} is not executable.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )
                if prop_entry.get("task_text") != str(task_text).strip():
                    raise TaskValidationError(
                        f"Proposal {proposal_id!r} task text mismatch. Please re-interpret the task.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )
                if prop_entry.get("capability") != capability:
                    raise TaskValidationError(
                        f"Proposal {proposal_id!r} capability mismatch: expected {prop_entry['capability']}, got {capability}.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )
                if prop_entry.get("local_tool") == "kali_browser":
                    plan = prop_entry.get("task_plan")
                    if (not plan or plan.viewing_mode != "HEADLESS_RESEARCH_V1"
                            or body.get("viewing_mode") != plan.viewing_mode or prepare_only):
                        raise TaskValidationError("Viewing contract changed or missing; review and approve a new headless Kali proposal.")
                prepared_sid = prop_entry.get("prepared_session_id")
                if prepared_sid and session_id != prepared_sid:
                    raise TaskValidationError("Prepared viewer session binding mismatch.")
                if prepare_only and prepared_sid:
                    raise TaskConflictError("Viewer session is already prepared; request a new proposal.")
                candidate_policy = prop_entry.get("candidate_policy")
                is_verified_server_proposal = True
                prop_entry["state"] = "EXECUTING"
                prop_entry["started_at"] = utc_now_iso()
                prop_entry["session_id"] = session_id
            else:
                # Preserve operational error precedence, but this entry grants
                # no authority and is refused before an experiment can run.
                _PROPOSAL_REGISTRY[proposal_id] = {"state": "EXECUTING", "command_executed": False, "is_fake": True}

        # Common to every capability, including campaign launches. A restored
        # historical proposal never recreates the in-memory execution registry.
        control_dir = Path(service._settings.control_dir)
        if any((control_dir / name).exists() for name in ("EMERGENCY_GLOBAL", "EMERGENCY", "EMERGENCY_ALL")):
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskOperationalError("Execution blocked: out-of-band kill switch is engaged in control directory.")

        # Branch for program.research_campaign
        if capability == "program.research_campaign":
            if not is_verified_server_proposal:
                raise TaskValidationError("A current server-generated task proposal is required. Please re-interpret the task.")
            if prepare_only and prop_entry.get("local_tool") not in ("burp", "kali_browser"):
                raise TaskValidationError("Only Kali campaigns support viewer preparation.")
            from .program_task import execute_local_campaign
            try:
                result = execute_local_campaign(prop_entry, body, service)
            except Exception as exc:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                if isinstance(exc, ValueError):
                    raise TaskValidationError(str(exc)) from exc
                raise TaskExecutionError(type(exc).__name__ + ": local research could not start.") from exc
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "INTERPRETED" if prepare_only else "COMPLETED"
                _PROPOSAL_REGISTRY[proposal_id]["command_executed"] = not prepare_only
            return result

        # 3. Operational State & Session Resolution (Condition 3 & Section 4)
        control_dir = Path(service._settings.control_dir)
        global_kill = (
            (control_dir / "EMERGENCY_GLOBAL").exists()
            or (control_dir / "EMERGENCY").exists()
            or (control_dir / "EMERGENCY_ALL").exists()
        )
        if control_dir.is_dir() and global_kill:
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskOperationalError(
                "Execution blocked: out-of-band kill switch is engaged in control directory.",
                correlation_id=f"err-{uuid.uuid4().hex[:12]}",
            )

        auto_provisioned = False
        new_session_requested = bool(body.get("new_session", False))
        if not session_id:
            recent_sessions = service._conn.execute(
                "SELECT session_id, state, program FROM sessions ORDER BY created_at DESC LIMIT 5"
            ).fetchall()

            if recent_sessions and not prepare_only:
                latest = recent_sessions[0]
                latest_sid = latest["session_id"]
                latest_state = latest["state"]

                if latest_state == "RUNNING" and latest["program"] == "kali:system":
                    if not (control_dir / f"EMERGENCY_{latest_sid}").exists():
                        session_id = latest_sid

                elif latest_state == "PAUSED":
                    with _PROPOSAL_LOCK:
                        _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                    raise TaskOperationalError(
                        f"Execution blocked: Existing session {latest_sid} is PAUSED. "
                        "Resume or select an active session before executing new tasks, or explicitly start a new session.",
                        correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                    )

                elif latest_state in ("EMERGENCY_STOPPED", "STOPPED"):
                    # Only a genuine, server-generated proposal with explicit operator approval can provision a clean new session.
                    # Unverified, fake, or direct sessionless calls are blocked.
                    if not is_verified_server_proposal or not approval_granted:
                        with _PROPOSAL_LOCK:
                            _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                        raise TaskOperationalError(
                            f"Execution blocked: Existing session {latest_sid} is {latest_state}. "
                            "Terminal sessions cannot be restarted. Approve a task proposal or explicitly start a new session to proceed.",
                            correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                        )
                    # When verified and operator-approved, the dead session stays untouched in DB.
                    # A clean new session is auto-provisioned below.
                    session_id = None

            if not is_verified_server_proposal:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskValidationError(
                    "A server-generated task proposal is required for a session-less execution.",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )

            worker = getattr(service, "_worker", None)
            if worker is not None and worker.is_running():
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskWorkerBusyError(
                    "Another research session is currently running. Nova runs one at a time.",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )

            if not session_id:
                # Fresh start: auto-provision dedicated Kali system session
                sid = f"s-kali-{uuid.uuid4().hex[:10]}"
                kali_policy = ProgramPolicy(
                    program="kali:system",
                    policy_version="kali-sys-1",
                    scope_version="kali-sys-1",
                    authorization_source="authorized:kali-system",
                    allowed_actions=frozenset({"system.network_summary"}),
                    rules=(
                        ScopeRule(ScopeRuleKind.DOMAIN, "kali-guest", True),
                        ScopeRule(ScopeRuleKind.IP, "172.16.204.134", True),
                    ),
                )
                kali_auth = kali_policy.authorization()

                machine = SessionMachine.create(
                    service._conn,
                    service._settings,
                    sid,
                    program=kali_auth.program,
                    policy_version=kali_auth.policy_version,
                )
                rs = ResearchSession.create(
                    service._conn,
                    machine,
                    kali_auth,
                    objective=task_text or "Kali network summary",
                    target="system://kali-guest/network_summary",
                )
                if service._settings.db_path != ":memory:":
                    BudgetStore(service._settings.db_path).set_limit(
                        BudgetScope.SESSION, sid, LimitSet(call_limit=50)
                    )
                machine.start(actor=Actor.HUMAN)
                session_id = sid
                policy = kali_policy
                auth = kali_auth
                auto_provisioned = True

        if not auto_provisioned:
            try:
                rs = service._research_session(session_id)
            except Exception as exc:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskUnknownSessionError(
                    f"Unknown session {session_id!r}: {exc}",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )

            if rs.machine.state is SessionState.EMERGENCY_STOPPED:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskOperationalError(
                    f"Execution blocked: session {session_id} is EMERGENCY_STOPPED.",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )
            if rs.machine.kill_switch_engaged():
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskOperationalError(
                    "Execution blocked: out-of-band kill switch is engaged.",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )
            if rs.machine.state is SessionState.PAUSED:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskOperationalError(
                    f"Execution blocked: session {session_id} is PAUSED.",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )
            if rs.machine.state is SessionState.STOPPED:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskOperationalError(
                    f"Execution blocked: session {session_id} is STOPPED.",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )
            if rs.machine.state is not SessionState.RUNNING:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskOperationalError(
                    f"Execution blocked: session {session_id} state is {rs.machine.state.value} (must be RUNNING).",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )

            s_row = service._conn.execute(
                "SELECT program, policy_version FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            prog = s_row["program"] if s_row else None
            pver = (s_row["policy_version"] if s_row else None) or "desktop-1"

            if prog == "kali:system":
                policy = ProgramPolicy(
                    program="kali:system",
                    policy_version=pver,
                    scope_version="kali-sys-1",
                    authorization_source="authorized:kali-system",
                    allowed_actions=frozenset({"system.network_summary"}),
                    rules=(
                        ScopeRule(ScopeRuleKind.DOMAIN, "kali-guest", True),
                        ScopeRule(ScopeRuleKind.IP, "172.16.204.134", True),
                    ),
                )
            elif service._policy is not None:
                policy = service._policy
            else:
                policy = ProgramPolicy(
                    program=prog or "lab:local",
                    policy_version=pver,
                    scope_version="desktop-1",
                    authorization_source=prog or "lab:local",
                    rules=(ScopeRule(ScopeRuleKind.IP, "127.0.0.1", True),),
                )
            auth = policy.authorization()

        if not is_verified_server_proposal:
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskValidationError("A current server-generated task proposal is required. Please re-interpret the task.")

        if prepare_only:
            with _PROPOSAL_LOCK:
                entry = _PROPOSAL_REGISTRY[proposal_id]
                entry["prepared_session_id"] = session_id
                entry["state"] = "INTERPRETED"
            # Provision context only: no experiment, approval/clearance, job or executor.
            return {"status": "VIEWER_PREPARING", "session_id": session_id}

        from .viewer_visibility import required_and_inactive
        if required_and_inactive(service._settings.db_path, session_id):
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskOperationalError("Kali Viewer is closed or has no recent visible frame; task was not dispatched.")

        policy_hash = auth.policy_hash or f"pol-{uuid.uuid4().hex[:16]}"

        # 4. Create persistent Experiment
        experiment_id = f"exp-task-{uuid.uuid4().hex[:12]}"
        idempotency_key = f"idem-{experiment_id}"

        experiment = Experiment(
            experiment_id=experiment_id,
            session_id=session_id,
            hypothesis_id=None,
            target_ref="kali-guest",
            action_type="system.network_summary",
            idempotency_key=idempotency_key,
            parameters={"capability": capability, "task_text": task_text, "keep_visible": keep_visible},
            planned_by="operator",
            scope_ref=None,
            authorization_source=auth.authorization_source,
            scope_version=auth.scope_version,
            policy_version=auth.policy_version,
            requires_approval=True,
            policy_hash=policy_hash,
        )

        rs.experiments().create(experiment)

        # 5. Handle Gate 3 approval persistence
        gate = rs.approval_gate()
        approval_rec = gate.request(experiment_id, reason=task_text)

        if not approval_granted:
            try:
                AuditLog(service._conn).record(
                    Actor.HUMAN,
                    "task.rejected",
                    session_id,
                    {"experiment_id": experiment_id, "reason": "Gate 3 approval not granted"},
                )
            except Exception:
                pass
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskApprovalRequiredError(
                "Gate 3 approval is required: approval_granted must be true to execute.",
                correlation_id=f"err-{uuid.uuid4().hex[:12]}",
            )

        gate.grant(experiment_id, actor=Actor.HUMAN)

        try:
            AuditLog(service._conn).record(
                Actor.HUMAN,
                "task.approved",
                session_id,
                {"experiment_id": experiment_id, "capability": capability, "task_text": task_text, "proposal_id": proposal_id},
            )
        except Exception:
            pass

        # 6. Define in-guest terminal executor wired to remote_execution_jobs
        task_runner = runner or TerminalTaskRunner()
        captured_result: dict[str, Any] = {}
        captured_job_id = f"job-{uuid.uuid4().hex[:12]}"

        class KaliTerminalExperimentExecutor(ExperimentExecutor):
            def execute(self, exp: Experiment) -> SimulatedResult:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["command_executed"] = True
                now = utc_now_iso()
                service._conn.execute(
                    """INSERT INTO remote_execution_jobs
                       (job_id, session_id, experiment_id, tool_id, guest_identity,
                        guest_boot_id, pid, process_group_id, process_start_time,
                        command_contract_id, policy_hash, state, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?, ?, ?)""",
                    (captured_job_id, session_id, exp.experiment_id, "kali-terminal:1.0",
                     "metehan", "system.network_summary", policy_hash, "RUNNING", now, now),
                )
                service._conn.commit()
                AuditLog(service._conn).record(Actor.SYSTEM, "terminal.dispatch_preparing", session_id,
                    {"job_id": captured_job_id, "experiment_id": exp.experiment_id})

                def check_terminal_dispatch() -> None:
                    from .viewer_visibility import required_and_inactive
                    if required_and_inactive(service._settings.db_path, session_id):
                        raise RuntimeError("Viewer is no longer displaying a recent Kali frame.")
                    current = SessionMachine.load(service._conn, service._settings, session_id)
                    if current.state is not SessionState.RUNNING or current.kill_switch_engaged():
                        raise RuntimeError("Session stopped before terminal dispatch.")

                kwargs = {"session_id": session_id, "task_id": exp.experiment_id,
                          "keep_visible_seconds": keep_visible}
                if isinstance(task_runner, TerminalTaskRunner):
                    kwargs["pre_dispatch_check"] = check_terminal_dispatch
                try:
                    res = task_runner.execute_network_summary(**kwargs)
                except Exception as exc:
                    service._conn.execute("UPDATE remote_execution_jobs SET state='FAILED',updated_at=? WHERE job_id=? AND state='RUNNING'",
                        (utc_now_iso(), captured_job_id))
                    service._conn.commit()
                    AuditLog(service._conn).record(Actor.SYSTEM, "terminal.dispatch_failed", session_id,
                        {"job_id": captured_job_id, "experiment_id": exp.experiment_id,
                         "reason": ("viewer_unavailable" if "Viewer is no longer" in str(exc) else
                                    "session_stopped" if "Session stopped before" in str(exc) else
                                    "launch_failed" if "Failed to spawn qterminal" in str(exc) else
                                    "dispatch_error"), "error_type": type(exc).__name__})
                    raise
                AuditLog(service._conn).record(Actor.SYSTEM, "terminal.result_collected", session_id,
                    {"job_id": captured_job_id, "experiment_id": exp.experiment_id, "status": res.status})
                from ..tools.terminal_task_runner import parse_ip_brief_output
                res = replace(res, interfaces=parse_ip_brief_output(res.stdout))
                from ..tools.task_plan import assess_network_result
                assessment = assess_network_result(prop_entry["task_plan"], res)
                captured_result["assessment"] = assessment
                if assessment["status"] != "SATISFIED":
                    res = replace(res, status="FAILED", summary="Komut sonucu kullanıcı amacını doğrulamıyor; görev tamamlanmış sayılmadı.")
                captured_result["result"] = res

                job_state = "COMPLETED" if res.status == "COMPLETED" else "FAILED"
                now_comp = utc_now_iso()
                service._conn.execute(
                    """UPDATE remote_execution_jobs
                       SET pid=?, guest_boot_id=?, process_start_time=?,
                           state=?, updated_at=?, completed_at=?, version=version+1
                       WHERE job_id=?""",
                    (res.presentation_pid, res.guest_boot_id, res.process_start_time,
                     job_state, now_comp, now_comp, captured_job_id),
                )
                service._conn.commit()

                return SimulatedResult(
                    experiment_id=exp.experiment_id,
                    observation_key=f"obs-{exp.experiment_id}",
                    outcome=res.status,
                    detail=res.summary,
                )

        custom_executor = KaliTerminalExperimentExecutor()

        # 7. Instantiate ExperimentRunner and execute through Gates 0-6
        governor = getattr(getattr(service, "_worker", None), "_resource_governor", None)
        if governor is None:
            from ..resource.governor import ResourceGovernor
            from ..resource.metrics import FakeMetricProvider, HostSnapshot
            governor = ResourceGovernor(FakeMetricProvider(HostSnapshot()))

        exp_runner = ExperimentRunner(
            conn=service._conn,
            session_id=session_id,
            machine=rs.machine,
            scope_guard=ScopeGuard(),
            approval_gate=gate,
            budget_store=BudgetStore(service._settings.db_path),
            resource_governor=governor,
            executor=custom_executor,
            experiment_store=rs.experiments(),
            observation_store=rs.observations(),
        )

        # Condition 1: Explicit target bound to kali-guest (no http://127.0.0.1/ shortcut)
        target = Target(
            scheme="system",
            host="kali-guest",
            port=None,
            path="/system/network_summary",
            ip="172.16.204.134",
        )
        scopes = [(BudgetScope.SESSION, session_id)]

        run_result = exp_runner.run(
            experiment,
            target=target,
            policy=policy,
            scopes=scopes,
            current_auth=auth,
        )

        # Gate 3 approval consumption: atomically mark approval as CONSUMED
        gate.consume_approval(experiment_id)

        if run_result.outcome is not RunOutcome.EXECUTED:
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskGateFailureError(
                f"Experiment failed at gate {run_result.gate_failed!r}: {list(run_result.reasons)}",
                correlation_id=f"err-{uuid.uuid4().hex[:12]}",
            )

        task_res = captured_result.get("result")
        if task_res is None:
            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
            raise TaskExecutionError(
                "Task executor failed to capture terminal result.",
                correlation_id=f"err-{uuid.uuid4().hex[:12]}",
            )

        # Mark proposal COMPLETED in registry
        with _PROPOSAL_LOCK:
            _PROPOSAL_REGISTRY[proposal_id]["state"] = "COMPLETED"
            _PROPOSAL_REGISTRY[proposal_id]["completed_at"] = utc_now_iso()

        # Correlated response block
        resp = task_res.to_dict()
        resp["task_plan"] = prop_entry["task_plan"].to_dict()
        resp["outcome_assessment"] = captured_result["assessment"]
        resp["experiment_id"] = experiment_id
        resp["approval_id"] = approval_rec.approval_id
        resp["clearance_id"] = clearance_id_for(session_id, experiment_id, idempotency_key, policy_hash)
        resp["job_id"] = captured_job_id
        resp["observation_id"] = run_result.observation_id
        resp["session_id"] = session_id
        resp["proposal_id"] = proposal_id

        return resp
