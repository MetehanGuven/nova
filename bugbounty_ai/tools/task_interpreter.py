"""Nova Natural-Language Intent Interpreter (Step 36).

Interprets operator natural-language instructions in Turkish and English,
maps them strictly to pre-allowlisted, code-defined capabilities, evaluates
authorization requirements, and prepares structured execution proposals.

Truthful AI Integration:
- Detects whether local Ollama is available and configured.
- If unconfigured or offline, falls back gracefully to a deterministic rule engine
  labeled truthfully as DETERMINISTIC_FALLBACK with actionable operator guidance.
- Natural-language input is treated strictly as DATA -- never passed to a shell.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import uuid
from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from typing import Any

from ..core.actors import utc_now_iso

logger = logging.getLogger(__name__)


class ProposalStatus(str, Enum):
    PROPOSED = "PROPOSED"
    CLARIFICATION_REQUIRED = "CLARIFICATION_REQUIRED"
    DISALLOWED = "DISALLOWED"
    UNSUPPORTED = "UNSUPPORTED"
    INFORMATION = "INFORMATION"


class AIProviderKind(str, Enum):
    OLLAMA_LOCAL = "OLLAMA_LOCAL"
    DETERMINISTIC_FALLBACK = "DETERMINISTIC_FALLBACK"


@dataclass(frozen=True)
class TaskProposal:
    """Structured proposal representing an interpreted natural-language task."""
    status: ProposalStatus
    provider: AIProviderKind
    provider_status: str
    provider_note: str
    task_text: str
    capability: str | None = None
    target: str | None = None
    executable: str | None = None
    args: list[str] = field(default_factory=list)
    execution_medium: str | None = None
    risk: str = "HIGH"
    requires_approval: bool = True
    explanation: str = ""
    clarification_prompt: str | None = None
    proposal_id: str = field(default_factory=lambda: f"prop-{uuid.uuid4().hex[:12]}")
    session_draft: str | None = None
    candidate_policy: Any = None
    source_acquisition: dict[str, Any] | None = None
    task_plan: dict[str, Any] | None = None
    report_reference: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "proposal_id": self.proposal_id,
            "status": self.status.value,
            "provider": self.provider.value,
            "provider_status": self.provider_status,
            "provider_note": self.provider_note,
            "task_text": self.task_text,
            "capability": self.capability,
            "target": self.target,
            "executable": self.executable,
            "args": list(self.args),
            "execution_medium": self.execution_medium,
            "risk": self.risk,
            "requires_approval": self.requires_approval,
            "explanation": self.explanation,
            "clarification_prompt": self.clarification_prompt,
            "session_draft": self.session_draft,
        }
        if self.task_plan is not None:
            d["task_plan"] = self.task_plan
        if self.report_reference is not None:
            d["report_reference"] = self.report_reference
        if self.source_acquisition is not None:
            d["source_acquisition"] = self.source_acquisition
        if self.candidate_policy is not None and hasattr(self.candidate_policy, "policy_hash"):
            c_assets = getattr(self.candidate_policy, "candidate_assets", ())
            d["candidate_policy"] = {
                **self.candidate_policy.to_dict(),
                "policy_hash": self.candidate_policy.policy_hash,
                "in_scope": [getattr(a, "raw_text", str(a)) for a in c_assets if getattr(a, "in_scope", False) and getattr(a.status, "value", "") == "EXPLICIT"],
                "out_of_scope": [getattr(a, "raw_text", str(a)) for a in c_assets if not getattr(a, "in_scope", False) and getattr(a.status, "value", "") == "EXPLICIT"],
                "lifecycle_state": getattr(self.candidate_policy.lifecycle_state, "value", str(self.candidate_policy.lifecycle_state)),
            }
        return d


class IntentInterpreter:
    """Parses natural-language objectives into bounded, pre-allowlisted capabilities."""

    def __init__(self, ai_brain: Any = None, rules_client=None) -> None:
        self._ai_brain = ai_brain
        self._rules_client = rules_client

    def _check_ai_provider(self) -> tuple[AIProviderKind, str, str]:
        """Task interpretation is deterministic; advisor readiness is a separate fact."""
        from ..research.ai.brain import LocalAIBrain, AIBrainStatus
        from ..research.ai.config import AIBrainConfig
        try:
            brain = self._ai_brain or LocalAIBrain(AIBrainConfig.from_environment())
            status = brain.status()
        except Exception:
            status = AIBrainStatus.UNAVAILABLE
        note = "Bu görev önerisi deterministik izin listesi/kaynak kurallarıyla oluşturuldu; genel AI yanıtı değildir. "
        if status is AIBrainStatus.AVAILABLE:
            note += "Ollama araştırma danışmanı hazır; görev yorumlamasını model üretmedi. Model önerileri bağımsız scope/onay/gate kontrollerinden geçer."
        else:
            note += f"Ollama danışmanı: {status.value}. Mevcut bir modeli NOVA_OLLAMA_MODEL ile seçmeden genel AI bağlı sayılmaz. Yeni model indirilmedi."
        return AIProviderKind.DETERMINISTIC_FALLBACK, status.value, note

    def interpret(self, task_text: str, context: dict | None = None) -> TaskProposal:
        """Interpret natural-language task text into a structured proposal."""
        clean_text = (task_text or "").strip()
        provider_kind, provider_status, provider_note = self._check_ai_provider()

        if not clean_text:
            return TaskProposal(
                status=ProposalStatus.UNSUPPORTED,
                provider=provider_kind,
                provider_status=provider_status,
                provider_note=provider_note,
                task_text=clean_text,
                explanation="No task objective provided.",
            )

        # 1. Check for disallowed / destructive actions
        disallowed_patterns = [
            r"\b(rm|remove|delete|drop|truncate|format|mkfs|dd)\b",
            r"\b(sudo|su|chmod|chown|passwd|shadow)\b",
            r"\b(reboot|shutdown|poweroff|halt|init)\b",
            r"\b(apt|apt-get|dpkg|pip|npm)\s+(install|remove|purge)",
            r"\b(change|modify|set|değiştir|güncelle)\s+.*?(ip|address|mac|gateway|dns)",
            r"\b(ip|address|mac|gateway|dns)\s+.*?(change|modify|set|değiştir|güncelle)",
            r"\b(ip\s+addr\s+add|ip\s+link\s+set|ifconfig\s+\w+\s+down)",
            r"\b(yeniden\s+başlat|yeniden\s+baslat|kapat)\b",
            r"[;&|`$]",  # Shell operators
        ]
        lower_text = clean_text.lower()
        for pat in disallowed_patterns:
            if re.search(pat, re.sub(r"https?://[^\s\"<>]+", "", lower_text)):
                return TaskProposal(
                    status=ProposalStatus.DISALLOWED,
                    provider=provider_kind,
                    provider_status=provider_status,
                    provider_note=provider_note,
                    task_text=clean_text,
                    explanation=(
                        "System modification, configuration alteration, privilege escalation, "
                        "and arbitrary shell operators are strictly prohibited. Nova only permits "
                        "read-only, pre-allowlisted observation capabilities."
                    ),
                )

        from .task_plan import plan_request
        request = plan_request(clean_text)
        if request.goal == "saved_report" and request.supported:
            return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED, provider=provider_kind,
                provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                capability="report.read", requires_approval=False, task_plan=request.to_dict(),
                explanation="Rapor yalnız mevcut projeye bağlı kaydedilmiş gözlem ve kanıttan okunabilir.",
                clarification_prompt="Hangi proje/araştırmanın kayıtlı raporunu görmek istiyorsunuz?")
        if not request.supported:
            if request.goal == "compound_unresolved":
                question = "Birden fazla sonuç istiyorsunuz. Önce hangi amacı, hangi makine/hedefte ve hangi yetkili kapsamda ele alalım?"
            elif request.goal == "interface_addresses" and request.environment == "UNRESOLVED":
                question = "IP bilgilerini macOS ana makinesinden mi Kali’den mi istiyorsunuz? Bu sürümde görünür terminal görevi Kali arayüzlerini destekliyor."
            elif request.environment == "UNRESOLVED" and request.goal != "unresolved":
                question = "İstek macOS mu Kali mi için? Hedefi ve yetkili kapsamı belirtin; bu amaç için çalışan bir araç bağlı değil, başka komut çalıştırılmayacak."
            else:
                question = None
            return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED if question else ProposalStatus.UNSUPPORTED,
                provider=provider_kind, provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                task_plan=request.to_dict(), explanation="İstenen çıktıyı mevcut yetenekler üretemiyor; yakın bir komutla tamamlanmış sayılmayacak.",
                clarification_prompt=question)

        # 2. Check for ambiguity (e.g. asking for IP without specifying target)
        ambiguous_ip_patterns = [
            r"^(show|get|what\s+is\s+my|display)?\s*(my\s+)?ip(\s*address)?\??$",
            r"\b(what\s+is\s+my\s+ip|show\s+my\s+ip|get\s+ip)\b",
            r"\b(ip(\s*adresim|\s*adresi|\s*adresimiz)?\s*(ne|nedir|öğren|göster|bul|ver)?)\b",
        ]
        is_ip_query = any(w in lower_text for w in ["ip", "ip address", "ip adresi", "ip adresim"])
        if is_ip_query and "kali" not in lower_text and not re.search(r"https?://", lower_text):
            return TaskProposal(
                status=ProposalStatus.CLARIFICATION_REQUIRED,
                provider=provider_kind,
                provider_status=provider_status,
                provider_note=provider_note,
                task_text=clean_text,
                explanation="The requested target for IP address query is ambiguous.",
                clarification_prompt=(
                    "Belirtilen hedef belirsiz. Kali sanal makinesinin yerel IP adreslerini mi, "
                    "ana makinenin IP adresini mi yoksa harici (public) IP adresini mi öğrenmek istiyorsunuz? "
                    "Lütfen 'Kali’nin IP adreslerini öğren ve terminalde göster' şeklinde belirtin."
                ),
            )

        # 3. Check for supported capability: system.network_summary
        # Turkish variations:
        # "Kali’nin IP adreslerini öğren ve terminalde göster."
        # "Kali ağ arayüzlerini ve yerel IP adreslerini göster."
        # "Kali’de terminal açıp yerel IP bilgilerimi göster."
        # "Kali IP adreslerini listele"
        # English variations:
        # "Show Kali IP addresses in terminal."
        # "Show the Kali guest’s local interface addresses in a terminal."
        # "Get Kali IP addresses and show in terminal."
        # "List network interfaces on Kali in terminal."
        has_kali = "kali" in lower_text
        has_network_kw = any(w in lower_text for w in [
            "ip", "ağ", "ag", "arayüz", "arayuz", "interface", "interfaces", "network", "adres", "adresi", "adresleri", "address", "addresses",
        ])
        has_action_kw = any(w in lower_text for w in [
            "göster", "goster", "öğren", "ogren", "listele", "bul", "yazdır", "yazdir", "bak", "açıp", "acip",
            "bilgi", "nedir", "ne", "öğrenmek", "ogrenmek", "show", "get", "list", "display", "find", "learn",
            "terminal", "what", "tell", "check", "view",
        ]) or lower_text.endswith("adresleri") or lower_text.endswith("addresses") or "kali ip" in lower_text

        if has_kali and has_network_kw and has_action_kw:
            prop_id = f"prop-{uuid.uuid4().hex[:12]}"
            return TaskProposal(
                status=ProposalStatus.PROPOSED,
                proposal_id=prop_id,
                provider=provider_kind,
                provider_status=provider_status,
                provider_note=provider_note,
                task_text=clean_text,
                capability="system.network_summary",
                target="kali-guest (172.16.204.134)",
                executable="/bin/ip",
                args=["-brief", "address"],
                execution_medium="Visible Kali Terminal (DISPLAY=:0)",
                risk="HIGH",
                requires_approval=True,
                session_draft="Dedicated Kali system session (target: system://kali-guest/network_summary) drafted. Will be auto-provisioned and verified across Gates 0–6 upon operator approval.",
                explanation=(
                    "Önce Kali Linux Viewer’da canlı görüntü hazır olur; ardından görünür qterminal’de "
                    "sabit /bin/ip -brief address çalışır. Yalnız Kali’nin kendi arayüz/IP bilgileri "
                    "gösterilir; ağdaki diğer cihazlar keşfedilmez."
                ),
            )

        # 4. Check for Bug Bounty / Target URL research campaign
        is_unsupported_cmd = any(lower_text.startswith(prefix) for prefix in [
            "burp", "spider", "sqlmap", "nikto", "whoami", "weather", "play"
        ])
        if is_unsupported_cmd:
            return TaskProposal(
                status=ProposalStatus.UNSUPPORTED,
                provider=provider_kind,
                provider_status=provider_status,
                provider_note=provider_note,
                task_text=clean_text,
                explanation=f"Command {clean_text!r} is not an allowlisted capability.",
            )

        url_match = re.search(r"https?://[^\s\"'>]+", clean_text)
        has_bb_kw = any(w in lower_text for w in [
            "bug bounty", "bounty", "program", "zafiyet", "acik", "açık", "vulnerability",
            "hedef", "scope", "kapsam", "tarama", "scan", "test et", "analiz", "araştır", "arastir",
        ])

        if url_match and (has_bb_kw or clean_text == url_match.group(0) or "http" in lower_text):
            target_url = url_match.group(0)

            from ..scope.rules_acquisition import AcquisitionStatus, RulesAcquisitionClient
            from ..scope.rules_bundle import acquire_bundle
            from ..scope.rules_model import AssetType, CandidateStatus

            acquisition = (self._rules_client or RulesAcquisitionClient()).fetch_rules(target_url)
            source = {"source_url": acquisition.source_url, "final_url": acquisition.final_url,
                      "fetched_at": acquisition.fetched_at, "status": acquisition.status.value,
                      "content_hash": acquisition.content_hash, "redirect_history": list(acquisition.redirect_history)}
            rules_only = request.goal == "program_rules"
            if acquisition.status is not AcquisitionStatus.SUCCESS:
                detail = ("Sayfa JavaScript ile yüklenen içerik gerektiriyor; statik okuyucu yalnız başlangıç sayfasını aldı. Kapsamın bulunmadığı sonucu çıkarılamaz. Nova'nın güvenli dinamik belge edinimi henüz bağlı değil. Kimlik bilgilerini sohbete yazmayın."
                    if acquisition.status is AcquisitionStatus.DYNAMIC_CONTENT_REQUIRED else
                    "Belgeye erişim veya oturum gerekiyor olabilir; giriş/anti-bot engeli aşılmaz. Erişilebilir resmî belge bağlantısı gerekli. Kimlik bilgilerini sohbete yazmayın."
                    if acquisition.status is AcquisitionStatus.AUTHENTICATION_REQUIRED else
                    "Erişilebilir resmî kapsam/kural bağlantısı gerekli; okunmayan kaynak yetki sayılmaz.")
                return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED, provider=provider_kind,
                    provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                    capability="program.rules_read" if rules_only else "program.research_campaign",
                    requires_approval=not rules_only,
                    explanation=f"Program kaynağı okunamadı: {acquisition.status.value}.",
                    clarification_prompt=detail, source_acquisition=source)
            try:
                bundle = acquire_bundle(self._rules_client or RulesAcquisitionClient(), target_url, root_result=acquisition)
            except ValueError as exc:
                return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED, provider=provider_kind,
                    provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                    capability="program.rules_read" if rules_only else "program.research_campaign",
                    requires_approval=not rules_only,
                    explanation="Bağlantılı program kaynaklarının tümü güvenle okunamadı.",
                    clarification_prompt=str(exc), source_acquisition=source)
            version = "source-" + bundle.revision[:16]
            candidate_policy = replace(bundle.candidate, policy_version=version, scope_version=version)
            source["documents"] = list(bundle.sources)
            source["revision"] = bundle.revision
            targets = [a.normalized_value for a in candidate_policy.candidate_assets
                       if a.in_scope and a.status is CandidateStatus.EXPLICIT and a.asset_type is AssetType.URL_PREFIX]
            problems = list(candidate_policy.conflicts) + list(candidate_policy.ambiguities)
            from ..scope.request_constraints import source_limits
            try:
                source["request_constraints"] = source_limits(candidate_policy, partial=True)
            except ValueError as exc:
                problems.append(str(exc))
            rules_only = request.goal == "program_rules"
            # Several explicit paths on one owned origin are one bounded
            # campaign. Different origins or too many paths need a new plan.
            from urllib.parse import urlsplit
            origins = {(p.scheme, p.hostname, p.port) for value in targets if (p := urlsplit(value))}
            if not rules_only and (not targets or len(set(targets)) > (8 if request.environment == "KALI" and request.preferred_tool == "browser" else 3) or len(origins) != 1):
                problems.append("Aynı yerel kökende en fazla üç açık HTTP yol gerekli; hedefleri netleştirin.")
            selected_target = min(targets, key=lambda value: (len(urlsplit(value).path or "/"), value)) if targets else None
            if not rules_only and not any(r.allowed and r.action_or_condition == "observe.response" for r in candidate_policy.testing_rules):
                problems.append("Kaynakta desteklenen salt okunur gözlem için açık izin bulunmuyor. Resmî test kurallarını ve bu kapsamda yetkinizi netleştirin.")
            if not rules_only and any(r.status is CandidateStatus.UNSUPPORTED for r in candidate_policy.testing_rules):
                problems.append("Desteklenmeyen test kısıtı bulunuyor; uygulanabilir kuralları netleştirin.")
            if rules_only:
                if acquisition.document_metadata is not None:
                    return TaskProposal(status=ProposalStatus.INFORMATION,
                        provider=provider_kind, provider_status=provider_status, provider_note=provider_note,
                        task_text=clean_text, capability="program.rules_read", requires_approval=False,
                        task_plan=request.to_dict(), candidate_policy=candidate_policy, source_acquisition=source,
                        explanation="Resmî program metni ve kapsam kayıtları kaynak konumlarıyla okundu. Hükümler henüz yürütme iznine çevrilmedi; bağlı dış belgeler ve belirsiz koşullar ayrıca incelenmeli.")
                if not candidate_policy.candidate_assets:
                    problems.append("Bu sayfada açık kapsam varlıkları çıkarılamadı; resmî kapsam belgesinin bağlantısı gerekli.")
                if not candidate_policy.testing_rules:
                    problems.append("Test kuralları bu belgeden çıkarılamadı; resmî kural belgesini netleştirin. Belge okuma araştırma onayı gerektirmez.")
                return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED if problems else ProposalStatus.INFORMATION,
                    provider=provider_kind, provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                    capability="program.rules_read", requires_approval=False, task_plan=request.to_dict(),
                    explanation="Program kaynağı salt okunur edinildi. Kapsam/kural adayları aşağıda; bu işlem hedef testi veya araştırma yetkisi üretmez.",
                    clarification_prompt="; ".join(problems) if problems else None, candidate_policy=candidate_policy, source_acquisition=source)
            if problems:
                return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED, provider=provider_kind,
                    provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                    capability="program.research_campaign", target=selected_target if len(origins) == 1 else None,
                    explanation="Kaynak okundu; yetki eksik veya çelişkili.",
                    clarification_prompt="; ".join(problems), candidate_policy=candidate_policy, source_acquisition=source)
            return TaskProposal(status=ProposalStatus.PROPOSED, provider=provider_kind,
                provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                capability="program.research_campaign", target=selected_target, executable="Controlled browser / read-only observation",
                args=["observe.response"], execution_medium="Mac browser; host loopback (Kali/Burp proxy değil)",
                session_draft="Kaynaklı politika yalnız mevcut projeye bağlanır; aynı kökende en çok üç açık yol gözlenir.",
                explanation="Plan: kaynakta açıkça tanımlanan aynı kökendeki en çok üç HTTP yolu salt okunur GET ile gözle → her istekte kapsam/onay/bütçe denetle → kanıtı değerlendir → yerel rapor. Bu yönetilen Browser/CDP yolu görünür masaüstü fare/tıklama sürücüsü değildir. "
                    "2xx erişim tek başına zafiyet değildir. Onay aynı zamanda kaynak kapsamındaki yerel araştırma yetkinizi doğrular.",
                candidate_policy=candidate_policy, source_acquisition=source)

        if has_bb_kw:
            return TaskProposal(
                status=ProposalStatus.CLARIFICATION_REQUIRED,
                provider=provider_kind,
                provider_status=provider_status,
                provider_note=provider_note,
                task_text=clean_text,
                explanation="Bug bounty araştırma hedefi veya program bağlantısı eksik.",
                clarification_prompt=(
                    "Lütfen incelemek istediğiniz hedef web uygulamasının veya bug bounty programının "
                    "bağlantısını / URL'sini yazın (örn: http://127.0.0.1:5000/ veya https://target.local). "
                    "Nova kapsam ve kuralları öğrenip güvenli araştırma planını hazırlayacaktır."
                ),
            )

        # 5. Fallback: unsupported action
        return TaskProposal(
            status=ProposalStatus.UNSUPPORTED,
            provider=provider_kind,
            provider_status=provider_status,
            provider_note=provider_note,
            task_text=clean_text,
            explanation=(
                f"Requested task does not map to any supported allowlisted capability. "
                f"Supported capabilities in this version: system.network_summary, program.research_campaign."
            ),
        )
