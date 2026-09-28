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
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from ..core.actors import utc_now_iso

logger = logging.getLogger(__name__)


class ProposalStatus(str, Enum):
    PROPOSED = "PROPOSED"
    CLARIFICATION_REQUIRED = "CLARIFICATION_REQUIRED"
    DISALLOWED = "DISALLOWED"
    UNSUPPORTED = "UNSUPPORTED"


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
        if self.candidate_policy is not None and hasattr(self.candidate_policy, "policy_hash"):
            c_assets = getattr(self.candidate_policy, "candidate_assets", ())
            d["candidate_policy"] = {
                **self.candidate_policy.to_dict(),
                "policy_hash": self.candidate_policy.policy_hash,
                "in_scope": [getattr(a, "raw_text", str(a)) for a in c_assets if getattr(a, "in_scope", False)],
                "out_of_scope": [getattr(a, "raw_text", str(a)) for a in c_assets if not getattr(a, "in_scope", False)],
                "lifecycle_state": getattr(self.candidate_policy.lifecycle_state, "value", str(self.candidate_policy.lifecycle_state)),
            }
        return d


class IntentInterpreter:
    """Parses natural-language objectives into bounded, pre-allowlisted capabilities."""

    def __init__(self, ai_brain: Any = None, rules_client=None) -> None:
        self._ai_brain = ai_brain
        self._rules_client = rules_client

    def _check_ai_provider(self) -> tuple[AIProviderKind, str, str]:
        """Check if local Ollama is active or unconfigured/offline."""
        # Check environment or injected ai_brain
        from bugbounty_ai.research.ai.config import AIBrainConfig
        try:
            cfg = AIBrainConfig.from_environment()
        except Exception:
            cfg = None

        model_name = cfg.model if cfg else os.environ.get("NOVA_OLLAMA_MODEL", "")
        if not model_name:
            return (
                AIProviderKind.DETERMINISTIC_FALLBACK,
                "UNCONFIGURED",
                "Local AI brain (Ollama) is unconfigured. Used deterministic rule engine. "
                "To configure local AI: set NOVA_OLLAMA_MODEL=qwen2.5:7b and ensure ollama is running.",
            )

        # Probe Ollama readiness
        from bugbounty_ai.providers.ollama_provider import OllamaLocalProvider
        provider = OllamaLocalProvider(base_url=cfg.base_url if cfg else "http://127.0.0.1:11434")
        if provider.check_health():
            return (
                AIProviderKind.OLLAMA_LOCAL,
                "AVAILABLE",
                f"Local AI model active: {model_name}.",
            )

        return (
            AIProviderKind.DETERMINISTIC_FALLBACK,
            "OFFLINE_FALLBACK",
            f"Ollama server at {provider.base_url} is unreachable. Used deterministic rule engine.",
        )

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
            if re.search(pat, lower_text):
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

        # 2. Check for ambiguity (e.g. asking for IP without specifying target)
        ambiguous_ip_patterns = [
            r"^(show|get|what\s+is\s+my|display)?\s*(my\s+)?ip(\s*address)?\??$",
            r"\b(what\s+is\s+my\s+ip|show\s+my\s+ip|get\s+ip)\b",
            r"\b(ip(\s*adresim|\s*adresi|\s*adresimiz)?\s*(ne|nedir|öğren|göster|bul|ver)?)\b",
        ]
        is_ip_query = any(w in lower_text for w in ["ip", "ip address", "ip adresi", "ip adresim"])
        if is_ip_query and "kali" not in lower_text:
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
                    "Executes local network interface summary (/bin/ip -brief address) inside a visible "
                    "graphical terminal (qterminal) on the Kali Linux desktop (DISPLAY=:0). Output is "
                    "retained for operator observation in the Kali Viewer."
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
            from ..scope.rules_extractor import DeterministicRulesExtractor
            from ..scope.rules_model import AssetType, CandidateStatus

            acquisition = (self._rules_client or RulesAcquisitionClient()).fetch_rules(target_url)
            if acquisition.status is not AcquisitionStatus.SUCCESS:
                return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED, provider=provider_kind,
                    provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                    explanation=f"Program kaynağı okunamadı: {acquisition.status.value}.",
                    clarification_prompt="Kaynak erişimini ve program bağlantısını doğrulayın; okunmayan kaynak yetki sayılmaz.")
            version = "source-" + acquisition.content_hash[:16]
            candidate_policy = DeterministicRulesExtractor().extract(acquisition, program_name=target_url,
                policy_version=version, scope_version=version)
            targets = [a.normalized_value for a in candidate_policy.candidate_assets
                       if a.in_scope and a.status is CandidateStatus.EXPLICIT and a.asset_type is AssetType.URL_PREFIX]
            problems = list(candidate_policy.conflicts) + list(candidate_policy.ambiguities)
            if len(targets) != 1:
                problems.append("Desteklenen tek ve açık bir HTTP hedefi gerekli; kapsamda bulunan hedefi netleştirin.")
            if not any(r.allowed and r.action_or_condition == "observe.response" for r in candidate_policy.testing_rules):
                problems.append("Kaynakta açık read-only observe.response izni bulunmuyor (Allowed actions bölümü gerekli).")
            if any(r.status is CandidateStatus.UNSUPPORTED for r in candidate_policy.testing_rules):
                problems.append("Desteklenmeyen test kısıtı bulunuyor; uygulanabilir kuralları netleştirin.")
            if problems:
                return TaskProposal(status=ProposalStatus.CLARIFICATION_REQUIRED, provider=provider_kind,
                    provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                    capability="program.research_campaign", target=targets[0] if len(targets) == 1 else None,
                    explanation="Kaynak okundu; yetki eksik veya çelişkili.",
                    clarification_prompt="; ".join(problems), candidate_policy=candidate_policy)
            return TaskProposal(status=ProposalStatus.PROPOSED, provider=provider_kind,
                provider_status=provider_status, provider_note=provider_note, task_text=clean_text,
                capability="program.research_campaign", target=targets[0], executable="Controlled browser / read-only observation",
                args=["observe.response"], execution_medium="Mac browser; host loopback (Kali/Burp proxy değil)",
                session_draft="Kaynaklı politika yalnız mevcut projeye bağlanır; en çok üç sayfa gözlenir.",
                explanation="Plan: kaynak kapsamını/onayını bağla → read-only browser gözlemi → kanıt değerlendirmesi → yerel rapor. "
                    "2xx erişim tek başına zafiyet değildir. Onay aynı zamanda kaynak kapsamındaki yerel araştırma yetkinizi doğrular.",
                candidate_policy=candidate_policy)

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
