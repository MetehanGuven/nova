"""Research advisor orchestration + deterministic proposal validation (Step 17).

    Research State -> ResearchContextBuilder -> selected provider (via the existing
    provider/router abstraction) -> Structured AI Proposal -> DETERMINISTIC
    VALIDATION -> seeded hypothesis -> existing ResearchScheduler -> planner ->
    seven gates -> experiment.

The model is an ADVISOR. Its output is UNTRUSTED: a proposal is parsed into a
typed value, then a deterministic validator decides whether it may even become a
candidate. The model can never set priority, bypass scope/authorization/budget/
approval, invent an action type, call a URL, or execute anything. If the model
is unavailable, malformed, timing out or disabled, the brain returns a typed
status and the deterministic core continues unchanged.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlsplit

from ...models.classification import DataClassification
from ...models.messages import Message, ModelRequest
from ...models.registry import ProviderRegistry
from ...models.router import ModelRouter, RoutingOutcome
from ...models.tasks import TaskType
from ...providers.errors import (
    MalformedResponse, ModelNotFound, ProviderBudgetBlocked, ProviderError, ProviderTimeout,
    ProviderUnavailable)
from ...providers.ollama_provider import OllamaLocalProvider
from ...providers.openai_responses import (
    MODEL_ID as OPENAI_MODEL_ID, OpenAIResponsesHttpTransport,
    OpenAIResponsesProvider,
)
from ...providers.egress_redactor import RedactingEgressTransformer
from ...providers.transport import HttpTransport, UrllibTransport
from ..decision import candidate_hypothesis_id, candidate_statement, CRAWL_CLASS
from ..experiment import ALLOWED_ACTION_TYPES
from ..hypothesis import Hypothesis
from ..planner import action_for_class
from .config import AIBrainConfig, PROVIDER_OPENAI_LAB, PROVIDER_OLLAMA
from .context import ResearchContextBuilder

_REQ_NS = uuid.UUID("6b1f4d2a-9c3e-4a7b-8f10-2d5e6c7a8b90")

# Step 17 wires only the read-only observation action. The validator accepts a
# proposal only when it maps to this typed action, so the AI can guide WHERE to
# look next, never introduce a new or higher-risk execution behaviour.
READ_ONLY_ACTION = "observe.response"


class AIBrainStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    DISABLED = "DISABLED"                 # no provider/model configured
    UNAVAILABLE = "UNAVAILABLE"           # Ollama not running / no eligible provider
    MODEL_NOT_FOUND = "MODEL_NOT_FOUND"
    TIMEOUT = "TIMEOUT"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    LAB_POLICY_BLOCKED = "LAB_POLICY_BLOCKED"
    STOPPED = "STOPPED"
    PROVIDER_REFUSED = "PROVIDER_REFUSED"
    BUDGET_BLOCKED = "BUDGET_BLOCKED"


class ProposalParseError(ValueError):
    """The model output could not be parsed into typed proposals. Fail closed."""


@dataclass(frozen=True)
class ResearchProposal:
    """A typed, UNTRUSTED suggestion from the model. Carries no confidence: a
    model's self-belief must never influence Nova's deterministic scheduling
    (Step 16 invariant). It is advice about WHERE to look, nothing more."""
    vuln_class: str
    target_ref: str
    proposed_action: str
    hypothesis_statement: str
    rationale: str = ""
    expected_observation: str = ""


@dataclass(frozen=True)
class AIResult:
    status: str                          # AIBrainStatus value
    proposals: tuple[ResearchProposal, ...] = ()
    provider_id: str | None = None
    model_id: str | None = None
    latency_ms: float = 0.0
    context_chars: int = 0
    output_chars: int = 0
    detail: str = ""
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    usage_known: bool = False
    cost_estimate_usd: float | None = None
    cost_basis: str = "unknown"
    provider_metadata: dict = field(default_factory=dict)
    decision_summary: str = ""

    def audit_details(self) -> dict:
        """Bounded, secret-free metadata for the audit log -- never a prompt, a
        response body, a secret or a raw error."""
        result = {
            "status": self.status, "provider": self.provider_id,
            "model": self.model_id, "latency_ms": round(self.latency_ms, 1),
            "context_chars": self.context_chars, "output_chars": self.output_chars,
            "proposals": len(self.proposals), "detail": self.detail,
            "usage_known": self.usage_known, "cost_basis": self.cost_basis,
        }
        if self.usage_known:
            result.update({"prompt_tokens": self.prompt_tokens,
                           "completion_tokens": self.completion_tokens,
                           "cost_estimate_usd": self.cost_estimate_usd})
        if self.provider_metadata:
            result["provider_metadata"] = dict(self.provider_metadata)
        if self.decision_summary:
            result["decision_summary"] = self.decision_summary[:500]
        return result


def _require_str(obj: dict, key: str, *, required: bool) -> str:
    val = obj.get(key)
    if val is None:
        if required:
            raise ProposalParseError(f"missing field {key!r}")
        return ""
    if not isinstance(val, str):
        raise ProposalParseError(f"field {key!r} must be a string")
    return val


def parse_proposals(text: str, *, max_proposals: int = 25) -> tuple[ResearchProposal, ...]:
    """Strict, fail-closed parse of the model output into typed proposals.

    Anything not matching the schema raises ProposalParseError; the caller turns
    that into INVALID_RESPONSE and seeds nothing."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ProposalParseError("output is not valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("proposals"), list):
        raise ProposalParseError("output must be an object with a 'proposals' list")
    out: list[ResearchProposal] = []
    for item in data["proposals"][:max_proposals]:
        if not isinstance(item, dict):
            raise ProposalParseError("each proposal must be an object")
        out.append(ResearchProposal(
            vuln_class=_require_str(item, "vuln_class", required=True),
            target_ref=_require_str(item, "target_ref", required=True),
            proposed_action=_require_str(item, "proposed_action", required=True),
            hypothesis_statement=_require_str(item, "hypothesis_statement", required=True),
            rationale=_require_str(item, "rationale", required=False),
            expected_observation=_require_str(item, "expected_observation", required=False)))
    return tuple(out)


def parse_decision_summary(text: str, *, max_chars: int = 500) -> str:
    """Read the required bounded rationale for the observation-led lab choice."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ProposalParseError("output is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ProposalParseError("guided output must be an object")
    summary = data.get("decision_summary")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > max_chars:
        raise ProposalParseError("guided output needs a bounded decision_summary")
    return summary.strip()


def serialize_request(messages: tuple[Message, ...], *, session_id: str,
                      max_output_tokens: int, timeout_s: float,
                      classification: DataClassification = DataClassification.TARGET_CONFIDENTIAL,
                      metadata: dict | None = None) -> ModelRequest:
    """Build a deterministic ModelRequest: the same messages always produce the
    same request_id, so serialization is reproducible (no wall-clock, no random).
    Target-derived research data is TARGET_CONFIDENTIAL -> local-only; the router
    would refuse to send it to any API provider even if one were registered."""
    basis = json.dumps([(m.role, m.content) for m in messages],
                       sort_keys=False, ensure_ascii=False)
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]
    return ModelRequest(
        request_id=f"ai-{digest}", task_type=TaskType.SECURITY_REASONING,
        classification=classification,
        session_id=session_id, messages=messages,
        max_tokens=int(max_output_tokens), temperature=0.2, timeout_s=timeout_s,
        metadata=metadata or {})


def _proposal_response_schema(*, include_decision_summary: bool = False) -> dict:
    """Strict Responses schema matching the existing typed proposal parser."""
    proposal = {
        "type": "object", "additionalProperties": False,
        "required": ["vuln_class", "target_ref", "proposed_action",
                     "hypothesis_statement", "rationale", "expected_observation"],
        "properties": {name: {"type": "string"} for name in (
            "vuln_class", "target_ref", "proposed_action", "hypothesis_statement",
            "rationale", "expected_observation")},
    }
    required = ["proposals"]
    properties = {"proposals": {"type": "array", "items": proposal}}
    if include_decision_summary:
        required.append("decision_summary")
        properties["decision_summary"] = {"type": "string"}
    return {"type": "object", "additionalProperties": False,
            "required": required, "properties": properties}


def _loopback_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_controlled_local_lab(rs, policy) -> bool:
    """Fail-closed gate for any request whose research context would egress."""
    try:
        from ...config.settings import Mode
        from ...control.states import SessionState
        from ...scope.guard import ScopeGuard, ScopeVerdict, Target
        if policy is None or rs.machine.settings.mode is not Mode.LAB:
            return False
        metadata = policy.metadata or {}
        legacy_synthetic_policy = (
            policy.program == "lab:local"
            and policy.authorization_source == "lab:local"
        )
        # The main TaskService path compiles a local fixture's source-backed
        # policy using its loopback program-document URL as the program ID.
        # Admit only server-marked local fixtures; a source URL or a caller-made
        # loopback policy alone is never enough.
        oracle = metadata.get("local_fixture_oracle")
        source_rules = metadata.get("source_rules")
        source_bound_fixture = (
                metadata.get("local_browser_task") is True
                and isinstance(source_rules, dict)
                and source_rules.get("program") == policy.program
                and source_rules.get("source_url") == metadata.get("source_url")
                and metadata.get("source_url") == policy.program
                and isinstance(metadata.get("source_content_hash"), str)
                and len(metadata["source_content_hash"]) == 64
                and all(ch in "0123456789abcdef" for ch in metadata["source_content_hash"].lower())
                and policy.authorization_source.startswith("human_approved:"))
        source_url_ok = False
        if source_bound_fixture:
            source_url = urlsplit(str(metadata.get("source_url", "")))
            source_url_ok = (source_url.scheme == "http"
                             and _loopback_host(source_url.hostname)
                             and source_rules.get("source_content_hash") == metadata.get("source_content_hash"))
        fixed_fixture_policy = (
            source_bound_fixture and source_url_ok
            and metadata.get("local_auth_boundary") == "fixed"
            and isinstance(oracle, dict)
            and isinstance(oracle.get("private_path"), str) and oracle["private_path"].startswith("/")
            and isinstance(oracle.get("public_path"), str) and oracle["public_path"].startswith("/")
            and isinstance(oracle.get("record_sha256"), str)
            and len(oracle["record_sha256"]) == 64
            and all(ch in "0123456789abcdef" for ch in oracle["record_sha256"].lower())
        )
        guided_fixture_policy = (
            source_bound_fixture and source_url_ok
            and metadata.get("local_auth_boundary") == "off"
            and metadata.get("local_model_guided_task") is True
            and metadata.get("local_task_mode") == "model_guided_choice"
            and metadata.get("local_fixture_oracle") is None
            and metadata.get("account_boundary_contract") is None
        )
        fixture_policy = fixed_fixture_policy or guided_fixture_policy
        if not (legacy_synthetic_policy or fixture_policy):
            return False
        if not policy.authorization().has_explicit_user_authorization():
            return False
        if rs.machine.state is not SessionState.RUNNING or rs.machine.kill_switch_engaged():
            return False
        target = rs.target
        parsed = urlsplit(target or "")
        if (parsed.scheme != "http" or not _loopback_host(parsed.hostname)
                or parsed.username is not None or parsed.password is not None):
            return False
        rules = tuple(policy.rules or ())
        if not rules:
            return False
        # Mixed/external scope is not eligible for API egress, even if a single
        # loopback target currently happens to be selected.
        for rule in rules:
            kind = getattr(rule.kind, "value", rule.kind)
            value = str(rule.value)
            if kind == "DOMAIN":
                if value.startswith("*.") or not _loopback_host(value):
                    return False
            elif kind == "IP":
                if not _loopback_host(value):
                    return False
            elif kind == "URL_PREFIX":
                item = urlsplit(value)
                if item.scheme != "http" or not _loopback_host(item.hostname):
                    return False
            else:
                return False
        verdict = ScopeGuard().check(Target.from_url(target), policy, session_id=rs.session_id)
        return verdict.verdict is ScopeVerdict.ALLOWED
    except Exception:
        return False


class LocalAIBrain:
    """Reasoning advisor over the existing provider abstraction.

    OpenAI is an explicit LAB-only provider; proposal output still enters the
    same deterministic validator and execution pipeline as local Ollama output.
    """

    def __init__(self, config: AIBrainConfig, *, transport: HttpTransport | None = None,
                 load_lock=None, openai_lab_allowed: bool = False, budget_store=None) -> None:
        self._cfg = config
        self._builder = ResearchContextBuilder(config)
        self._openai_lab_allowed = bool(openai_lab_allowed)
        self._provider = None
        self._router = None
        if config.enabled:
            if config.provider == PROVIDER_OLLAMA:
                self._provider = OllamaLocalProvider(
                    provider_id=f"ollama-{config.model}", model_name=config.model,
                    transport=transport if transport is not None else UrllibTransport(),
                    base_url=config.base_url, reasoning_tier=config.reasoning_tier,
                    load_lock=load_lock, timeout_s=config.timeout_s)
            elif config.provider == PROVIDER_OPENAI_LAB:
                self._provider = OpenAIResponsesProvider(
                    transport if transport is not None else OpenAIResponsesHttpTransport(),
                    egress=RedactingEgressTransformer(), budget_store=budget_store,
                    timeout_s=config.timeout_s,
                    model_id=OPENAI_MODEL_ID)
            registry = ProviderRegistry()
            registry.register(self._provider)
            self._router = ModelRouter(registry)

    @property
    def config(self) -> AIBrainConfig:
        return self._cfg

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    def status(self) -> AIBrainStatus:
        if not self._cfg.enabled:
            return AIBrainStatus.DISABLED
        if self._cfg.provider == PROVIDER_OPENAI_LAB and not self._openai_lab_allowed:
            return AIBrainStatus.LAB_POLICY_BLOCKED
        health = self._provider.health()
        if health.available:
            return AIBrainStatus.AVAILABLE
        return AIBrainStatus.MODEL_NOT_FOUND if health.detail == "MODEL_NOT_FOUND" else AIBrainStatus.UNAVAILABLE

    def review_account_evidence(self, artifacts, stage, session_id):
        from .account_review import review
        return review(self, artifacts, stage, session_id)

    def propose(self, rs, policy=None, decision=None, *,
                last_iteration=None, rejected_proposals=()) -> AIResult:
        """Consult the local model for read-only research suggestions.

        Fail-closed: every failure mode returns a typed status with no
        proposals, so the deterministic core simply proceeds."""
        if not self._cfg.enabled:
            return AIResult(status=AIBrainStatus.DISABLED.value, detail="no model configured")

        is_openai_lab = self._cfg.provider == PROVIDER_OPENAI_LAB
        is_guided_task = False
        if is_openai_lab:
            if (rs.machine.kill_switch_engaged()
                    or str(getattr(rs.machine.state, "value", rs.machine.state)) != "RUNNING"):
                return AIResult(status=AIBrainStatus.STOPPED.value,
                                provider_id=self._provider.capabilities().provider_id,
                                model_id=OPENAI_MODEL_ID, detail="session is stopped")
            is_guided_task = (policy.metadata or {}).get("local_task_mode") == "model_guided_choice"
            profile_matches = (
                (self._cfg.openai_lab_profile == "model_guided_choice") == is_guided_task
            )
            if (not self._openai_lab_allowed or not profile_matches
                    or not _is_controlled_local_lab(rs, policy)):
                return AIResult(status=AIBrainStatus.LAB_POLICY_BLOCKED.value,
                                provider_id=self._provider.capabilities().provider_id,
                                model_id=OPENAI_MODEL_ID,
                                detail="local lab authorization/scope gate refused egress")

        messages = self._builder.messages(rs, policy, decision,
                                          last_iteration=last_iteration,
                                          rejected_proposals=rejected_proposals)
        if is_guided_task and messages:
            # This narrow task adds an auditable continue/stop rationale to the
            # existing proposal contract. Ordinary provider prompts are intact.
            system = messages[0]
            messages = (Message(
                role=system.role,
                content=(system.content +
                         "\nFor this bounded observation-led task, use this task-specific output shape instead of the generic shape above: "
                         '{"decision_summary":"brief evidence-grounded reason for the next action, or why no meaningful in-scope action remains",'
                         '"proposals":[{"vuln_class":str,"target_ref":str,"proposed_action":str,'
                         '"hypothesis_statement":str,"rationale":str,"expected_observation":str}]}. '
                         "Always include decision_summary, including when proposals is empty. Base it only on recorded visible observations; do not claim unobserved work. "
                         "This task permits only proposed_action=observe.response with vuln_class=PUBLIC_RESOURCE (navigation, not a vulnerability claim). "
                         "Choose targets only from recorded parsed_discovery endpoint_candidates that are in authorized scope. "
                         "The task allows at most two target GETs total, including the initial observation. "
                         "An empty parser result describes the bounded recorded response, not proof about the entire application.")),
                        *messages[1:])
        context_chars = sum(len(m.content) for m in messages)
        request_metadata = ({"controlled_local_lab": True,
                             "response_format": "json_schema",
                             "response_schema": _proposal_response_schema(
                                 include_decision_summary=is_guided_task),
                             **({"local_task_mode": "model_guided_choice"}
                                if (policy.metadata or {}).get("local_task_mode") == "model_guided_choice"
                                else {})}
                            if is_openai_lab else None)
        request = serialize_request(
            messages, session_id=rs.session_id,
            max_output_tokens=self._cfg.max_output_tokens, timeout_s=self._cfg.timeout_s,
            classification=(DataClassification.PROGRAM_CONFIDENTIAL if is_openai_lab
                            else DataClassification.TARGET_CONFIDENTIAL),
            metadata=request_metadata)

        routing = self._router.route(request)
        if routing.outcome is not RoutingOutcome.SELECTED:
            return AIResult(status=AIBrainStatus.UNAVAILABLE.value,
                            context_chars=context_chars, detail="no eligible provider")

        try:
            if is_openai_lab:
                def pre_send_check():
                    return (self._openai_lab_allowed
                            and not rs.machine.kill_switch_engaged()
                            and str(getattr(rs.machine.state, "value", rs.machine.state)) == "RUNNING"
                            and _is_controlled_local_lab(rs, policy))
                resp = self._provider.generate_with_pre_send_check(request, pre_send_check)
            else:
                resp = self._provider.generate(request)
        except ProviderTimeout:
            return AIResult(status=AIBrainStatus.TIMEOUT.value, context_chars=context_chars)
        except ProviderBudgetBlocked as exc:
            stopped = (rs.machine.kill_switch_engaged()
                       or str(getattr(rs.machine.state, "value", rs.machine.state)) != "RUNNING")
            return AIResult(
                status=(AIBrainStatus.STOPPED.value if stopped else AIBrainStatus.BUDGET_BLOCKED.value),
                provider_id=self._provider.capabilities().provider_id,
                model_id=OPENAI_MODEL_ID, context_chars=context_chars,
                detail=getattr(exc, "code", "provider_budget_blocked"),
                provider_metadata=getattr(exc, "details", {}),
            )
        except ModelNotFound:
            return AIResult(status=AIBrainStatus.MODEL_NOT_FOUND.value,
                            context_chars=context_chars)
        except (ProviderUnavailable,):
            return AIResult(status=AIBrainStatus.UNAVAILABLE.value,
                            context_chars=context_chars)
        except (MalformedResponse, ProviderError):
            return AIResult(status=AIBrainStatus.INVALID_RESPONSE.value,
                            context_chars=context_chars)

        usage_info = {
            "prompt_tokens": resp.token_usage.prompt_tokens if resp.usage_known else None,
            "completion_tokens": resp.token_usage.completion_tokens if resp.usage_known else None,
            "usage_known": bool(resp.usage_known),
            "cost_estimate_usd": round(resp.cost_estimate, 8) if resp.usage_known else None,
            "cost_basis": ("reported_token_usage_at_standard_upper_rates_not_invoice"
                           if resp.usage_known and is_openai_lab else
                           "local_zero_token_charge" if resp.usage_known else "provider_usage_unknown"),
            "provider_metadata": dict(resp.provider_metadata or {}),
        }
        if is_openai_lab and resp.finish_reason == "refusal":
            return AIResult(status=AIBrainStatus.PROVIDER_REFUSED.value,
                            provider_id=resp.provider_id, model_id=resp.model_id,
                            latency_ms=resp.latency_ms, context_chars=context_chars,
                            output_chars=len(resp.output_text), **usage_info)
        if is_openai_lab and resp.finish_reason != "stop":
            return AIResult(status=AIBrainStatus.INVALID_RESPONSE.value,
                            provider_id=resp.provider_id, model_id=resp.model_id,
                            latency_ms=resp.latency_ms, context_chars=context_chars,
                            output_chars=len(resp.output_text), detail="provider response incomplete",
                            **usage_info)

        output = resp.output_text or ""
        try:
            proposals = parse_proposals(
                output,
                max_proposals=self._cfg.max_proposals_per_consultation,
            )
            decision_summary = (parse_decision_summary(output)
                                if is_guided_task else "")
        except ProposalParseError:
            return AIResult(status=AIBrainStatus.INVALID_RESPONSE.value,
                            provider_id=resp.provider_id, model_id=resp.model_id,
                            latency_ms=resp.latency_ms, context_chars=context_chars,
                            output_chars=len(output), detail="unparseable proposals",
                            **usage_info)

        return AIResult(
            status=AIBrainStatus.AVAILABLE.value, proposals=proposals,
            provider_id=resp.provider_id, model_id=resp.model_id,
            latency_ms=resp.latency_ms, context_chars=context_chars,
            output_chars=len(output), decision_summary=decision_summary,
            **usage_info)


@dataclass(frozen=True)
class ValidationResult:
    accepted: tuple[str, ...] = ()               # seeded hypothesis ids
    rejected: tuple[tuple[str, str], ...] = ()   # (target_ref, reason)

    def audit_details(self) -> dict:
        return {"accepted": len(self.accepted), "rejected": len(self.rejected),
                "reasons": sorted({r for _, r in self.rejected})}


class ProposalValidator:
    """Deterministic gate between untrusted model output and the research engine.

    It seeds NOTHING that could bypass a control: a proposal becomes at most a
    typed candidate hypothesis (with priority 0, risk None, model_confidence None).
    Scope/authorization/budget/approval and the seven gates remain the sole
    authority downstream; this validator rejects malformed, out-of-scope,
    duplicate, unallowlisted, or class-mismatched suggestions early.
    """

    def __init__(
        self,
        *,
        read_only_only: bool = True,
        allowed_actions: frozenset[str] | None = None,
        allowed_vuln_classes: frozenset[str] | None = None,
    ) -> None:
        self._allowed_vuln_classes = (
            frozenset(allowed_vuln_classes)
            if allowed_vuln_classes is not None else None
        )
        if allowed_actions is not None:
            self._allowed_actions = frozenset(allowed_actions)
            self._read_only_only = read_only_only if read_only_only is not None else False
        else:
            self._allowed_actions = ALLOWED_ACTION_TYPES
            self._read_only_only = read_only_only

    def validate(
        self,
        rs,
        proposals: tuple[ResearchProposal, ...] | list[ResearchProposal],
        *,
        policy=None,
    ) -> ValidationResult:
        from urllib.parse import urlsplit
        from ..discovery_queue import canonical_url
        from ..hypothesis import hypothesis_id_for

        accepted: list[str] = []
        rejected: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        store = rs.hypotheses()
        observed_targets = None
        if (getattr(policy, "metadata", None) or {}).get("local_task_mode") == "model_guided_choice":
            from ..artifact import WebArtifactStore, KIND_DISCOVERY
            observed_targets = {
                canonical_url(url)
                for artifact in WebArtifactStore(rs.conn, rs.session_id).all()
                if artifact.kind == KIND_DISCOVERY
                for url in artifact.summary.get("endpoint_candidates", [])
            }

        for p in proposals:
            # 1. Malformed proposal check
            if not isinstance(p, ResearchProposal):
                rejected.append(("", "malformed_proposal"))
                continue
            if (not isinstance(p.target_ref, str) or not p.target_ref.strip()
                    or not isinstance(p.vuln_class, str) or not p.vuln_class.strip()
                    or not isinstance(p.proposed_action, str) or not p.proposed_action.strip()):
                rejected.append((getattr(p, "target_ref", "") or "", "malformed_proposal"))
                continue

            # 1b. Reserved security field injection check
            if hasattr(p, "parameters") and isinstance(getattr(p, "parameters"), dict):
                if "_policy_hash" in getattr(p, "parameters"):
                    rejected.append((p.target_ref, "reserved_security_parameter"))
                    continue
            if hasattr(p, "_policy_hash"):
                rejected.append((p.target_ref, "reserved_security_parameter"))
                continue

            action = p.proposed_action

            # Optional task-scoped class restriction. This is an additional
            # narrowing gate; no existing caller changes unless it opts in.
            if (self._allowed_vuln_classes is not None
                    and p.vuln_class not in self._allowed_vuln_classes):
                rejected.append((p.target_ref, "vuln_class_not_allowlisted"))
                continue

            # 2. Action allowlist check
            if action not in ALLOWED_ACTION_TYPES or action not in self._allowed_actions:
                rejected.append((p.target_ref, "invalid_action"))
                continue

            # 3. Class-to-action consistency check (no smuggling)
            if action_for_class(p.vuln_class) != action:
                rejected.append((p.target_ref, "action_class_mismatch"))
                continue

            # 4. Read-only gate check
            if self._read_only_only and action != READ_ONLY_ACTION:
                rejected.append((p.target_ref, "not_read_only"))
                continue

            # 5. Target URL validation
            parts = urlsplit(p.target_ref)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                rejected.append((p.target_ref, "invalid_target_url"))
                continue

            # 5b. Scope validation (if policy provided)
            if policy is not None:
                from ...scope.guard import ScopeGuard, ScopeVerdict, Target
                guard = ScopeGuard()
                t = Target(scheme=parts.scheme, host=parts.hostname or "", port=parts.port, path=parts.path or "/")
                verdict = guard.check(t, policy, session_id=rs.session_id)
                if verdict.verdict != ScopeVerdict.ALLOWED:
                    rejected.append((p.target_ref, "scope_denied"))
                    continue

            # 6. Canonicalization
            canon = canonical_url(p.target_ref)
            if observed_targets is not None and canon not in observed_targets:
                rejected.append((p.target_ref, "target_not_observed_in_discovery"))
                continue

            # 7. Duplicate check in batch: (canon, vuln_class)
            dedup_key = (canon, p.vuln_class)
            if dedup_key in seen:
                rejected.append((p.target_ref, "duplicate"))
                continue
            seen.add(dedup_key)

            # 8. Store duplicate check & Seed hypothesis
            if p.vuln_class == CRAWL_CLASS:
                stmt = candidate_statement(canon)
                hid = candidate_hypothesis_id(rs.session_id, canon)
                if store.get(hid) is not None:
                    rejected.append((p.target_ref, "duplicate"))
                    continue
                store.create(Hypothesis(
                    hypothesis_id=hid,
                    session_id=rs.session_id,
                    vuln_class=CRAWL_CLASS,
                    statement=stmt,
                    target_ref=canon,
                    reason="ai_proposal",
                ))
            else:
                stmt = p.hypothesis_statement or f"{canon} may be vulnerable to {p.vuln_class}"
                hid = hypothesis_id_for(rs.session_id, canon, p.vuln_class, stmt)
                if store.get(hid) is not None:
                    rejected.append((p.target_ref, "duplicate"))
                    continue
                store.create(Hypothesis(
                    hypothesis_id=hid,
                    session_id=rs.session_id,
                    vuln_class=p.vuln_class,
                    statement=stmt,
                    target_ref=canon,
                    reason="ai_proposal",
                    expected_behavior=p.expected_observation or None,
                ))

            accepted.append(hid)

        return ValidationResult(accepted=tuple(accepted), rejected=tuple(rejected))
