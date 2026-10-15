"""Local AI Brain orchestration + deterministic proposal validation (Step 17).

    Research State -> ResearchContextBuilder -> Local Ollama (via the existing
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
import json
import uuid
from dataclasses import dataclass, field
from enum import Enum

from ...models.classification import DataClassification
from ...models.messages import Message, ModelRequest
from ...models.registry import ProviderRegistry
from ...models.router import ModelRouter, RoutingOutcome
from ...models.tasks import TaskType
from ...providers.errors import (
    MalformedResponse, ModelNotFound, ProviderError, ProviderTimeout,
    ProviderUnavailable)
from ...providers.ollama_provider import OllamaLocalProvider
from ...providers.transport import HttpTransport, UrllibTransport
from ..decision import candidate_hypothesis_id, candidate_statement, CRAWL_CLASS
from ..experiment import ALLOWED_ACTION_TYPES
from ..hypothesis import Hypothesis
from ..planner import action_for_class
from .config import AIBrainConfig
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

    def audit_details(self) -> dict:
        """Bounded, secret-free metadata for the audit log -- never a prompt, a
        response body, a secret or a raw error."""
        return {
            "status": self.status, "provider": self.provider_id,
            "model": self.model_id, "latency_ms": round(self.latency_ms, 1),
            "context_chars": self.context_chars, "output_chars": self.output_chars,
            "proposals": len(self.proposals), "detail": self.detail,
        }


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


def serialize_request(messages: tuple[Message, ...], *, session_id: str,
                      max_output_tokens: int, timeout_s: float) -> ModelRequest:
    """Build a deterministic ModelRequest: the same messages always produce the
    same request_id, so serialization is reproducible (no wall-clock, no random).
    Target-derived research data is TARGET_CONFIDENTIAL -> local-only; the router
    would refuse to send it to any API provider even if one were registered."""
    basis = json.dumps([(m.role, m.content) for m in messages],
                       sort_keys=False, ensure_ascii=False)
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]
    return ModelRequest(
        request_id=f"ai-{digest}", task_type=TaskType.SECURITY_REASONING,
        classification=DataClassification.TARGET_CONFIDENTIAL,
        session_id=session_id, messages=messages,
        max_tokens=int(max_output_tokens), temperature=0.2, timeout_s=timeout_s)


class LocalAIBrain:
    """Local-only reasoning advisor over the existing provider abstraction."""

    def __init__(self, config: AIBrainConfig, *, transport: HttpTransport | None = None,
                 load_lock=None) -> None:
        self._cfg = config
        self._builder = ResearchContextBuilder(config)
        self._provider = None
        self._router = None
        if config.enabled:
            self._provider = OllamaLocalProvider(
                provider_id=f"ollama-{config.model}", model_name=config.model,
                transport=transport if transport is not None else UrllibTransport(),
                base_url=config.base_url, reasoning_tier=config.reasoning_tier,
                load_lock=load_lock, timeout_s=config.timeout_s)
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

        messages = self._builder.messages(rs, policy, decision,
                                          last_iteration=last_iteration,
                                          rejected_proposals=rejected_proposals)
        context_chars = sum(len(m.content) for m in messages)
        request = serialize_request(
            messages, session_id=rs.session_id,
            max_output_tokens=self._cfg.max_output_tokens, timeout_s=self._cfg.timeout_s)

        routing = self._router.route(request)
        if routing.outcome is not RoutingOutcome.SELECTED:
            return AIResult(status=AIBrainStatus.UNAVAILABLE.value,
                            context_chars=context_chars, detail="no eligible provider")

        try:
            resp = self._provider.generate(request)
        except ProviderTimeout:
            return AIResult(status=AIBrainStatus.TIMEOUT.value, context_chars=context_chars)
        except ModelNotFound:
            return AIResult(status=AIBrainStatus.MODEL_NOT_FOUND.value,
                            context_chars=context_chars)
        except (ProviderUnavailable,):
            return AIResult(status=AIBrainStatus.UNAVAILABLE.value,
                            context_chars=context_chars)
        except (MalformedResponse, ProviderError):
            return AIResult(status=AIBrainStatus.INVALID_RESPONSE.value,
                            context_chars=context_chars)

        output = resp.output_text or ""
        try:
            proposals = parse_proposals(
                output,
                max_proposals=self._cfg.max_proposals_per_consultation,
            )
        except ProposalParseError:
            return AIResult(status=AIBrainStatus.INVALID_RESPONSE.value,
                            provider_id=resp.provider_id, model_id=resp.model_id,
                            latency_ms=resp.latency_ms, context_chars=context_chars,
                            output_chars=len(output), detail="unparseable proposals")

        return AIResult(
            status=AIBrainStatus.AVAILABLE.value, proposals=proposals,
            provider_id=resp.provider_id, model_id=resp.model_id,
            latency_ms=resp.latency_ms, context_chars=context_chars,
            output_chars=len(output))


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
    ) -> None:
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
