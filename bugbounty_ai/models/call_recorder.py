"""Call recorder: orchestration (spec 2d/1-3,10-13).

Ties together routing (2b), budget (2d), model-call persistence (2d), and the
hash-chained audit log (Phase 1). It does NOT call any real provider -- the
provider invocation is passed in as an opaque callable, so this layer stays
provider-agnostic and no external integration lands before phase 2e (2d/11,18).

Ordering per call:
  route -> reserve budget -> open row(RESERVED) -> start -> invoke -> commit
Every step writes redacted, opaque metadata to model_calls and the audit log.
Never writes prompts, responses, secrets, API keys, or error traces (2d/2,3,10).

Concurrency:
  * Budget reservation is cross-process atomic in BudgetStore (SQLite).
  * Audit appends are serialized by a process-local lock so the hash chain
    stays intact within this process (2d/15). Cross-process audit serialization
    is a documented limitation, unchanged from Phase 1's single-writer model.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from ..budget.governor import BudgetOutcome
from ..budget.limits import BudgetScope
from ..budget.store import BudgetStore
from ..budget.usage import Usage
from ..core.actors import Actor
from ..persistence.audit import AuditLog
from ..persistence.model_calls import ModelCallStore, make_call_id
from .messages import ModelRequest
from .router import ModelRouter, RoutingOutcome

# provider_invoke(request, provider_id) -> (Usage, latency_ms). May raise.
ProviderInvoke = Callable[[ModelRequest, str], tuple[Usage, float]]


class ErrorCategory(str, Enum):
    NONE = "NONE"
    NO_ELIGIBLE_PROVIDER = "NO_ELIGIBLE_PROVIDER"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    TIMEOUT = "TIMEOUT"
    PROVIDER_ERROR = "PROVIDER_ERROR"


class CallStatus(str, Enum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class CallResult:
    call_id: str
    status: CallStatus
    routing_outcome: str
    budget_outcome: str
    provider_id: str | None
    usage_known: bool
    error_category: str
    # Opaque scope keys charged, for traceability -- no payloads.
    scopes: tuple[tuple[str, str], ...] = field(default_factory=tuple)


def _classify_exception(exc: BaseException) -> ErrorCategory:
    # Coarse categories ONLY. The exception message/trace is never stored.
    if isinstance(exc, TimeoutError):
        return ErrorCategory.TIMEOUT
    return ErrorCategory.PROVIDER_ERROR


class CallRecorder:
    def __init__(
        self,
        audit: AuditLog,
        call_store: ModelCallStore,
        budget: BudgetStore,
        router: ModelRouter,
    ) -> None:
        self._audit = audit
        self._calls = call_store
        self._budget = budget
        self._router = router
        self._audit_lock = threading.Lock()

    def _audit_record(self, action: str, session_id: str | None, details: dict) -> None:
        with self._audit_lock:
            self._audit.record(Actor.MODEL, action, session_id, details)

    def process(
        self,
        request: ModelRequest,
        *,
        program: str | None,
        task_id: str | None,
        scopes: list[tuple[BudgetScope, str]],
        provider_invoke: ProviderInvoke,
    ) -> CallResult:
        call_id = make_call_id(request.session_id, task_id, request.request_id)
        scope_pairs = tuple((s.value, k) for s, k in scopes)

        # 1) routing (data egress + capability). No provider name from caller.
        decision = self._router.route(request)
        if decision.outcome is RoutingOutcome.NO_ELIGIBLE_PROVIDER:
            self._calls.open(
                call_id,
                session_id=request.session_id, task_id=task_id, program=program,
                task_type=request.task_type.value, classification=request.classification.value,
                provider_id=None, model_id=None,
                routing_outcome=decision.outcome.value, budget_decision="NOT_EVALUATED",
                status="FAILED",
            )
            self._calls.fail(call_id, error_category=ErrorCategory.NO_ELIGIBLE_PROVIDER.value)
            self._audit_record(
                "model.call.no_provider", request.session_id,
                {"call_id": call_id, "task_type": request.task_type.value,
                 "classification": request.classification.value,
                 "routing_outcome": decision.outcome.value},
            )
            return CallResult(call_id, CallStatus.FAILED, decision.outcome.value,
                              "NOT_EVALUATED", None, False,
                              ErrorCategory.NO_ELIGIBLE_PROVIDER.value, scope_pairs)

        provider_id = decision.provider_id

        # 2) budget reservation (atomic, hierarchical, concurrency-safe).
        budget_decision = self._budget.reserve(scopes)
        if not budget_decision.granted:
            self._calls.open(
                call_id,
                session_id=request.session_id, task_id=task_id, program=program,
                task_type=request.task_type.value, classification=request.classification.value,
                provider_id=provider_id, model_id=None,
                routing_outcome=decision.outcome.value,
                budget_decision=budget_decision.outcome.value, status="FAILED",
            )
            self._calls.fail(call_id, error_category=ErrorCategory.BUDGET_EXHAUSTED.value)
            self._audit_record(
                "model.call.budget_exhausted", request.session_id,
                {"call_id": call_id, "provider_id": provider_id,
                 "budget_decision": budget_decision.outcome.value,
                 "scopes": [list(p) for p in scope_pairs]},
            )
            return CallResult(call_id, CallStatus.FAILED, decision.outcome.value,
                              budget_decision.outcome.value, provider_id, False,
                              ErrorCategory.BUDGET_EXHAUSTED.value, scope_pairs)

        # 3) open + start
        self._calls.open(
            call_id,
            session_id=request.session_id, task_id=task_id, program=program,
            task_type=request.task_type.value, classification=request.classification.value,
            provider_id=provider_id, model_id=None,
            routing_outcome=decision.outcome.value,
            budget_decision=budget_decision.outcome.value, status="RESERVED",
        )
        self._audit_record(
            "model.call.reserved", request.session_id,
            {"call_id": call_id, "provider_id": provider_id,
             "task_type": request.task_type.value,
             "classification": request.classification.value,
             "budget_decision": budget_decision.outcome.value},
        )
        self._calls.mark_started(call_id)

        # 4) invoke provider (opaque callable; NOT a real integration here)
        started = time.monotonic()
        try:
            usage, latency_ms = provider_invoke(request, provider_id)
        except BaseException as exc:  # noqa: BLE001 - categorise, never store trace
            category = _classify_exception(exc)
            latency_ms = (time.monotonic() - started) * 1000.0
            self._calls.fail(call_id, error_category=category.value, latency_ms=latency_ms)
            # Attempt already counted at reserve; record unknown usage.
            self._budget.commit(scopes, Usage.unknown())
            self._audit_record(
                "model.call.failed", request.session_id,
                {"call_id": call_id, "provider_id": provider_id,
                 "error_category": category.value},  # coarse only
            )
            return CallResult(call_id, CallStatus.FAILED, decision.outcome.value,
                              budget_decision.outcome.value, provider_id, False,
                              category.value, scope_pairs)

        # 5) success -> persist usage (known or explicitly unknown) + commit budget
        self._calls.complete(call_id, usage=usage, latency_ms=latency_ms)
        self._budget.commit(scopes, usage)
        details = {
            "call_id": call_id, "provider_id": provider_id,
            "task_type": request.task_type.value,
            "classification": request.classification.value,
            "status": "COMPLETED", "usage_known": usage.known,
            "budget_decision": budget_decision.outcome.value,
            "routing_outcome": decision.outcome.value,
        }
        if usage.known:
            details["tokens"] = usage.tokens
            details["cost"] = usage.cost
        details["latency_ms"] = latency_ms
        self._audit_record("model.call.completed", request.session_id, details)
        return CallResult(call_id, CallStatus.COMPLETED, decision.outcome.value,
                          budget_decision.outcome.value, provider_id, usage.known,
                          ErrorCategory.NONE.value, scope_pairs)
