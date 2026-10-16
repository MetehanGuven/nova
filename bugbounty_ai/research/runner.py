"""Experiment runner: the safety-gate pipeline (spec 3d).

Enforces, in a fixed deterministic order, BEFORE the executor is ever called:

    0. idempotency        (already executed -> return prior result, no executor)
    1. emergency / operational (kill switch / not RUNNING -> BLOCKED)
    2. authorization / scope   (stale -> BLOCKED; DENIED -> BLOCKED; ambiguous -> REQUIRE_HUMAN)
    3. approval               (required but not granted -> REQUIRE_HUMAN)
    4. budget                 (exhausted -> BLOCKED)
    5. resource governor      (CRITICAL -> BLOCKED)
    6. executor               (only if EVERY gate above passed)

If any gate fails, the executor is NOT called. There is no model-confidence input
to this pipeline at all, so no gate can be bypassed by confidence. Emergency stop
and the resource governor are handled separately and never conflated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from ..approval.gate import ApprovalGate
from ..budget.store import BudgetStore
from ..budget.usage import Usage
from ..control.states import SessionState
from ..core.actors import Actor
from ..scope.authorization import AuthorizationContext
from ..scope.guard import ScopeGuard, ScopeVerdict, Target
from ..scope.program import ProgramPolicy
from ..scope.rules_compiler import verify_policy_toctou
from .executor import ExperimentExecutor
from .experiment import Experiment, ExperimentStatus, ExperimentStore
from .observation import ObservationStore


class RunOutcome(str, Enum):
    EXECUTED = "EXECUTED"
    DUPLICATE = "DUPLICATE"
    BLOCKED = "BLOCKED"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"
    EXHAUSTED = "EXHAUSTED"


@dataclass(frozen=True)
class RunResult:
    outcome: RunOutcome
    experiment_status: ExperimentStatus
    result_ref: str | None = None
    gate_failed: str | None = None
    reasons: tuple[str, ...] = field(default_factory=tuple)
    observation_id: str | None = None


class ExperimentRunner:
    def __init__(
        self,
        *,
        conn,
        session_id: str,
        machine,
        scope_guard: ScopeGuard,
        approval_gate: ApprovalGate,
        budget_store: BudgetStore,
        resource_governor,
        executor: ExperimentExecutor | None = None,
        experiment_store: ExperimentStore | None = None,
        observation_store: ObservationStore | None = None,
    ) -> None:
        self._conn = conn
        self._sid = session_id
        self._machine = machine
        self._scope = scope_guard
        self._approval = approval_gate
        self._budget = budget_store
        self._resource = resource_governor
        # The default LAB executor. LabControlledToolExecutor is the controlled
        # path: it enforces F3's typed-action allowlist and session/persistence
        # consistency before delegating to the one simulation primitive
        # (LabSimulatedExecutor), which stays available for direct/compat use
        # but is no longer what the default research path runs. Injection is
        # still honoured, so tests and future real executors just pass their own.
        # Imported lazily to keep research/ from importing tools/ at module load.
        if executor is None:
            from ..tools.lab_executor import LabControlledToolExecutor
            executor = LabControlledToolExecutor(conn=conn, session_id=session_id)
        self._executor = executor
        self._store = experiment_store or ExperimentStore(
            conn, session_id, kill_switch=machine.kill_switch_engaged)
        self._observations = observation_store or ObservationStore(conn, session_id)
        self._audit = machine.audit

    def _audit_gate(self, experiment_id: str, gate: str, result: str, extra: dict | None = None) -> None:
        details = {"experiment_id": experiment_id, "gate": gate, "result": result}
        if extra:
            details.update(extra)
        self._audit.record(Actor.SYSTEM, "experiment.gate", self._sid, details)

    def _existing_observation_id(self, x: Experiment) -> str | None:
        obs = self._observations.by_idempotency_key(x.idempotency_key)
        return obs.observation_id if obs else None

    def _fail(self, x: Experiment, status: ExperimentStatus, outcome: RunOutcome,
              gate: str, reasons: list[str]) -> RunResult:
        # Move to GATE_CHECKING (if needed) then to the failure state, so the
        # lifecycle stays deterministic and the executor is never reached.
        if self._store.get(x.experiment_id).status is ExperimentStatus.GATE_CHECKING:
            self._store.transition(x.experiment_id, status)
        self._audit_gate(x.experiment_id, gate, outcome.value, {"reasons": reasons})
        return RunResult(outcome, status, gate_failed=gate, reasons=tuple(reasons))

    def run(
        self,
        experiment: Experiment,
        *,
        target: Target,
        policy: ProgramPolicy,
        scopes: list,
        current_auth: AuthorizationContext | None = None,
    ) -> RunResult:
        policy_auth = policy.authorization()
        current_auth = current_auth or policy_auth
        # Ensure the experiment exists in the store.
        if self._store.get(experiment.experiment_id) is None:
            self._store.create(experiment)
        x = self._store.get(experiment.experiment_id)

        # 0) Idempotency -- already executed (this run or before a crash).
        if x.status is ExperimentStatus.COMPLETED:
            return RunResult(RunOutcome.DUPLICATE, x.status, result_ref=x.result_ref,
                             observation_id=self._existing_observation_id(x))
        if self._machine.checkpoints.is_operation_done(x.idempotency_key):
            return RunResult(RunOutcome.DUPLICATE, x.status, result_ref=x.result_ref,
                             reasons=("operation_already_done",),
                             observation_id=self._existing_observation_id(x))

        # Enter gate-checking (from PLANNED / BLOCKED / REQUIRE_HUMAN / FAILED).
        if x.status is not ExperimentStatus.GATE_CHECKING:
            self._store.transition(x.experiment_id, ExperimentStatus.GATE_CHECKING)

        # 1) Emergency / operational state.
        if self._machine.kill_switch_engaged() or self._machine.state is SessionState.EMERGENCY_STOPPED:
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "emergency", ["emergency_stop_engaged"])
        if self._machine.state is not SessionState.RUNNING:
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "operational", [f"state={self._machine.state.value}"])

        # 2) Authorization / scope. Stale/TOCTOU first, then user attestation, action permissions, ScopeGuard.
        if (x.scope_version != policy_auth.scope_version
                or x.policy_version != policy_auth.policy_version
                or x.authorization_source != policy_auth.authorization_source
                or x.scope_version != current_auth.scope_version
                or x.policy_version != current_auth.policy_version
                or x.authorization_source != current_auth.authorization_source
                or not verify_policy_toctou(policy, x.policy_version, x.policy_hash)):
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "scope", ["stale_authorization"])
        # Caller-supplied context can detect staleness, never widen the active policy.
        if not policy_auth.has_explicit_user_authorization() or not current_auth.has_explicit_user_authorization():
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "scope", ["unauthorized_no_user_attestation"])
        if not policy_auth.action_permitted(x.action_type) or not current_auth.action_permitted(x.action_type):
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "scope", ["action_forbidden_by_policy", f"action={x.action_type}"])
        # Check the destination actually carried to the executor, not a benign decoy.
        ref = x.target_ref or ''
        if ref.startswith(('http://', 'https://')):
            actual = Target.from_url(ref)
            matches = (actual.scheme,actual.host,actual.port,actual.path) == (target.scheme,target.host,target.port,target.path)
        else:
            matches = x.action_type == 'system.network_summary' or ref.lower().rstrip('.') == target.host.lower().rstrip('.')
        if not matches:
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "scope", ["execution_target_mismatch"])
        decision = self._scope.check(target, policy, session_id=self._sid)
        if decision.verdict is ScopeVerdict.DENIED:
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "scope", ["scope_denied", *decision.reasons])
        if decision.verdict is ScopeVerdict.REQUIRE_HUMAN:
            return self._fail(x, ExperimentStatus.REQUIRE_HUMAN, RunOutcome.REQUIRE_HUMAN,
                              "scope", ["scope_require_human", *decision.reasons])

        # 3) Approval.
        if x.requires_approval and not self._approval.is_approved(x.experiment_id):
            return self._fail(x, ExperimentStatus.REQUIRE_HUMAN, RunOutcome.REQUIRE_HUMAN,
                              "approval", ["approval_required"])

        # 4) Budget.
        budget_decision = self._budget.reserve(scopes)
        if not budget_decision.granted:
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.EXHAUSTED,
                              "budget", ["budget_exhausted", budget_decision.outcome.value])

        # 5) Resource governor (separate from emergency stop).
        verdict = self._resource.verdict()
        if verdict.is_critical:
            return self._fail(x, ExperimentStatus.BLOCKED, RunOutcome.BLOCKED,
                              "resource", ["resource_critical", *verdict.reasons])
        self._store.set_fields(x.experiment_id, resource_decision=verdict.level.value)

        # 6) All gates passed -> execute exactly once (idempotency guarded).
        newly = self._machine.checkpoints.record_operation(self._sid, x.idempotency_key)
        if not newly:
            return RunResult(RunOutcome.DUPLICATE, self._store.get(x.experiment_id).status,
                             result_ref=self._store.get(x.experiment_id).result_ref,
                             reasons=("operation_already_done",),
                             observation_id=self._existing_observation_id(x))

        # Durable proof that gates 1-5 passed for THIS experiment. It is the
        # only key to EXECUTING, and it is spent by the transition below.
        try:
            self._store.grant_gate_clearance(x.experiment_id)
            self._store.transition(x.experiment_id, ExperimentStatus.EXECUTING)
        except Exception as exc:
            # The durable operation ledger and charged call remain conservative.
            # No automatic refund or replay if clearance consumption is uncertain.
            self._audit_gate(x.experiment_id, "clearance", "FAILED",
                             {"error_category": type(exc).__name__})
            return RunResult(RunOutcome.BLOCKED, self._store.get(x.experiment_id).status,
                             gate_failed="clearance", reasons=("clearance_error",))
        self._audit_gate(x.experiment_id, "executor", "EXECUTING")
        try:
            result = self._executor.execute(x)
        except Exception as exc:  # noqa: BLE001 - categorise, don't store raw trace
            self._store.transition(x.experiment_id, ExperimentStatus.FAILED)
            self._audit_gate(x.experiment_id, "executor", "FAILED",
                             {"error_category": type(exc).__name__})
            return RunResult(RunOutcome.BLOCKED, ExperimentStatus.FAILED,
                             gate_failed="executor", reasons=("executor_error",))

        self._store.set_fields(x.experiment_id, result_ref=result.observation_key)

        # Persist the observation BEFORE declaring the experiment COMPLETED: an
        # experiment that produced no durable observation must never look like a
        # success. Failure here mirrors the executor-error path exactly (FAILED +
        # audited + no budget commit); the idempotency ledger entry stays, so a
        # retry is refused as DUPLICATE just as it is for an executor error --
        # the side effect may already have happened (spec 9).
        try:
            observation = self._observations.create_from_result(
                self._store.get(x.experiment_id), result)
        except Exception as exc:  # noqa: BLE001 - categorise, don't store raw trace
            self._store.transition(x.experiment_id, ExperimentStatus.FAILED)
            self._audit_gate(x.experiment_id, "observation", "FAILED",
                             {"error_category": type(exc).__name__})
            return RunResult(RunOutcome.BLOCKED, ExperimentStatus.FAILED,
                             gate_failed="observation", reasons=("observation_error",))

        self._store.transition(x.experiment_id, ExperimentStatus.COMPLETED)
        self._budget.commit(scopes, Usage.unknown())  # experiments: call-count only
        self._audit_gate(x.experiment_id, "executor", "COMPLETED",
                         {"result_ref": result.observation_key,
                          "observation_id": observation.observation_id})
        return RunResult(RunOutcome.EXECUTED, ExperimentStatus.COMPLETED,
                         result_ref=result.observation_key,
                         observation_id=observation.observation_id)
