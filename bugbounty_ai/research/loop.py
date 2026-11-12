"""Research loop orchestration (Phase 3f / F6).

A thin, deterministic driver over components that already exist. It invents no
gate, no state machine, no executor and no persistence layer of its own:

    attack surface (F4) -> hypotheses (3c engine) -> ranking (F2)
      -> planner (3d/F3) -> ExperimentRunner gate pipeline (3d/3e)
      -> Observation (3e) -> Evidence (3e) -> Critic (F1) -> Synthesis (F5)

Every security decision stays where it already lives. In particular the loop
NEVER calls LabSimulatedExecutor directly -- execution only ever happens inside
ExperimentRunner, so idempotency, emergency/operational state, scope, approval,
budget, resource and the single-use gate clearance all keep their authority.
A blocked or denied experiment yields no observation, no evidence and no
finding; it is recorded as what it was.

The loop is LAB-only: it opens no socket, spawns no process, drives no browser
and calls no model. Ranking order is a suggestion, never permission.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum

from ..budget.limits import BudgetScope
from ..control.states import SessionState
from .attack_surface import TargetSpec
from ..core.actors import Actor
from .execution_semantics import is_security_observation
from .experiment import ExperimentStatus, InvalidActionType
from .graph import NodeKind
from .decision import (
    CRAWL_CLASS, ResearchScheduler, candidate_hypothesis_id, candidate_statement)
from .discovery_queue import (
    DiscoveryQueue, ORIGIN_CROSS, ORIGIN_SAME, STATUS_FETCHED, STATUS_QUEUED,
    STATUS_SKIPPED, canonical_url, same_origin)
from .orchestrator import PlanBlocked, ResearchOrchestrator, ToolSelector
from .runner import RunOutcome
from .states import ResearchSubstate
from .synthesis import SynthesisOutcome

# Deterministic, deliberately small candidate set. These are competing
# explanations for one observed behaviour, not a checklist to run everywhere.
DEFAULT_VULN_CLASSES: tuple[str, ...] = ("IDOR", "BOLA")


class LoopStop(str, Enum):
    NO_CANDIDATES = "NO_CANDIDATES"
    ALL_ATTEMPTED = "ALL_ATTEMPTED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    EMERGENCY_STOP = "EMERGENCY_STOP"
    OPERATIONAL_STATE = "OPERATIONAL_STATE"
    MAX_ITERATIONS = "MAX_ITERATIONS"
    NO_ATTACK_SURFACE = "NO_ATTACK_SURFACE"


@dataclass(frozen=True)
class LoopConfig:
    max_iterations: int = 8
    vuln_classes: tuple[str, ...] = DEFAULT_VULN_CLASSES
    checkpoint_each_iteration: bool = True
    # Step 15 controlled multi-page discovery limits. Small and bounded by
    # default; queue budget is separate from the HTTP body budget.
    max_depth: int = 2
    max_pages: int = 25
    max_candidates: int = 200
    # Step 18: optional override on the AI consultation budget
    max_ai_consultations: int | None = None
    # Step 26: optional multi-action research strategy per hypothesis
    multi_action: bool = False
    # Controlled model-guided labs can require the first consultation to follow
    # the first recorded observation. Defaults preserve historical behavior.
    consult_initial_scoping: bool = True
    # A narrowly scoped candidate-class allowlist for controlled tasks. None
    # preserves the historical validator behavior.
    ai_allowed_vuln_classes: tuple[str, ...] | None = None
    # Discovery-only LAB tasks can retain observations/evidence without turning
    # every fetched page into a vulnerability finding. Default preserves the
    # normal research pipeline.
    synthesize_crawl_findings: bool = True


@dataclass(frozen=True)
class IterationRecord:
    hypothesis_id: str
    experiment_id: str | None = None
    tool_id: str | None = None
    run_outcome: str | None = None
    gate_failed: str | None = None
    observation_id: str | None = None
    evidence_id: str | None = None
    critic_edge: str | None = None
    hypothesis_status: str | None = None
    synthesis_outcome: str | None = None
    finding_id: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class LoopReport:
    stop_reason: LoopStop
    substate: ResearchSubstate
    iterations: tuple[IterationRecord, ...] = field(default_factory=tuple)
    ai_consultations: int = 0

    @property
    def findings(self) -> tuple[str, ...]:
        seen: list[str] = []
        for it in self.iterations:
            if it.finding_id and it.finding_id not in seen:
                seen.append(it.finding_id)
        return tuple(seen)

    @property
    def executed(self) -> int:
        return sum(1 for i in self.iterations if i.run_outcome == RunOutcome.EXECUTED.value)


class ResearchLoop:
    """Drives one session's research cycle. Holds no mutable global state."""

    def __init__(self, session, runner, policy, *, config: LoopConfig | None = None,
                 scope_guard=None, registry=None, ai_brain=None,
                 orchestrator: ResearchOrchestrator | None = None) -> None:
        from ..tools.execution import ExecutionBoundary
        from ..tools.adapter import ToolAdapter
        from ..tools.registry import default_lab_registry

        self._rs = session
        self._runner = runner
        self._policy = policy
        self._cfg = config or LoopConfig()
        self._scope_guard = scope_guard
        self._sid = session.session_id
        self._machine = session.machine
        # Execution goes through the tool control plane, never straight to the
        # runner. The registry is fixed configuration (one LAB tool per
        # action); a caller may inject its own, but there is no fallback path
        # that skips the boundary.
        self._registry = registry if registry is not None else default_lab_registry()
        self._adapter = ToolAdapter(self._registry, session.conn, self._sid,
                                    audit=session.audit)
        self._boundary = ExecutionBoundary(session.conn, self._sid, self._registry,
                                           audit=session.audit)
        # Tool orchestration (Step 9 & 32). The loop defaults to LAB, but allows
        # an injected orchestrator for multi-backend coordination (Step 32).
        if orchestrator is not None:
            self._orchestrator = orchestrator
        else:
            from ..tools.execution_backend import ExecutionBackend
            self._orchestrator = ResearchOrchestrator(
                ToolSelector(self._registry, backend=ExecutionBackend.LAB))
        # Step 15: the controlled discovery queue (dedup, depth, budgets,
        # resumable). Populated from discovery artifacts; never an authority.
        self._queue = DiscoveryQueue(session.conn, self._sid)
        # Step 16: the deterministic research prioritization & reasoning
        # substrate. It decides WHICH open candidate is next and states why;
        # it authorizes nothing (the gate pipeline stays the authority).
        self._scheduler = ResearchScheduler(session.conn, self._sid)
        # Step 17 & 18: optional local AI reasoning advisor. When present and
        # available it proposes read-only research targets that are validated
        # deterministically and seeded as candidates; it authorizes nothing and,
        # when absent/unavailable, the deterministic core runs exactly as before.
        self._ai_brain = ai_brain
        # Step 18: adaptive AI consultation state and bounded rejected tracking
        self._ai_consultation_count: int = 0
        self._ai_consulted_keys: set[tuple] = set()
        self._rejected_proposals: list[str] = []

    @property
    def ai_consultation_count(self) -> int:
        return self._ai_consultation_count

    # --- guards -------------------------------------------------------------

    def _halted(self) -> LoopStop | None:
        """Re-checked at every iteration boundary, before anything is planned
        or run. Reuses the existing kill switch and operational state."""
        if self._machine.kill_switch_engaged():
            return LoopStop.EMERGENCY_STOP
        state = self._machine.state
        if state is SessionState.EMERGENCY_STOPPED:
            return LoopStop.EMERGENCY_STOP
        if state is not SessionState.RUNNING:
            return LoopStop.OPERATIONAL_STATE
        return None

    def _advance(self, dst: ResearchSubstate) -> None:
        """Only ever through the existing substate machine.

        A STOP / PAUSE / EMERGENCY can land between this loop's `_halted()`
        boundary checks, flipping the operational state out of RUNNING while an
        iteration is mid-flight. `ResearchSession.advance` then raises
        OperationalStateError. That is a graceful halt, NOT a loop failure:
        swallow it and let the next `_halted()` check end the run cleanly with
        the right stop reason. (Execution still cannot happen -- the runner's
        emergency/operational gate blocks it independently.) Without this, a
        stop racing an iteration was mis-recorded as a FAILED session.
        """
        from .session import OperationalStateError
        if self._rs.substate is not dst:
            try:
                self._rs.advance(dst)
            except OperationalStateError:
                return

    # --- setup --------------------------------------------------------------

    def _model_surface(self, spec: TargetSpec) -> int:
        """SCOPING -> MODELING: record attack surface via F4 (scope decides)."""
        self._advance(ResearchSubstate.MODELING)
        report = self._rs.attack_surface(scope_guard=self._scope_guard).build(
            spec, self._policy)
        return report.accepted_count

    def _seed_hypotheses(self) -> int:
        """MODELING -> HYPOTHESIZING: competing hypotheses from in-scope
        behaviours, using the existing deterministic engine. No LLM."""
        self._advance(ResearchSubstate.HYPOTHESIZING)
        graph = self._rs.graph()
        engine = self._rs.hypothesis_engine()
        made = 0
        # Stable ordering: natural_key sort, so the same surface always seeds
        # the same hypotheses in the same order.
        behaviours = sorted(graph.nodes(NodeKind.BEHAVIOR), key=lambda n: n.natural_key)
        for node in behaviours:
            label = node.attrs.get("behavior") or node.natural_key
            engine.generate_competing(
                session_id=self._sid, target_ref=node.scope_ref, behavior=label,
                vuln_classes=list(self._cfg.vuln_classes))
            made += len(self._cfg.vuln_classes)
        return made

    # --- Step 17 & 18: local AI advisor (adaptive) --------------------------

    def _consult_ai(self, *, trigger: str = "initial_scoping",
                    last_iteration: IterationRecord | None = None,
                    iteration_index: int = 0) -> None:
        """Consult the local AI brain for read-only research suggestions, then
        validate them deterministically and seed the accepted ones as
        candidates. Fail-closed: any error is audited and the deterministic core
        continues. The model authorizes nothing -- seeded candidates still face
        the full gate pipeline, and priority is decided by the Step 16 substrate.

        Step 18 adaptive consultation:
        - Re-checks operational and emergency status (refuses if halted/paused).
        - Enforces consultation budget (max_ai_consultations).
        - Prevents duplicate consultations on the same trigger / iteration / observation.
        - Provides previous iteration feedback and tracks rejected proposals.
        """
        if self._ai_brain is None:
            return
        # Operational and emergency state check: no AI consultation while paused or stopped
        if self._halted() is not None:
            return

        # Consultation budget enforcement
        max_consultations = (
            self._cfg.max_ai_consultations
            if self._cfg.max_ai_consultations is not None
            else getattr(self._ai_brain.config, "max_consultations", 3)
        )
        if self._ai_consultation_count >= max_consultations:
            return

        # Deduplication identity: (session_id, trigger, iteration_index, exp_id, obs_id)
        obs_id = last_iteration.observation_id if last_iteration else ""
        exp_id = last_iteration.experiment_id if last_iteration else ""
        dedup_key = (self._sid, trigger, iteration_index, exp_id, obs_id)
        if dedup_key in self._ai_consulted_keys:
            return
        self._ai_consulted_keys.add(dedup_key)

        self._ai_consultation_count += 1
        from .ai.brain import ProposalValidator
        try:
            result = self._ai_brain.propose(
                self._rs, self._policy,
                last_iteration=last_iteration,
                rejected_proposals=tuple(self._rejected_proposals),
            )
            audit_details = {**result.audit_details(), "trigger": trigger,
                             "consultation_count": self._ai_consultation_count}
            self._rs.audit.record(Actor.SYSTEM, "ai.call", self._sid, audit_details)
            if not result.proposals:
                return
            proposal_ids = []
            for proposal_index, proposal in enumerate(result.proposals):
                proposal_data = {
                    "vuln_class": proposal.vuln_class,
                    "target_ref": proposal.target_ref,
                    "proposed_action": proposal.proposed_action,
                    "hypothesis_statement": proposal.hypothesis_statement,
                    "rationale": proposal.rationale,
                    "expected_observation": proposal.expected_observation,
                }
                proposal_identity = {
                    "consultation": self._ai_consultation_count,
                    "index": proposal_index,
                    "proposal": proposal_data,
                }
                proposal_ref = hashlib.sha256(json.dumps(
                    proposal_identity, sort_keys=True, ensure_ascii=False,
                    separators=(",", ":")).encode("utf-8")).hexdigest()[:24]
                target_ref_hash = hashlib.sha256(proposal.target_ref.encode("utf-8")).hexdigest()
                proposal_ids.append((proposal, proposal_ref))
                # Model suggestion is logged separately from validation and
                # execution. Raw target/rationale text never enters the audit.
                self._rs.audit.record(Actor.MODEL, "ai.proposal", self._sid, {
                    "proposal_ref": proposal_ref,
                    "target_ref_sha256": target_ref_hash,
                    "vuln_class": proposal.vuln_class[:80],
                    "proposed_action": proposal.proposed_action[:80],
                })
            # A stop can arrive while the provider request is in flight. Keep
            # the received suggestion as evidence, but never seed it after stop.
            if self._halted() is not None:
                for _, proposal_ref in proposal_ids:
                    self._rs.audit.record(Actor.SYSTEM, "ai.proposal.validation", self._sid, {
                        "proposal_ref": proposal_ref,
                        "outcome": "not_applied_session_stopped",
                    })
                return
            allowed_actions = getattr(self._ai_brain.config, "allowed_action_types", None)
            validation = ProposalValidator(
                read_only_only=False,
                allowed_actions=allowed_actions,
                allowed_vuln_classes=(
                    frozenset(self._cfg.ai_allowed_vuln_classes)
                    if self._cfg.ai_allowed_vuln_classes is not None else None
                ),
            ).validate(self._rs, result.proposals, policy=self._policy)
            accepted_ids = list(validation.accepted)
            rejected = list(validation.rejected)
            from .hypothesis import hypothesis_id_for
            from .discovery_queue import canonical_url
            for proposal, proposal_ref in proposal_ids:
                hypothesis_id = None
                try:
                    canonical = canonical_url(proposal.target_ref)
                    if proposal.vuln_class == CRAWL_CLASS:
                        proposed_hypothesis_id = candidate_hypothesis_id(self._sid, canonical)
                    else:
                        statement = (proposal.hypothesis_statement
                                     or f"{canonical} may be vulnerable to {proposal.vuln_class}")
                        proposed_hypothesis_id = hypothesis_id_for(
                            self._sid, canonical, proposal.vuln_class, statement)
                except Exception:
                    proposed_hypothesis_id = None
                if proposed_hypothesis_id in accepted_ids:
                    accepted_ids.remove(proposed_hypothesis_id)
                    outcome, reason = "accepted_as_candidate", None
                    hypothesis_id = proposed_hypothesis_id
                else:
                    rejected_index = next((i for i, item in enumerate(rejected)
                                           if item[0] == proposal.target_ref), None)
                    if rejected_index is not None:
                        _, reason = rejected.pop(rejected_index)
                        outcome = "rejected_by_validator"
                    else:
                        outcome, reason = "not_accepted", "validation_result_unmatched"
                self._rs.audit.record(Actor.SYSTEM, "ai.proposal.validation", self._sid, {
                    "proposal_ref": proposal_ref, "outcome": outcome,
                    "hypothesis_id": hypothesis_id, "reason_code": reason,
                })
            self._rs.audit.record(Actor.SYSTEM, "ai.validation", self._sid,
                                  {**validation.audit_details(), "trigger": trigger})
            for target_ref, reason in validation.rejected:
                rej_entry = f"{target_ref} ({reason})"
                if rej_entry not in self._rejected_proposals:
                    self._rejected_proposals.append(rej_entry)
            if len(self._rejected_proposals) > 25:
                self._rejected_proposals = self._rejected_proposals[-25:]
        except Exception as exc:  # noqa: BLE001 - the advisor must never break the core
            self._rs.audit.record(Actor.SYSTEM, "ai.error", self._sid,
                                  {"error_class": type(exc).__name__, "trigger": trigger})

    # --- candidate selection (Step 16 substrate) ----------------------------

    # --- candidate selection (Step 16 substrate) ----------------------------

    def _next_candidate(self, attempted: set):
        """The next hypothesis to attempt, chosen by the deterministic research
        prioritization substrate (Step 16).

        The substrate builds typed candidates from persisted state, orders them
        deterministically (queued discovery candidates in queue order first,
        then the prioritizer's ranked hypotheses) and returns an explainable
        decision. The chosen candidate is audited and handed to the SAME
        planner -> gate pipeline. A decision is a suggestion about ORDER, never
        permission to run: every candidate still faces the full gate pipeline,
        and the order is independent of the (random) session id.
        """
        decision = self._scheduler.decide(attempted, multi_action=self._cfg.multi_action)
        if decision.selected is None:
            return None
        self._audit_decision(decision)
        hyp = self._rs.hypotheses().get(decision.selected.hypothesis_id)
        if hyp is None:
            return None
        if self._cfg.multi_action:
            return hyp, decision.selected.inputs.action_type
        return hyp

    def _audit_decision(self, decision) -> None:
        """Record WHY this candidate is next. Bounded, structured metadata only:
        hypothesis ids, lane, priority inputs and typed reasons -- never a
        statement, a body, a secret, a severity or a confidence."""
        self._rs.audit.record(
            Actor.SYSTEM, "research.decision", self._sid, decision.audit_details())

    # --- orchestration audit ------------------------------------------------

    def _audit_selected(self, plan) -> None:
        """Record which tool was selected for a hypothesis. Metadata only: no
        command, no argv, no secret -- a raw command cannot exist here."""
        self._rs.audit.record(
            Actor.SYSTEM, "tool.selected", self._sid,
            {"hypothesis_id": plan.hypothesis_id,
             "tool_id": plan.selection.tool_id,
             "action_type": plan.action_type,
             "risk": plan.risk_level.value,
             "approval": plan.approval,
             "matched_capabilities": list(plan.selection.matched_capabilities)})

    def _audit_blocked(self, plan) -> None:
        """Record that a hypothesis could not be planned, and why. A stable
        reason code, never a raw exception."""
        self._rs.audit.record(
            Actor.SYSTEM, "experiment.blocked", self._sid,
            {"hypothesis_id": plan.hypothesis_id,
              "reason_code": plan.reason_code,
              "action_type": plan.action_type})

    # --- one iteration ------------------------------------------------------

    def _iterate(self, hypothesis, action_type: str | None = None) -> IterationRecord:
        from ..scope.guard import Target
        from ..tools.adapter import ToolBindingError
        from ..tools.execution import ExecutionRequest, ExecutionRequestError

        self._advance(ResearchSubstate.PLANNING)

        def abort(note: str) -> IterationRecord:
            """Fail closed: walk the substates without touching the executor."""
            self._advance(ResearchSubstate.EXPERIMENTING)
            self._advance(ResearchSubstate.ANALYZING)
            return IterationRecord(hypothesis_id=hypothesis.hypothesis_id, note=note)

        # Tool orchestration (Step 9): deterministic capability match, typed and
        # fail-closed. The orchestrator picks the same tool the loop always did
        # (registry order, first eligible), now with a stated reason and backend
        # awareness. A selection is metadata, never permission -- the chosen
        # tool still faces every downstream gate.
        plan = self._orchestrator.plan(hypothesis, target_ref=hypothesis.target_ref, action_type=action_type)
        if isinstance(plan, PlanBlocked):
            self._audit_blocked(plan)
            return abort(f"{plan.reason_code}:{plan.action_type}")

        selection = plan.selection
        self._audit_selected(plan)
        try:
            binding = self._adapter.resolve(selection.tool_id, selection.action_type)
            experiment = self._adapter.prepare_experiment(
                binding, hypothesis=hypothesis, target_ref=hypothesis.target_ref,
                auth=self._policy.authorization(), action_type=action_type)
        except (InvalidActionType, ToolBindingError) as exc:
            return abort(f"binding_refused:{type(exc).__name__}")
        self._adapter.record_binding(binding, experiment)

        self._advance(ResearchSubstate.EXPERIMENTING)
        target = Target.from_url(hypothesis.target_ref)
        request = ExecutionRequest(
            session_id=self._sid, experiment_id=experiment.experiment_id,
            tool_id=binding.tool_id, action_type=experiment.action_type,
            target_ref=experiment.target_ref)
        try:
            # Through the boundary, never straight to the runner: the boundary
            # re-validates the tool/binding/experiment triple, then the runner's
            # seven gates decide whether anything executes.
            exec_scopes: list[tuple[BudgetScope, str]] = [(BudgetScope.SESSION, self._sid)]
            if self._policy and getattr(self._policy, "program", None):
                exec_scopes.insert(0, (BudgetScope.PROGRAM, self._policy.program))
            result = self._boundary.submit(
                request, runner=self._runner, target=target, policy=self._policy,
                scopes=exec_scopes)
        except (ExecutionRequestError, InvalidActionType) as exc:
            self._advance(ResearchSubstate.ANALYZING)
            return IterationRecord(
                hypothesis_id=hypothesis.hypothesis_id,
                experiment_id=experiment.experiment_id, tool_id=binding.tool_id,
                note=f"execution_refused:{type(exc).__name__}")

        self._advance(ResearchSubstate.ANALYZING)
        record = IterationRecord(
            hypothesis_id=hypothesis.hypothesis_id, experiment_id=experiment.experiment_id,
            tool_id=binding.tool_id, run_outcome=result.outcome.value,
            gate_failed=result.gate_failed, observation_id=result.observation_id)

        # A blocked / denied / duplicate run produces NOTHING downstream. It is
        # never rewritten into a successful observation.
        if result.outcome is not RunOutcome.EXECUTED or not result.observation_id:
            return record

        observation = self._rs.observations().get(result.observation_id)
        if observation is None:                 # defensive: never fabricate one
            return record

        # EXECUTION SUCCESS != SECURITY OBSERVATION. A process that merely ran
        # (e.g. a placeholder guest program) yields no security signal, so the
        # iteration stops here: no Evidence, no critic edge, no synthesis and no
        # hypothesis movement. The execution itself is still recorded honestly.
        if not is_security_observation(observation):
            return IterationRecord(
                hypothesis_id=hypothesis.hypothesis_id,
                experiment_id=experiment.experiment_id, tool_id=binding.tool_id,
                run_outcome=result.outcome.value, gate_failed=result.gate_failed,
                observation_id=observation.observation_id,
                note="execution_success_no_observation")

        evidence = self._rs.evidence().create_from_observation(observation)
        assessment = self._rs.critic().assess(observation.observation_id,
                                              evidence.evidence_id)

        self._advance(ResearchSubstate.VALIDATING)
        if hypothesis.vuln_class == CRAWL_CLASS and not self._cfg.synthesize_crawl_findings:
            return IterationRecord(
                hypothesis_id=hypothesis.hypothesis_id,
                experiment_id=experiment.experiment_id, tool_id=binding.tool_id,
                run_outcome=result.outcome.value, gate_failed=result.gate_failed,
                observation_id=observation.observation_id,
                evidence_id=evidence.evidence_id,
                critic_edge=assessment.edge_kind,
                hypothesis_status=assessment.status_after.value,
                note="crawl_observation_recorded_without_finding_synthesis")
        synthesis = self._rs.synthesizer().synthesize(
            hypothesis_id=hypothesis.hypothesis_id,
            observation_id=observation.observation_id,
            evidence_id=evidence.evidence_id)

        return IterationRecord(
            hypothesis_id=hypothesis.hypothesis_id, experiment_id=experiment.experiment_id,
            tool_id=binding.tool_id, run_outcome=result.outcome.value,
            gate_failed=result.gate_failed,
            observation_id=observation.observation_id, evidence_id=evidence.evidence_id,
            critic_edge=assessment.edge_kind,
            hypothesis_status=assessment.status_after.value,
            synthesis_outcome=synthesis.outcome.value, finding_id=synthesis.finding_id)

    # --- controlled multi-page discovery (Step 15) --------------------------

    def _expand_crawl(self, hypothesis, record: IterationRecord) -> None:
        """After a page is fetched, enqueue its same-origin discoveries and seed
        a hypothesis for each new one -- bounded by depth / pages / candidates,
        deduplicated by canonical URL. Cross-origin and out-of-budget candidates
        are recorded (for honest counts) but never fetched. This grants nothing:
        every seeded candidate still faces the full gate pipeline.
        """
        target = self._rs.target
        if not target:                       # no authoritative origin: single page
            return
        src_url = canonical_url(hypothesis.target_ref)
        executed = (record.run_outcome == RunOutcome.EXECUTED.value
                    and record.observation_id is not None)
        if not executed:
            # A queued candidate the gates blocked (or that failed) is recorded
            # as skipped -- it was never fetched. The initial target is not in
            # the queue, so this only touches real candidates.
            if self._queue.has(src_url):
                self._queue.mark(src_url, STATUS_SKIPPED,
                                 reason=record.gate_failed or "not_executed")
            return

        src_depth = self._queue.depth_of(src_url)
        if src_depth is None:                # the initial target, at depth 0
            self._queue.enqueue(src_url, origin=ORIGIN_SAME, depth=0,
                                source_artifact_id=None, status=STATUS_FETCHED)
            src_depth = 0
        else:
            self._queue.mark(src_url, STATUS_FETCHED)

        if src_depth >= self._cfg.max_depth:
            return                           # children would exceed max_depth
        if self._queue.committed_count() >= self._cfg.max_pages:
            return                           # page budget reached

        from .artifact import WebArtifactStore, KIND_DISCOVERY, KIND_RESPONSE
        store = WebArtifactStore(self._rs.conn, self._sid)
        by_exp = store.by_experiment(record.experiment_id)
        discovery = next((a for a in by_exp if a.kind == KIND_DISCOVERY), None)
        if discovery is None:
            return
        source_artifact = next((a.artifact_id for a in by_exp
                                if a.kind == KIND_RESPONSE), None)
        endpoints = list((discovery.summary or {}).get("endpoint_candidates", []))
        child_depth = src_depth + 1
        for raw in endpoints:                # deterministic parser order
            canon = canonical_url(raw)
            if self._queue.has(canon):
                continue                     # deduplicated across pages
            if not same_origin(canon, target):
                self._queue.enqueue(canon, origin=ORIGIN_CROSS, depth=child_depth,
                                    source_artifact_id=source_artifact,
                                    status=STATUS_SKIPPED, reason="cross_origin")
                continue
            if (self._queue.total_count() >= self._cfg.max_candidates
                    or self._queue.committed_count() >= self._cfg.max_pages):
                self._queue.enqueue(canon, origin=ORIGIN_SAME, depth=child_depth,
                                    source_artifact_id=source_artifact,
                                    status=STATUS_SKIPPED, reason="budget")
                continue
            self._queue.enqueue(canon, origin=ORIGIN_SAME, depth=child_depth,
                                source_artifact_id=source_artifact,
                                status=STATUS_QUEUED)
            self._seed_candidate_hypothesis(canon)

    def _seed_candidate_hypothesis(self, url: str) -> None:
        """Create a PUBLIC_RESOURCE hypothesis (observe.response) for a queued
        candidate, so the existing loop fetches it read-only through the gates.
        Deterministic id (shared with the Step 16 substrate): the same URL
        yields the same hypothesis, never a duplicate."""
        from .decision import CRAWL_CLASS
        from .hypothesis import Hypothesis
        self._rs.hypotheses().create(Hypothesis(
            hypothesis_id=candidate_hypothesis_id(self._sid, url),
            session_id=self._sid, vuln_class=CRAWL_CLASS,
            statement=candidate_statement(url), target_ref=url))

    # --- driver -------------------------------------------------------------

    def run(self, spec: TargetSpec | None = None) -> LoopReport:
        """Run until a deterministic terminal condition.

        `spec` seeds the attack surface on a fresh session; on resume the
        existing substate is honoured and setup is not repeated.
        """
        halted = self._halted()
        if halted is not None:
            return LoopReport(halted, self._rs.substate,
                              ai_consultations=self._ai_consultation_count)

        # Setup runs only while the session is still before HYPOTHESIZING, so a
        # resumed session neither re-models the surface nor re-seeds hypotheses.
        if self._rs.substate is ResearchSubstate.SCOPING:
            if spec is not None:
                if self._model_surface(spec) == 0:
                    return LoopReport(LoopStop.NO_ATTACK_SURFACE, self._rs.substate,
                                      ai_consultations=self._ai_consultation_count)
            else:
                self._advance(ResearchSubstate.MODELING)
            self._seed_hypotheses()
            if self._cfg.consult_initial_scoping:
                self._consult_ai(trigger="initial_scoping", iteration_index=0)

        iterations: list[IterationRecord] = []
        # Step 25/26: Seed attempted with completed candidates.
        # In single-action mode (Step 25), any completed experiment excludes the hypothesis.
        # In multi-action mode (Step 26), only hypotheses whose entire strategy actions
        # are completed are pre-excluded; others continue to subsequent actions.
        if self._cfg.multi_action:
            completed_hyps = {
                h.hypothesis_id
                for h in self._rs.hypotheses().all()
                if self._scheduler.all_actions_completed(h)
            }
            attempted: set = set(completed_hyps)
        else:
            completed_hyps = {
                exp.hypothesis_id
                for exp in self._rs.experiments().all()
                if exp.status is ExperimentStatus.COMPLETED
            }
            attempted = set(completed_hyps)
        stop = LoopStop.MAX_ITERATIONS

        for iter_idx in range(self._cfg.max_iterations):
            halted = self._halted()
            if halted is not None:
                stop = halted
                break

            if self._rs.substate is not ResearchSubstate.HYPOTHESIZING:
                self._advance(ResearchSubstate.HYPOTHESIZING)

            candidate_res = self._next_candidate(attempted)
            if candidate_res is None:
                stop = LoopStop.ALL_ATTEMPTED if iterations else LoopStop.NO_CANDIDATES
                break

            if self._cfg.multi_action:
                hypothesis, selected_action = candidate_res
                attempted.add((hypothesis.hypothesis_id, selected_action))
                record = self._iterate(hypothesis, action_type=selected_action)
            else:
                hypothesis = candidate_res
                attempted.add(hypothesis.hypothesis_id)
                record = self._iterate(hypothesis)
            iterations.append(record)
            # Step 15: turn same-origin discoveries into new candidates.
            self._expand_crawl(hypothesis, record)

            if record.run_outcome == RunOutcome.EXHAUSTED.value:
                stop = LoopStop.BUDGET_EXHAUSTED
                self._rs.mark_exhausted(reason="budget")
                break

            # Close the cycle through the existing machine: VALIDATING ->
            # CONSOLIDATING -> HYPOTHESIZING, or ANALYZING -> HYPOTHESIZING.
            if self._rs.substate is ResearchSubstate.VALIDATING:
                self._advance(ResearchSubstate.CONSOLIDATING)

            # Step 18: Adaptive AI consultation after observation / critic
            if record.observation_id and record.critic_edge:
                self._consult_ai(
                    trigger="after_critic_result",
                    last_iteration=record,
                    iteration_index=iter_idx + 1,
                )
            elif record.observation_id:
                self._consult_ai(
                    trigger="after_observation",
                    last_iteration=record,
                    iteration_index=iter_idx + 1,
                )

            if self._cfg.checkpoint_each_iteration and self._halted() is None:
                self._rs.checkpoint(reason="loop_iteration")

        return LoopReport(stop, self._rs.substate, tuple(iterations),
                          ai_consultations=self._ai_consultation_count)
