"""NovaApplicationService -- the only engine-facing surface a UI may call.

Read-only facade for MVP step 2. It maps existing engine stores onto the step-1
DTOs and returns nothing else: no store, no domain object, no database
connection, no executor, no credential, no engine enum. A UI holding a result
from this service has no reference it can walk back into the engine.

It deliberately does NOT:

* start, stop or emergency-stop anything (step 4 wires those commands);
* run ResearchLoop, build a runner, or touch an executor/credential/vmrun;
* open a thread, a socket, a subprocess or an event loop;
* introduce a new persistence API -- every read goes through the existing
  session-scoped stores or a direct read of an existing table.

Session isolation: every store is constructed for ONE session id, and each
store's own SQL is already `WHERE session_id = ?`. The service never builds a
store for a second session inside one call, so another session's rows cannot
appear in a result.

Two fields have no home in persistence and are therefore honest about it:

* `backend` is runtime wiring (which executor a runner was built with), not a
  stored column -- `sessions.mode` is the LAB / AUTHORIZED_BUG_BOUNTY safety
  mode, a different concept. It is injected once at construction.
* `stop_reason` is a LoopStop outcome produced by a run, not a column, so it is
  None here; the step-4 worker supplies it.
"""
from __future__ import annotations

import sqlite3

from ..research.execution_semantics import classify_observation
from ..research.graph import EdgeKind, NodeKind
from ..tools.execution_backend import ExecutionBackend
from .commands import (
    CreateResearch, EmergencyStop, StartResearch, StopResearch, validate_session_id)
from .worker import ResearchWorker, WorkerStatus
from .dto import (
    AIBrainStatusDTO,
    ArtifactDTO,
    AttackSurfaceItemDTO,
    DiscoveryQueueStatsDTO,
    DiscoveryFormDTO,
    DiscoveryFormFieldDTO,
    DiscoverySummaryDTO,
    ExperimentDTO,
    FindingDTO,
    HypothesisDTO,
    NextActionDTO,
    ObservationDTO,
    ResearchSnapshotDTO,
    ResearchSummaryDTO,
)

# The graph holds research nodes (HYPOTHESIS/EXPERIMENT/OBSERVATION/...) as well
# as surface nodes. Only these belong in an "attack surface" view.
_SURFACE_KINDS = (NodeKind.PROGRAM, NodeKind.ASSET, NodeKind.APPLICATION,
                  NodeKind.ENDPOINT, NodeKind.BEHAVIOR, NodeKind.PARAMETER)


class ApplicationServiceError(RuntimeError):
    """The service refused a request. Carries no engine object."""


class UnknownSessionError(ApplicationServiceError, KeyError):
    """No such session. Subclasses KeyError so the engine's own error model
    still applies to callers that catch it."""


class NovaApplicationService:
    def load_chat_archive(self):
        from ..persistence.chat import ChatStore
        # A stopped backend never resumes historical proposals or interrupted jobs.
        from .research_report import finish_campaign
        from .worker import WorkerStatus
        for row in self._conn.execute("SELECT DISTINCT session_id FROM chat_tasks WHERE status='RUNNING' AND capability='program.research_campaign'").fetchall():
            if self._worker is None or not self._worker.is_running(row[0]):
                finish_campaign(self._conn, self._settings, row[0], WorkerStatus(row[0], False, error_category="BackendInterrupted"))
        return ChatStore(self._conn).load()

    def save_chat_archive(self, archive):
        from ..persistence.chat import ChatStore
        ChatStore(self._conn).save(archive)

    """Application-level facade. Holds wiring, never research state."""

    def __init__(self, conn: sqlite3.Connection, settings,
                 *, backend: ExecutionBackend = ExecutionBackend.LAB,
                 worker=None, policy=None, budget_call_limit: int = 50,
                 ai_brain=None) -> None:
        if conn is None:
            raise ApplicationServiceError("a database connection is required")
        if not isinstance(backend, ExecutionBackend):
            raise ApplicationServiceError(
                "backend must be an ExecutionBackend member")
        if worker is not None and not isinstance(worker, ResearchWorker):
            raise ApplicationServiceError("worker must be a ResearchWorker")
        if type(budget_call_limit) is not int or budget_call_limit <= 0:
            raise ApplicationServiceError("budget_call_limit must be a positive int")
        self._conn = conn
        self._settings = settings
        self._backend = backend
        self._worker = worker
        self._policy = policy               # scope authority for create_research
        self._budget_call_limit = budget_call_limit
        self._ai_brain = ai_brain           # Step 17: optional local advisor (status only)

    @classmethod
    def build(cls, conn, settings, *, policy, resource_governor,
              backend: ExecutionBackend = ExecutionBackend.LAB,
              loop_config=None, budget_call_limit: int = 50,
              web_discovery: bool = False, transport=None,
              ai_brain=None) -> "NovaApplicationService":
        """Wire a service AND its worker with the SAME policy/backend, so the
        session a request creates is run under exactly the scope that created
        it. Prevents a service/worker policy mismatch by construction.

        `web_discovery` (opt-in) is forwarded to the worker; when on, the loop's
        read-only HTTP observer + web discovery are active for observe.response.
        """
        worker = ResearchWorker(settings, policy=policy,
                                resource_governor=resource_governor,
                                backend=backend, loop_config=loop_config,
                                web_discovery=web_discovery, transport=transport,
                                ai_brain=ai_brain)
        return cls(conn, settings, backend=backend, worker=worker, policy=policy,
                   budget_call_limit=budget_call_limit, ai_brain=ai_brain)

    # --- session resolution -------------------------------------------------

    def _research_session(self, session_id: str):
        """Load the engine's own session objects, or fail closed.

        Uses the engine's real loaders (and therefore its real error model);
        no parallel authorization system is introduced.
        """
        validated = validate_session_id(session_id)      # shape only
        from ..control.state_machine import SessionMachine
        from ..research.session import ResearchSession
        try:
            machine = SessionMachine.load(self._conn, self._settings, validated)
            return ResearchSession.load(self._conn, machine)
        except KeyError as exc:
            raise UnknownSessionError(f"unknown session {validated!r}") from exc

    def _session_row(self, session_id: str) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT objective, program, created_at, updated_at "
            "FROM research_sessions WHERE session_id=?", (session_id,)).fetchone()
        if row is None:
            raise UnknownSessionError(f"unknown session {session_id!r}")
        return row

    # --- summary ------------------------------------------------------------

    def get_research_summary(self, session_id: str) -> ResearchSummaryDTO:
        rs = self._research_session(session_id)
        return self._summary_from(rs)

    def _summary_from(self, rs) -> ResearchSummaryDTO:
        row = self._session_row(rs.session_id)
        return ResearchSummaryDTO(
            session_id=rs.session_id,
            session_state=rs.machine.state.value,
            research_substate=rs.substate.value,
            backend=self._backend.value,
            target_summary=self._target_summary(rs, row),
            objective_summary=row["objective"] or "",
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            stop_reason=self._stop_reason_for(rs.session_id),
        )

    def _stop_reason_for(self, session_id: str) -> str | None:
        """A LoopStop outcome, not a stored column: only a wired worker knows
        it, and only for the run it last completed."""
        if self._worker is None:
            return None
        return self._worker.status(session_id).stop_reason

    def _target_summary(self, rs, row) -> str:
        """The host the surface was built around: the ASSET node carries it
        (AttackSurfaceBuilder sets reference=spec.host). Falls back to the
        program name when no surface has been modelled yet."""
        for node in rs.graph().nodes(NodeKind.ASSET):
            return node.reference or node.natural_key
        return row["program"] or ""

    # --- collections --------------------------------------------------------

    def list_attack_surface(self, session_id: str) -> tuple[AttackSurfaceItemDTO, ...]:
        return self._attack_surface_from(self._research_session(session_id))

    def _attack_surface_from(self, rs) -> tuple[AttackSurfaceItemDTO, ...]:
        graph = rs.graph()
        # Parenthood lives in CONTAINS edges, not on the node. One pass builds
        # child -> parent instead of a query per node.
        parent_of: dict[str, str] = {}
        for src, edges in graph.build_runtime().items():
            for edge_kind, dst in edges:
                if edge_kind == EdgeKind.CONTAINS.value:
                    parent_of.setdefault(dst, src)
        items = []
        for kind in _SURFACE_KINDS:
            for node in graph.nodes(kind):
                items.append(AttackSurfaceItemDTO(
                    id=node.node_id, kind=node.kind.value, name=node.natural_key,
                    reference=node.reference, scope_ref=node.scope_ref,
                    parent_id=parent_of.get(node.node_id),
                    origin=node.attrs.get("origin"),
                    discovered=bool(node.attrs.get("discovered", False))))
        return tuple(items)

    def list_hypotheses(self, session_id: str) -> tuple[HypothesisDTO, ...]:
        return self._hypotheses_from(self._research_session(session_id))

    def _hypotheses_from(self, rs) -> tuple[HypothesisDTO, ...]:
        # model_confidence is never mapped: it is not evidence and must not
        # reach a UI that could render it as confidence.
        return tuple(
            HypothesisDTO(id=h.hypothesis_id, statement=h.statement,
                          vuln_class=h.vuln_class, status=h.status.value,
                          priority=int(h.priority), target_ref=h.target_ref)
            for h in rs.hypotheses().all())

    def list_experiments(self, session_id: str) -> tuple[ExperimentDTO, ...]:
        return self._experiments_from(self._research_session(session_id))

    def _experiments_from(self, rs) -> tuple[ExperimentDTO, ...]:
        bindings = self._tool_bindings(rs.session_id)
        return tuple(
            ExperimentDTO(id=x.experiment_id, action_type=x.action_type,
                          status=x.status.value, hypothesis_id=x.hypothesis_id,
                          target_ref=x.target_ref,
                          tool_id=bindings.get(x.experiment_id),
                          requires_approval=bool(x.requires_approval))
            for x in rs.experiments().all())

    def _tool_bindings(self, session_id: str) -> dict[str, str]:
        """Provenance only, read straight from the existing session-scoped
        table -- no tool/execution class is imported to obtain it."""
        rows = self._conn.execute(
            "SELECT experiment_id, tool_id FROM experiment_tool_bindings "
            "WHERE session_id=?", (session_id,)).fetchall()
        return {r["experiment_id"]: r["tool_id"] for r in rows}

    def list_observations(self, session_id: str) -> tuple[ObservationDTO, ...]:
        return self._observations_from(self._research_session(session_id))

    def _observations_from(self, rs) -> tuple[ObservationDTO, ...]:
        # Observation has no status column; `semantics` is the Phase 6.19A
        # classification, so a bare process success is never shown as a result.
        return tuple(
            ObservationDTO(id=o.observation_id, experiment_id=o.experiment_id,
                           action_type=o.action_type, outcome=o.outcome,
                           semantics=classify_observation(o).value,
                           created_at=o.created_at, hypothesis_id=o.hypothesis_id)
            for o in rs.observations().all())

    def list_findings(self, session_id: str) -> tuple[FindingDTO, ...]:
        return self._findings_from(self._research_session(session_id))

    def _findings_from(self, rs) -> tuple[FindingDTO, ...]:
        return tuple(
            FindingDTO(id=f.finding_id, title=f.title, vuln_class=f.vuln_class,
                       status=f.status.value,
                       evidence_count=len(f.evidence_refs or []),
                       fingerprint=f.fingerprint, target_ref=f.target_ref)
            for f in rs.findings().all())

    def list_artifacts(self, session_id: str) -> tuple[ArtifactDTO, ...]:
        return self._artifacts_from(self._research_session(session_id))

    def _artifacts_from(self, rs) -> tuple[ArtifactDTO, ...]:
        """Bounded projection of the web artifacts (Step 11). The response body
        is never exposed; a discovery artifact is projected as a typed summary
        (counts + a capped endpoint list + forms). Order is the store's own
        deterministic (created_at, kind) order."""
        from ..research.artifact import WebArtifactStore, KIND_DISCOVERY
        store = WebArtifactStore(self._conn, rs.session_id)
        out: list[ArtifactDTO] = []
        for a in store.all():
            discovery = None
            if a.kind == KIND_DISCOVERY:
                discovery = self._discovery_from(a.summary or {})
            out.append(ArtifactDTO(
                artifact_id=a.artifact_id, kind=a.kind, source_url=a.source_url,
                final_url=a.final_url, content_type=a.content_type, status=a.status,
                size=int(a.size), truncated=bool(a.truncated),
                created_at=a.created_at, discovery=discovery))
        return tuple(out)

    @staticmethod
    def _discovery_from(summary: dict) -> DiscoverySummaryDTO:
        counts = summary.get("counts", {}) if isinstance(summary, dict) else {}
        raw_forms = summary.get("forms", []) if isinstance(summary, dict) else []
        forms_detail = tuple(
            DiscoveryFormDTO(
                action=f.get("action"), method=str(f.get("method", "GET")),
                fields=tuple(
                    DiscoveryFormFieldDTO(tag=str(x.get("tag", "")),
                                          name=x.get("name"), type=x.get("type"))
                    for x in f.get("fields", [])))
            for f in raw_forms)
        endpoints = tuple(summary.get("endpoint_candidates", [])
                          if isinstance(summary, dict) else [])
        def n(key: str) -> int:
            value = counts.get(key, 0)
            return int(value) if isinstance(value, (int, float)) else 0
        return DiscoverySummaryDTO(
            links=n("links"), scripts=n("scripts"), stylesheets=n("stylesheets"),
            images=n("images"), frames=n("frames"), forms=n("forms"),
            endpoint_candidates=n("endpoint_candidates"),
            same_origin=n("same_origin"), cross_origin=n("cross_origin"),
            endpoints=endpoints, forms_detail=forms_detail)

    def _crawl_from(self, rs) -> DiscoveryQueueStatsDTO:
        """Deterministic discovery-queue counts (Step 15). Read straight from the
        queue table; zero when nothing has been discovered yet."""
        from ..research.discovery_queue import DiscoveryQueue
        c = DiscoveryQueue(self._conn, rs.session_id).counts()
        return DiscoveryQueueStatsDTO(
            discovered=c["discovered"], queued=c["queued"], fetched=c["fetched"],
            skipped=c["skipped"], cross_origin=c["cross_origin"])

    def _next_action_from(self, rs) -> NextActionDTO | None:
        """Read-only preview of the deterministic next-action decision (Step 16).

        Built by the SAME substrate the loop uses, so the UI shows the backend's
        real decision -- never a second ranking algorithm. "Already attempted"
        is derived read-only from the experiments table (any hypothesis with an
        experiment), so the preview matches what the loop would skip. This runs
        no experiment and writes nothing; the decision is a suggested order, not
        authorization."""
        from ..research.decision import ResearchScheduler
        rows = self._conn.execute(
            "SELECT DISTINCT hypothesis_id FROM experiments WHERE session_id=?",
            (rs.session_id,)).fetchall()
        attempted = {r["hypothesis_id"] for r in rows}
        decision = ResearchScheduler(self._conn, rs.session_id).decide(attempted)
        sel = decision.selected
        if sel is None:
            return None
        return NextActionDTO(
            hypothesis_id=sel.hypothesis_id, kind=sel.kind, vuln_class=sel.vuln_class,
            status=sel.status, priority=int(sel.inputs.priority),
            depth=int(sel.inputs.depth), action_type=sel.inputs.action_type,
            target_ref=sel.target_ref, canonical_url=sel.canonical_url,
            reasons=tuple(sel.reasons), candidate_count=len(decision.ordered))

    def _ai_brain_from(self, rs) -> AIBrainStatusDTO | None:
        """Read-only status of the local AI advisor (Step 17). None when no brain
        is configured. Reports a local provider/model and a typed health status;
        never a token count, cost, cloud usage or confidence score. The AI status
        is NOT a security state -- the deterministic core is safe regardless."""
        brain = self._ai_brain
        if brain is None:
            return None
        cfg = brain.config
        return AIBrainStatusDTO(
            provider=cfg.provider, model=cfg.model or "(unset)",
            status=brain.status().value, enabled=bool(cfg.enabled))

    # --- aggregate ----------------------------------------------------------

    def get_research_snapshot(self, session_id: str) -> ResearchSnapshotDTO:
        """Everything for one render pass.

        The session is resolved ONCE and every collection is read through that
        same session object and connection, so no part of the snapshot can come
        from a different session. SQLite gives no single MVCC snapshot across
        these reads and no transaction framework is introduced for one: a
        concurrent writer may land between collections, which is acceptable for
        a polling UI.
        """
        rs = self._research_session(session_id)
        return ResearchSnapshotDTO(
            research=self._summary_from(rs),
            attack_surface=self._attack_surface_from(rs),
            hypotheses=self._hypotheses_from(rs),
            experiments=self._experiments_from(rs),
            observations=self._observations_from(rs),
            findings=self._findings_from(rs),
            artifacts=self._artifacts_from(rs),
            crawl=self._crawl_from(rs),
            next_action=self._next_action_from(rs),
            ai_brain=self._ai_brain_from(rs),
        )

    # --- creation -----------------------------------------------------------

    def create_research(self, command: CreateResearch) -> ResearchSummaryDTO:
        """Create a new session from a typed command and return its summary.

        The session is bound to the service's configured ProgramPolicy -- the
        SAME authority the worker will run it under -- so scope stays coherent.
        The command's target/scope are validated (shape) upstream and its
        objective is recorded for display; the engine's ScopeGuard + this policy
        remain the sole scope authority. (Per-request arbitrary scope is not yet
        honoured as authority: that needs persisted scope rules, a later change.)
        """
        if not isinstance(command, CreateResearch):
            raise ApplicationServiceError("create_research requires a CreateResearch")
        if self._policy is None:
            raise ApplicationServiceError(
                "service is not configured to create research (no policy)")
        if command.backend is not self._backend:
            raise ApplicationServiceError(
                f"requested backend {command.backend.value!r} does not match the "
                f"configured backend {self._backend.value!r}")

        import uuid
        from ..budget.limits import BudgetScope, LimitSet
        from ..budget.store import BudgetStore
        from ..control.state_machine import SessionMachine
        from ..research.session import ResearchSession

        auth = self._policy.authorization()
        sid = f"s-{uuid.uuid4().hex[:12]}"
        machine = SessionMachine.create(self._conn, self._settings, sid,
                                        program=auth.program,
                                        policy_version=auth.policy_version)
        rs = ResearchSession.create(self._conn, machine, auth,
                                    objective=command.objective,
                                    target=command.target)
        BudgetStore(self._settings.db_path).set_limit(
            BudgetScope.SESSION, sid, LimitSet(call_limit=self._budget_call_limit))
        return self._summary_from(rs)

    # --- lifecycle (delegated to the worker; never run here) ----------------

    def _require_worker(self) -> ResearchWorker:
        if self._worker is None:
            raise ApplicationServiceError(
                "no research worker is configured; lifecycle commands are refused")
        return self._worker

    def start_research(self, command: StartResearch) -> WorkerStatus:
        """Turn the session's persisted target into a real research spec and
        hand it to the worker. The loop still runs on the worker's own thread;
        this method never runs ResearchLoop itself.

        The target is DESCRIPTION, not authorization: the spec it produces still
        faces ProgramPolicy, the ScopeGuard and the seven gates. A session with
        no usable target is refused deterministically rather than started as a
        silent no-op.
        """
        if not isinstance(command, StartResearch):
            raise ApplicationServiceError("start_research requires a StartResearch")
        worker = self._require_worker()
        spec = self._spec_for_session(command.session_id)
        return worker.start(command.session_id, spec)

    def _spec_for_session(self, session_id: str):
        """Build a deterministic TargetSpec from the session's persisted target.

        Re-parses the stored target through the same typed parser used at
        creation (fail closed on anything unsupported), preserving scheme, host,
        port and path. The program comes from the service's ProgramPolicy, not
        from the target, so scope authority stays with the policy.
        """
        from .commands import parse_target
        from ..research.attack_surface import EndpointSpec, TargetSpec
        row = self._session_research_row(session_id)
        raw_target = row["target"]
        if not raw_target:
            raise ApplicationServiceError(
                f"session {session_id!r} has no research target to start")
        parsed = parse_target(raw_target)
        program = (self._policy.authorization().program
                   if self._policy is not None else row["program"])
        paths = [parsed.path]
        if self._policy is not None and (self._policy.metadata or {}).get("local_browser_task"):
            # This list was derived from explicit source assets at approval and
            # persisted with the policy version. It is still only a plan: the
            # attack-surface builder, Gates and wire guard independently decide.
            for url in (self._policy.metadata or {}).get("source_observation_urls", ()):
                try:
                    item = parse_target(url)
                except (TypeError, ValueError):
                    continue
                if (item.scheme, item.host, item.port) == (parsed.scheme, parsed.host, parsed.port) and item.path not in paths:
                    paths.append(item.path)
                if len(paths) >= 3:
                    break
        return TargetSpec(
            program=program, host=parsed.host, application="web",
            endpoints=tuple(EndpointSpec(
                path=path, method="GET", scheme=parsed.scheme,
                port=parsed.port, behaviors=("authorization",)) for path in paths))

    def _session_research_row(self, session_id: str):
        from .commands import validate_session_id
        sid = validate_session_id(session_id)
        row = self._conn.execute(
            "SELECT target, program FROM research_sessions WHERE session_id=?",
            (sid,)).fetchone()
        if row is None:
            raise UnknownSessionError(f"unknown session {sid!r}")
        return row

    def stop_research(self, command: StopResearch) -> WorkerStatus:
        if not isinstance(command, StopResearch):
            raise ApplicationServiceError("stop_research requires a StopResearch")
        return self._require_worker().stop(command.session_id)

    def emergency_stop(self, command: EmergencyStop) -> WorkerStatus:
        """Routed to the engine's authoritative emergency stop via the worker."""
        if not isinstance(command, EmergencyStop):
            raise ApplicationServiceError("emergency_stop requires an EmergencyStop")
        return self._require_worker().emergency_stop(command.session_id)
