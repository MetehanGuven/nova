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
from ..tools.task_interpreter import IntentInterpreter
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
    def interpret(task_text: str, session_id: str | None, service: Any) -> dict[str, Any]:
        """Interpret a natural language task into a structured proposal without executing or starting sessions."""
        ai_brain = getattr(service, "_ai_brain", None)
        interpreter = IntentInterpreter(ai_brain=ai_brain)
        proposal = interpreter.interpret(task_text, context={"session_id": session_id})

        with _PROPOSAL_LOCK:
            _PROPOSAL_REGISTRY[proposal.proposal_id] = {
                "state": "INTERPRETED",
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
                "command_executed": False,
            }

        try:
            audit = AuditLog(service._conn)
            audit.record(
                Actor.OPERATOR,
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

        return proposal.to_dict()

    @staticmethod
    def execute(body: dict[str, Any], service: Any, runner: TerminalTaskRunner | None = None) -> dict[str, Any]:
        """Execute an approved proposal through Gates 0-6 in Kali Linux."""
        task_text = body.get("task_text", "")
        session_id = body.get("session_id")
        capability = body.get("capability", "system.network_summary")
        approval_granted = body.get("approval_granted") is True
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
            if prop_entry:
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
            target = body.get("target") or ""
            if not target:
                match = re.search(r"https?://[^\s\"'>]+", task_text)
                target = match.group(0) if match else "http://127.0.0.1:5000/"

            from .commands import CreateResearch, StartResearch, parse_target
            try:
                parsed_tgt = parse_target(target)

                # Step 33 Active policy compilation if candidate policy was extracted
                if candidate_policy is not None:
                    try:
                        from ..scope.rules_compiler import compile_active_policy
                        from ..scope.rules_model import HumanApprovalRecord, UserAuthorizationAttestation
                        appr = HumanApprovalRecord(
                            approver_id="operator",
                            approved_at=utc_now_iso(),
                            policy_hash=candidate_policy.policy_hash,
                            notes="Operator approved research campaign",
                        )
                        attest = UserAuthorizationAttestation(
                            user_id="operator",
                            program=candidate_policy.program,
                            policy_hash=candidate_policy.policy_hash,
                            attested_at=utc_now_iso(),
                            attestation_statement=f"Operator authorized research campaign on {target}",
                        )
                        compiled_pol = compile_active_policy(candidate_policy, appr, user_attestation=attest)
                        service._policy = compiled_pol
                    except Exception as pol_err:
                        logger.warning(f"Could not compile Step 33 candidate policy: {pol_err}")

                clean_obj = " ".join((task_text or f"Bug bounty research on {target}").split())[:500]
                if not clean_obj:
                    clean_obj = f"Bug bounty research on {target}"
                cmd = CreateResearch.from_input(
                    target=target,
                    objective=clean_obj,
                    scope=parsed_tgt.host,
                    backend="lab",
                )
                summary = service.create_research(cmd)
                new_sid = summary.session_id
                service.start_research(StartResearch(session_id=new_sid))
            except Exception as exc:
                with _PROPOSAL_LOCK:
                    _PROPOSAL_REGISTRY[proposal_id]["state"] = "FAILED"
                raise TaskExecutionError(
                    f"Failed to launch research campaign: {exc}",
                    correlation_id=f"err-{uuid.uuid4().hex[:12]}",
                )

            with _PROPOSAL_LOCK:
                _PROPOSAL_REGISTRY[proposal_id]["state"] = "COMPLETED"
                _PROPOSAL_REGISTRY[proposal_id]["command_executed"] = True
                _PROPOSAL_REGISTRY[proposal_id]["completed_at"] = utc_now_iso()

            now_iso = utc_now_iso()
            return {
                "task_id": f"task-campaign-{uuid.uuid4().hex[:12]}",
                "session_id": new_sid,
                "capability": "program.research_campaign",
                "status": "COMPLETED",
                "executable": "Nova Security Engine",
                "args": ["--phase=recon", "--phase=attack_surface", "--phase=hypothesis"],
                "exit_code": 0,
                "stdout": f"Research session {new_sid} initiated for target {target}.",
                "stderr": "",
                "duration_ms": 150.0,
                "presentation_pid": None,
                "completed_at": now_iso,
                "interfaces": [],
                "summary": f"Authorized bug bounty research campaign started for {target}. Research session {new_sid} is active and running.",
                "proposal_id": proposal_id,
                "target": target,
            }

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

            if recent_sessions:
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
            if worker is not None and getattr(worker.status, "running", False):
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
                    Actor.OPERATOR,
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

                res = task_runner.execute_network_summary(
                    session_id=session_id,
                    task_id=exp.experiment_id,
                    keep_visible_seconds=keep_visible,
                )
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
        resp["experiment_id"] = experiment_id
        resp["approval_id"] = approval_rec.approval_id
        resp["clearance_id"] = clearance_id_for(session_id, experiment_id, idempotency_key, policy_hash)
        resp["job_id"] = captured_job_id
        resp["observation_id"] = run_result.observation_id
        resp["session_id"] = session_id
        resp["proposal_id"] = proposal_id

        return resp
