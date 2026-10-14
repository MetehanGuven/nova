"""Fresh, durable authority at the wire boundary, in addition to Gates 0–6.

An allowance permits one send; it cannot retract packets already sent. Each
attempt consumes a separate finite wire budget, even if the socket later fails.
"""
from pathlib import Path
import threading
from urllib.parse import urlsplit, urlunsplit

from ..persistence import db
from ..scope.program import ProgramStore
from ..scope.guard import ScopeGuard, ScopeVerdict, Target
from ..scope.rules_compiler import verify_policy_toctou, mark_policy_stale
from ..research.experiment import ExperimentStore, clearance_id_for
from ..budget.store import BudgetStore
from ..budget.limits import BudgetScope, LimitSet
from ..persistence.audit import AuditLog
from ..core.actors import Actor


class NetworkRequestDenied(RuntimeError):
    pass


class NetworkRequestGuard:
    def __init__(self, settings, session_id, *, max_requests=30, account_contract=None):
        if not isinstance(max_requests, int) or not 1 <= max_requests <= 100:
            raise ValueError("A finite wire request budget is required")
        self._account_contract = account_contract
        self.settings = settings
        self.session_id = session_id
        self.experiment_id = None
        self.decisions = []
        self._lock = threading.RLock()
        self._budget = BudgetStore(settings.db_path)
        self._key = "network:" + session_id
        self._budget.set_limit(BudgetScope.CALL, self._key, LimitSet(call_limit=max_requests))

    def bind(self, experiment_id):
        with self._lock:
            self.experiment_id = experiment_id

    def _record(self, decision):
        # Credentials, query values and fragments are not audit identifiers.
        decision = dict(decision)
        try:
            parsed = urlsplit(decision["url"])
            host = parsed.hostname or ""
            if ":" in host: host = "[" + host + "]"
            decision["url"] = urlunsplit((parsed.scheme, host + (":" + str(parsed.port) if parsed.port else ""), parsed.path, "", ""))
        except Exception:
            decision["url"] = "invalid destination"
        self.decisions.append(decision)
        conn = db.connect(self.settings.db_path)
        try:
            AuditLog(conn).record(Actor.SYSTEM, "network.send_decision", self.session_id, decision)
        finally:
            conn.close()

    def _viewer_required(self, conn):
        if conn is None:
            return True  # No durable headless authority can be established.
        row = conn.execute("SELECT program,policy_version FROM research_sessions WHERE session_id=?", (self.session_id,)).fetchone()
        policy = ProgramStore(conn).load(*row) if row else None
        metadata = (policy.metadata or {}) if policy else {}
        return not (metadata.get("viewing_mode") == "HEADLESS_RESEARCH_V1"
                    and metadata.get("account_environment") == "KALI"
                    and metadata.get("account_boundary_contract"))

    def validate_current(self, conn, url, method, eid):
        """Read live authority on the caller transaction; no budget or commit."""
        from ..app.viewer_visibility import required_and_inactive
        if self._viewer_required(conn) and required_and_inactive(self.settings.db_path, self.session_id):
            raise NetworkRequestDenied("viewer_unavailable")
        control = Path(self.settings.control_dir)
        if any((control / n).exists() for n in ("EMERGENCY_GLOBAL", "EMERGENCY", "EMERGENCY_ALL", "EMERGENCY_" + self.session_id)):
            raise NetworkRequestDenied("emergency")
        reason = "operational_state"
        state = conn.execute("SELECT state FROM sessions WHERE session_id=?", (self.session_id,)).fetchone()
        if not state or state[0] != "RUNNING":
            raise NetworkRequestDenied(reason)
        reason = "gate_clearance"
        experiment = ExperimentStore(conn, self.session_id).get(eid) if eid else None
        if not experiment or experiment.status.value != "EXECUTING":
            raise NetworkRequestDenied(reason)
        cid = clearance_id_for(self.session_id, eid, experiment.idempotency_key, experiment.policy_hash)
        clearance = conn.execute("SELECT consumed_at FROM gate_clearances WHERE clearance_id=? AND session_id=? AND experiment_id=?", (cid, self.session_id, eid)).fetchone()
        if not clearance or not clearance[0]:
            raise NetworkRequestDenied(reason)
        reason = "approval"
        approval = conn.execute("SELECT status FROM approvals WHERE session_id=? AND experiment_id=?", (self.session_id, eid)).fetchone()
        # Initial approval requirement and a later explicit veto are independent.
        # deny() upserts the same session/experiment key; another leg is unrelated.
        if approval and approval[0] == "DENIED":
            raise NetworkRequestDenied("approval_denied")
        if experiment.requires_approval and (not approval or approval[0] not in ("GRANTED", "CONSUMED")):
            raise NetworkRequestDenied(reason)
        reason = "policy"
        session = conn.execute("SELECT program,policy_version FROM research_sessions WHERE session_id=?", (self.session_id,)).fetchone()
        policy = ProgramStore(conn).load(session[0], session[1]) if session else None
        if not policy or not verify_policy_toctou(policy, experiment.policy_version, experiment.policy_hash):
            raise NetworkRequestDenied(reason)
        if (policy.metadata or {}).get("account_environment") == "KALI":
            attestation = policy.metadata.get("user_attestation") or {}
            constraints = policy.metadata.get("execution_constraints") or {}
            if ({k:constraints.get(k) for k in ("environment", "viewing_mode", "capability")} != {"environment":"KALI", "viewing_mode":"HEADLESS_RESEARCH_V1", "capability":"program.research_campaign"}
                    or policy.metadata.get("viewing_mode") != "HEADLESS_RESEARCH_V1"
                    or "HEADLESS_RESEARCH_V1" not in str(attestation.get("attestation_statement", ""))):
                raise NetworkRequestDenied("viewing_contract")
        from ..scope.rule_meaning import VERSION as meaning_version
        meaning = ((policy.metadata or {}).get("execution_constraints") or {}).get("source_meaning")
        if meaning and meaning.get("version") != meaning_version:
            raise NetworkRequestDenied("source_meaning_changed")
        review = ((policy.metadata or {}).get('execution_constraints') or {}).get('operator_review')
        if review:
            from datetime import datetime, timezone
            elapsed = (datetime.now(timezone.utc)-datetime.fromisoformat(policy.metadata['compiled_at'].replace('Z','+00:00'))).total_seconds()
            is_discovery = experiment.parameters.get('discovery') is True
            if (review['phase']=='discovery') != is_discovery or (is_discovery and experiment.parameters.get('account_role')!='public_control'):
                raise NetworkRequestDenied('operator_phase')
            if elapsed < 0 or elapsed >= review['duration_s']:
                raise NetworkRequestDenied('operator_duration')
        project = conn.execute("""SELECT p.program,p.policy_version,p.project_id FROM chat_tasks t
            JOIN chat_conversations c ON c.conversation_id=t.conversation_id
            JOIN chat_projects p ON p.project_id=c.project_id WHERE t.session_id=? LIMIT 1""", (self.session_id,)).fetchone()
        if project and (project[0] != policy.program or project[1] != policy.policy_version):
            raise NetworkRequestDenied("project_policy_changed")
        auth = policy.authorization()
        if (auth.scope_version != experiment.scope_version or auth.authorization_source != experiment.authorization_source
                or not auth.has_explicit_user_authorization() or not auth.action_permitted(experiment.action_type)):
            raise NetworkRequestDenied(reason)
        reason = "http_method"
        # Current supported web contracts are read-only. Mutating
        # methods need a separately implemented capability contract.
        if method not in ("GET", "HEAD"):
            raise NetworkRequestDenied(reason)
        self.validate_request_limits(conn, policy, method, eid)
        reason = "scope"
        if ScopeGuard().check(Target.from_url(url), policy).verdict is not ScopeVerdict.ALLOWED:
            raise NetworkRequestDenied(reason)
        account = (policy.metadata or {}).get("account_boundary_contract")
        if account:
            if account.get('version')==3:
                constraints=policy.metadata.get('execution_constraints') or {}
                stage=constraints.get('account_stage')
                role=experiment.parameters.get('account_role')
                discovery_leg = (role=='public_control' and experiment.parameters.get('discovery') is True and
                    (constraints.get('operator_review') or {}).get('phase')=='discovery')
                if stage not in ('learning','research') or (stage=='learning' and role not in ('owner_identity','owner_object','other_identity') and not discovery_leg):
                    raise NetworkRequestDenied('account_stage')
                if stage=='research':
                    from ..app.account_learning import validate_receipt
                    from ..app.account_contract import digest as contract_digest
                    try:validate_receipt(conn,constraints.get('learning_receipt'),contract_digest(account),policy.metadata['source_content_hash'],getattr(self._account_contract,'input_revision',None))
                    except (ValueError,KeyError,TypeError):raise NetworkRequestDenied('learning_authority_changed') from None
            from ..app.account_contract import digest
            from ..app.account_registration import load_project_contract
            registered_project = getattr(self._account_contract, 'project_id', None)
            if registered_project is not None and (not project or project[2] != registered_project):
                raise NetworkRequestDenied('account_project_changed')
            current_contract = load_project_contract(conn, self.settings.control_dir, account['source_url'], project[2] if project else None)
            if (current_contract is None or self._account_contract is None or current_contract.public != account or
                    current_contract.credentials != self._account_contract.credentials or
                    (account.get("version")==3 and current_contract.input_revision!=self._account_contract.input_revision)):
                raise NetworkRequestDenied("account_authority_changed")
            rules = (policy.metadata or {}).get("source_rules", {}).get("testing_rules", [])
            if (method != "GET" or url != experiment.target_ref or
                    url not in {account[k] for k in ("identity_url", "object_url", "public_url")} or
                    not any(r.get("category") == "account_boundary_contract" and r.get("status") == "EXPLICIT" and
                            r.get("action_or_condition") == digest(account) for r in rules)):
                raise NetworkRequestDenied("account_contract")
        return policy, experiment, session

    def await_request_slot(self, policy):
        """Pace BEFORE constructing a new guest job, never retry a denied send."""
        limits = ((policy.metadata or {}).get("execution_constraints") or {}).get("http")
        if not limits:
            return
        from ..scope.request_constraints import validate_limits
        from datetime import datetime, timezone
        import time
        validate_limits(limits)
        while True:
            conn = db.connect(self.settings.db_path)
            try:
                state = conn.execute("SELECT state FROM sessions WHERE session_id=?", (self.session_id,)).fetchone()
                if not state or state[0] != 'RUNNING':
                    raise NetworkRequestDenied('operational_state')
                if any((Path(self.settings.control_dir)/name).exists() for name in ('EMERGENCY_GLOBAL','EMERGENCY','EMERGENCY_ALL','EMERGENCY_'+self.session_id)):
                    raise NetworkRequestDenied('emergency')
                from ..scope.traffic_quota import shared_snapshot
                snapshot = shared_snapshot(conn, policy)
                if snapshot is not None:
                    limits, rows = snapshot
                else:
                    rows = conn.execute("SELECT consumed_at,result_state FROM network_send_permits WHERE session_id=? AND state='CONSUMED'", (self.session_id,)).fetchall()
                if any(r[1] not in ('RESPONSE_RECEIVED', 'NOT_SENT') for r in rows):
                    raise NetworkRequestDenied('source_concurrency')
                last = max((r[0] for r in rows), default=None)
            finally:
                conn.close()
            if not last:
                return
            remaining = (limits['min_interval_ms']+500)/1000 - (datetime.now(timezone.utc)-datetime.fromisoformat(last.replace('Z','+00:00'))).total_seconds()
            if remaining <= 0:
                return
            time.sleep(min(remaining,0.1))

    def validate_request_limits(self, conn, policy, method, eid):
        """Read within GuestSendAuthority's IMMEDIATE transaction, before consume.

        An UNKNOWN leg retains its concurrency slot. A permit may be written
        within the 500ms guest window: reserve that window in interval spacing.
        No waiting/retry or refund takes place at this boundary.
        """
        limits = ((policy.metadata or {}).get("execution_constraints") or {}).get("http")
        from ..scope.traffic_quota import shared_snapshot
        try:
            shared = shared_snapshot(conn, policy, eid)
        except (ValueError, TypeError, KeyError):
            raise NetworkRequestDenied("traffic_quota_binding") from None
        if shared is not None:
            limits, shared_rows = shared
        if limits is None:
            return
        from ..scope.request_constraints import validate_limits
        from datetime import datetime, timezone
        try:
            validate_limits(limits)
        except ValueError:
            raise NetworkRequestDenied("request_constraints_invalid") from None
        if (policy.metadata or {}).get("account_environment") != "KALI":
            raise NetworkRequestDenied("request_constraints_transport")
        if method not in limits['methods']:
            raise NetworkRequestDenied("source_http_method")
        rows = shared_rows if shared is not None else conn.execute("SELECT consumed_at,result_state FROM network_send_permits WHERE session_id=? AND state='CONSUMED' AND experiment_id!=?", (self.session_id,eid)).fetchall()
        if len(rows) >= limits['max_requests']:
            raise NetworkRequestDenied("source_request_budget")
        if sum(row[1] not in ('RESPONSE_RECEIVED','NOT_SENT') for row in rows) >= limits['max_concurrent']:
            raise NetworkRequestDenied("source_concurrency")
        if rows:
            try:
                elapsed = (datetime.now(timezone.utc) - max(datetime.fromisoformat(r[0].replace('Z','+00:00')) for r in rows)).total_seconds()*1000
            except (TypeError,ValueError):
                raise NetworkRequestDenied("request_timing_unknown") from None
            if elapsed < limits['min_interval_ms'] + 500:
                raise NetworkRequestDenied("source_request_interval")

    def validate_live_sources(self):
        """Reacquire approved rules before a wire decision, without holding a DB lock.

        A changed or unavailable source latches this policy stale. This check
        precedes the final SQLite gate; it cannot make fetch/send atomic.
        """
        from ..scope.rules_bundle import check_bundle_revision
        from ..scope.rules_acquisition import RulesAcquisitionClient
        from ..app.local_burp_campaign import local_source_client
        conn = db.connect(self.settings.db_path)
        try:
            row = conn.execute("SELECT program,policy_version FROM research_sessions WHERE session_id=?", (self.session_id,)).fetchone()
            policy = ProgramStore(conn).load(row[0], row[1]) if row else None
            if not policy or not verify_policy_toctou(policy, policy.policy_version):
                raise NetworkRequestDenied("policy")
            meta = policy.metadata or {}
            url, revision = meta.get("source_url"), meta.get("source_content_hash")
            if not meta.get("source_documents") and not (meta.get("local_burp_task") or meta.get("local_browser_task")):
                return policy  # Structured non-campaign policies have separate authority contracts.
            if not url or not revision or not meta.get("source_documents"):
                raise NetworkRequestDenied("source_binding_missing")
            try:
                local = bool(meta.get("local_burp_task") or meta.get("local_browser_task")) and urlsplit(url).hostname == "127.0.0.1"
                client = local_source_client(url) if local else RulesAcquisitionClient()
                current = check_bundle_revision(client, url, revision)
            except Exception:
                current = False
            if not current:
                mark_policy_stale(policy, ProgramStore(conn))
                AuditLog(conn).record(Actor.SYSTEM, "scope.source_revision_stale", self.session_id,
                    {"policy_version": policy.policy_version, "source_revision": revision})
                conn.commit()
                raise NetworkRequestDenied("source_changed_or_unavailable")
            return policy
        finally:
            conn.close()

    def authorize(self, url, method, *, experiment_id=None):
        with self._lock:
            eid = experiment_id or self.experiment_id
            reason = "verification_error"
            try:
                reason = "destination"
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                    raise NetworkRequestDenied(reason)
                control = Path(self.settings.control_dir)
                reason = "emergency"
                if any((control / name).exists() for name in
                       ("EMERGENCY_GLOBAL", "EMERGENCY", "EMERGENCY_ALL", "EMERGENCY_" + self.session_id)):
                    raise NetworkRequestDenied(reason)
                conn = db.connect(self.settings.db_path)
                try:
                    self.validate_live_sources()
                    policy, experiment, session = self.validate_current(conn, url, method, eid)
                finally:
                    conn.close()
                reason = "budget"
                scopes = [(BudgetScope.PROGRAM, policy.program), (BudgetScope.SESSION, self.session_id),
                          (BudgetScope.CALL, self._key)]
                if (policy.metadata or {}).get("account_boundary_contract"):
                    # Persisted single-send decision per leg, consumed in the
                    # same budget transaction. Never refunded or auto-retried.
                    key = "account-send:" + self.session_id + ":" + eid
                    self._budget.set_limit(BudgetScope.CALL, key, LimitSet(call_limit=1))
                    scopes.append((BudgetScope.CALL, key))
                if not self._budget.reserve(scopes).granted:
                    raise NetworkRequestDenied(reason)
                # Re-read the stop latch after budget I/O, immediately before
                # returning to the socket/CDP send. Already sent traffic remains sent.
                reason = "operational_state"
                conn = db.connect(self.settings.db_path)
                try:
                    state = conn.execute("SELECT state FROM sessions WHERE session_id=?", (self.session_id,)).fetchone()
                    if not state or state[0] != "RUNNING":
                        raise NetworkRequestDenied(reason)
                    current = ProgramStore(conn).load(session[0], session[1])
                    if not current or current != policy:
                        raise NetworkRequestDenied("policy_changed_during_reservation")
                    binding = conn.execute("SELECT program,policy_version FROM research_sessions WHERE session_id=?", (self.session_id,)).fetchone()
                    if not binding or tuple(binding) != tuple(session):
                        raise NetworkRequestDenied("policy_changed_during_reservation")
                    project = conn.execute("""SELECT p.program,p.policy_version,p.project_id FROM chat_tasks t
                        JOIN chat_conversations c ON c.conversation_id=t.conversation_id
                        JOIN chat_projects p ON p.project_id=c.project_id WHERE t.session_id=? LIMIT 1""", (self.session_id,)).fetchone()
                    if project and (project[0] != policy.program or project[1] != policy.policy_version):
                        raise NetworkRequestDenied("project_policy_changed")
                    latest = ExperimentStore(conn, self.session_id).get(eid)
                    if not latest or latest.status.value != "EXECUTING" or latest.policy_hash != experiment.policy_hash:
                        raise NetworkRequestDenied("gate_clearance")
                    if experiment.requires_approval:
                        approval = conn.execute("SELECT status FROM approvals WHERE session_id=? AND experiment_id=?", (self.session_id, eid)).fetchone()
                        if not approval or approval[0] not in ("GRANTED", "CONSUMED"):
                            raise NetworkRequestDenied("approval")
                    if any((control / name).exists() for name in
                           ("EMERGENCY_GLOBAL", "EMERGENCY", "EMERGENCY_ALL", "EMERGENCY_" + self.session_id)):
                        raise NetworkRequestDenied("emergency")
                    if (policy.metadata or {}).get("account_boundary_contract"):
                        self.validate_current(conn, url, method, eid)
                    from ..app.viewer_visibility import required_and_inactive
                    if self._viewer_required(conn) and required_and_inactive(self.settings.db_path, self.session_id):
                        raise NetworkRequestDenied("viewer_unavailable")
                finally:
                    conn.close()
            except Exception as exc:
                reason = str(exc) if isinstance(exc, NetworkRequestDenied) else "verification_error"
                decision = {"url": url, "method": method, "experiment_id": eid, "allowed": False, "control": reason}
                try:
                    self._record(decision)
                except Exception:
                    pass  # Cannot authorize; original verification failure stays a denial.
                raise NetworkRequestDenied(reason) from None
            try:
                self._record({"url": url, "method": method, "experiment_id": eid, "allowed": True, "control": "send_permitted_not_delivery_confirmation"})
            except Exception:
                raise NetworkRequestDenied("audit_unavailable") from None
            return True
