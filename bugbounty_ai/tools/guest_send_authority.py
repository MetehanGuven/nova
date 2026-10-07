"""Authenticated live guest decisions. No decision is delivery evidence.

TLS pins the host; per-job HMAC authenticates the worker bootstrap transported
only by VMware Tools. Persistent consumption, budgets and audit share one txn.
"""
import hashlib
import hmac
import ipaddress
import json
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..persistence import db
from ..persistence.audit import AuditLog, _AUDIT_LOCK
from ..core.actors import Actor, utc_now_iso
from ..budget.limits import BudgetScope
from .network_request_guard import NetworkRequestDenied


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class GuestSendAuthority:
    def __init__(self, guard, bind_host):
        address = ipaddress.ip_address(bind_host)
        if not (address.is_private or address.is_loopback) or address.is_unspecified:
            raise ValueError("Authority requires an explicit private interface address")
        self.guard = guard
        self.epoch = secrets.token_hex(16)
        self._closed = False
        self._jobs = {}
        self._lock = threading.RLock()
        self._temporary = tempfile.TemporaryDirectory(prefix="nova-authority-")
        root = Path(self._temporary.name)
        self.cert = root / "host.pem"
        key = root / "host.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=NovaGuestAuthority", "-addext", "subjectAltName=IP:" + bind_host,
                        "-keyout", str(key), "-out", str(self.cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        key.chmod(0o600)
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_POST(self):
                response = {"allowed": False, "reason": "verification_error"}
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if self.path != "/consume" or not 1 <= length <= 8192:
                        raise ValueError("Malformed authority request")
                    response = owner.consume(json.loads(self.rfile.read(length)))
                except Exception:
                    pass  # Never converts an error into a send permission.
                body = canonical(response)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.cert, key)
        class TLSHTTPServer(ThreadingHTTPServer):
            daemon_threads = True
            def get_request(self):
                sock, address = super().get_request()
                sock.settimeout(5)
                return sock, address
            def finish_request(self, request, client_address):
                # Handshake in the bounded worker, never blocking the accept loop.
                with context.wrap_socket(request, server_side=True) as authenticated:
                    authenticated.settimeout(2)
                    super().finish_request(authenticated, client_address)
            def handle_error(self, request, client_address):
                # Handshake failures deny authority; never dump network payloads.
                pass
        try:
            self.server = TLSHTTPServer((bind_host, 0), Handler)
        except Exception:
            self._temporary.cleanup()
            raise
        self.host, self.port = bind_host, self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        conn = None
        try:
            conn = db.connect(self.guard.settings.db_path)
            conn.execute("INSERT INTO network_authority_epochs VALUES (?,?) ON CONFLICT(session_id) DO UPDATE SET host_epoch=excluded.host_epoch", (guard.session_id, self.epoch))
            conn.execute("UPDATE network_send_permits SET state='REVOKED',result_state='NOT_SENT' WHERE session_id=? AND state='REGISTERED' AND host_epoch!=?", (guard.session_id,self.epoch))
            conn.commit()
        except Exception:
            self.server.server_close()
            self._temporary.cleanup()
            raise
        finally:
            if conn is not None:
                conn.close()
        self.thread.start()

    def register(self, envelope, job_id):
        valid, _, _ = envelope.validate_content(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        if not valid or envelope.session_id != self.guard.session_id:
            raise NetworkRequestDenied("invalid_envelope")
        secret = secrets.token_bytes(32)
        conn = db.connect(self.guard.settings.db_path)
        try:
            conn.execute("INSERT INTO network_send_permits (request_id,job_id,session_id,experiment_id,action_group_id,leg_number,contract_hash,host_epoch,state) VALUES (?,?,?,?,?,?,?,?, 'REGISTERED')",
                         (envelope.request_id, job_id, envelope.session_id, envelope.experiment_id,
                          envelope.action_group_id or envelope.request_id, envelope.leg_number, envelope.contract_hash, self.epoch))
            conn.commit()
        finally:
            conn.close()
        with self._lock:
            self._jobs[job_id] = (secret, envelope)
        return {"host": self.host, "port": self.port, "job_id": job_id, "host_epoch": self.epoch,
                "request_id": envelope.request_id, "contract_hash": envelope.contract_hash,
                "key": secret.hex(), "max_age_ms": 500}

    def consume(self, request):
        with self._lock:
            bootstrap = self._jobs.get(request.get("job_id"))
        if not bootstrap:
            return {"allowed": False, "reason": "unknown_job"}
        secret, envelope = bootstrap
        signature = request.get("signature", "")
        data = {k: v for k, v in request.items() if k != "signature"}
        if not isinstance(signature, str) or not hmac.compare_digest(signature, hmac.new(secret, canonical(data), hashlib.sha256).hexdigest()):
            return {"allowed": False, "reason": "identity"}
        # Untrusted source I/O stays outside the permit/budget transaction.
        # The transaction below rechecks the now-current policy before consume.
        try:
            self.guard.validate_live_sources()
            source_ready = True
        except Exception:
            source_ready = False
        reason = "verification_error"
        # Same lock order as normal AuditLog.record; no SQLite/audit inversion.
        with _AUDIT_LOCK:
            conn = db.connect(self.guard.settings.db_path)
            try:
                conn.execute("BEGIN IMMEDIATE")
                if not source_ready:
                    raise NetworkRequestDenied("source_changed_or_unavailable")
                active = conn.execute("SELECT host_epoch FROM network_authority_epochs WHERE session_id=?", (envelope.session_id,)).fetchone()
                if self._closed or not active or active[0] != self.epoch:
                    raise NetworkRequestDenied("host_epoch")
                permit = conn.execute("SELECT * FROM network_send_permits WHERE request_id=?", (envelope.request_id,)).fetchone()
                if (not permit or permit["state"] != "REGISTERED" or permit["host_epoch"] != self.epoch
                        or data.get("host_epoch") != self.epoch or data.get("request_id") != envelope.request_id
                        or data.get("contract_hash") != envelope.contract_hash):
                    raise NetworkRequestDenied("spent_or_mismatched")
                nonce = data.get("nonce")
                if not isinstance(nonce, str) or len(nonce) != 64:
                    raise NetworkRequestDenied("invalid_nonce")
                job = conn.execute("SELECT * FROM remote_execution_jobs WHERE job_id=?", (data["job_id"],)).fetchone()
                if not job or job["state"] != "RUNNING" or job["session_id"] != envelope.session_id or job["experiment_id"] != envelope.experiment_id or job["policy_hash"] != envelope.policy_hash:
                    raise NetworkRequestDenied("job_state")
                if any(data.get(k) != job[k] for k in ("guest_boot_id", "pid", "process_start_time")) or not job["guest_boot_id"] or not job["process_start_time"]:
                    raise NetworkRequestDenied("worker_identity")
                if not envelope.validate_content(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))[0]:
                    raise NetworkRequestDenied("envelope_expired")
                policy, experiment, _ = self.guard.validate_current(conn, envelope.target_url, envelope.method, envelope.experiment_id)
                if policy.metadata.get('account_environment') == 'KALI':
                    from ..guest.account_evidence import account_request_id, ROLE_ACCOUNT
                    contract = self.guard._account_contract
                    role = experiment.parameters.get('account_role')
                    profile = experiment.parameters.get('account_profile')
                    if (role not in ROLE_ACCOUNT or not profile or job['tool_id'] != 'browser_controlled'
                            or envelope.tool_id != 'browser_controlled'
                            or envelope.target_url != contract.public['identity_url' if role.endswith('identity') else 'public_url' if role == 'public_control' else 'object_url']
                            or envelope.request_id != account_request_id(experiment.experiment_id,
                                contract.public, role, profile, contract.credentials.get(ROLE_ACCOUNT[role]))):
                        raise NetworkRequestDenied('account_context')
                if experiment.action_type != envelope.action_type or experiment.policy_hash != envelope.policy_hash:
                    raise NetworkRequestDenied("experiment_binding")
                clearance = conn.execute("SELECT consumed_at FROM gate_clearances WHERE clearance_id=? AND experiment_id=? AND session_id=?",
                    (envelope.clearance_id,envelope.experiment_id,envelope.session_id)).fetchone()
                if not clearance or not clearance[0]:
                    raise NetworkRequestDenied("clearance_binding")
                scopes = [(BudgetScope.PROGRAM, policy.program), (BudgetScope.SESSION, envelope.session_id), (BudgetScope.CALL, self.guard._key)]
                if policy.metadata.get('account_environment') == 'KALI':
                    key = 'account-send:' + envelope.session_id + ':' + envelope.experiment_id
                    conn.execute('INSERT OR IGNORE INTO budgets(scope,scope_key,call_limit,created_at) VALUES(?,?,1,?)',
                        (BudgetScope.CALL.value,key,utc_now_iso()))
                    scopes.append((BudgetScope.CALL,key))
                # Permit and per-experiment budget consumption share this transaction.
                decision = self.guard._budget.reserve_in_transaction(conn, scopes)
                if not decision.granted:
                    raise NetworkRequestDenied("budget")
                self.guard.validate_current(conn, envelope.target_url, envelope.method, envelope.experiment_id)
                if self._closed:
                    raise NetworkRequestDenied("authority_closed")
                conn.execute("UPDATE network_send_permits SET state='CONSUMED',nonce=?,consumed_at=?,result_state='UNKNOWN' WHERE request_id=?", (nonce, utc_now_iso(), envelope.request_id))
                AuditLog(conn).record(Actor.SYSTEM, "network.guest_send_consumed", envelope.session_id,
                    {"request_id": envelope.request_id, "job_id": data["job_id"], "leg_number": envelope.leg_number,
                     "method": envelope.method, "delivery": "UNKNOWN"}, commit=False)
                self.guard.validate_current(conn, envelope.target_url, envelope.method, envelope.experiment_id)
                conn.commit()
                return {"allowed": True, "nonce": nonce, "host_epoch": self.epoch,
                        "request_id": envelope.request_id, "contract_hash": envelope.contract_hash}
            except Exception as exc:
                conn.rollback()
                reason = str(exc) if isinstance(exc, NetworkRequestDenied) else "verification_error"
                # An authentic failed attempt cannot become executable on retry.
                try:
                    conn.execute("UPDATE network_send_permits SET state='DENIED',result_state='NOT_SENT' WHERE request_id=? AND state='REGISTERED'", (envelope.request_id,))
                    AuditLog(conn).record(Actor.SYSTEM, "network.guest_send_denied", envelope.session_id,
                                         {"request_id": envelope.request_id, "control": reason}, commit=False)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    with self._lock:
                        self._jobs.pop(data["job_id"], None)
                return {"allowed": False, "reason": reason}
            finally:
                conn.close()

    def result(self, request_id, state):
        if state not in ("NOT_SENT", "UNKNOWN", "RESPONSE_RECEIVED"):
            raise ValueError("Invalid delivery state")
        conn = db.connect(self.guard.settings.db_path)
        try:
            row = conn.execute("SELECT session_id,result_state FROM network_send_permits WHERE request_id=?", (request_id,)).fetchone()
            if not row:
                raise ValueError("Unknown send permit")
            if row[1] in ("NOT_SENT", "RESPONSE_RECEIVED") and row[1] != state:
                raise ValueError("Final delivery state cannot be overwritten")
            if row[1] != state:
                with _AUDIT_LOCK:
                    conn.execute("UPDATE network_send_permits SET result_state=? WHERE request_id=?", (state, request_id))
                    AuditLog(conn).record(Actor.SYSTEM, "network.guest_send_result", row[0],
                        {"request_id": request_id, "delivery": state}, commit=False)
                    conn.commit()
        finally:
            conn.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        with self._lock:
            self._jobs.clear()
        self._temporary.cleanup()
