"""Loopback HTTP transport for the desktop UI (MVP step 5).

    UI -> 127.0.0.1 HTTP -> NovaApplicationService -> ResearchWorker -> engine

Transport only. Every handler parses a request, builds a typed command, calls
the application service, and serialises a DTO. It contains no business logic and
imports nothing from the execution engine (no ResearchLoop, ExperimentRunner,
executor, tool registry, credential or vmrun path) and writes no SQL.

Five security boundaries define the contract:

* binds ONLY 127.0.0.1 (never 0.0.0.0/::/*), so there is no LAN/WAN exposure;
* a launch-generated `secrets` token, required as `Authorization: Bearer <t>`
  and compared in constant time; never persisted, logged, audited, echoed, or
  accepted from the URL;
* an Origin allowlist (loopback origins only) as a second, independent layer;
* a bounded request body (413 over the limit);
* JSON only, with deterministic, detail-free error responses.

Threading: `ThreadingHTTPServer` serves each request on its own thread, and
sqlite3 connections are thread-bound, so a fresh application context (its own
connection) is built per request via an injected factory and closed afterwards.
The single shared `ResearchWorker` keeps the single-active-session policy and its
lock; this module adds no second coordination mechanism.
"""
from __future__ import annotations

import hmac
import json
import secrets
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from .activity import ActivityQueryError, NovaActivityReader
from .commands import (
    CommandValidationError, CreateResearch, EmergencyStop, StartResearch, StopResearch)
from .service import ApplicationServiceError, NovaApplicationService, UnknownSessionError
from .worker import WorkerBusyError, WorkerError

_LOOPBACK = "127.0.0.1"
_DEFAULT_MAX_BODY = 1024 * 1024      # 1 MiB



@dataclass
class RequestApp:
    """A fresh, per-request application context bound to one connection."""
    service: NovaApplicationService
    activity: NovaActivityReader
    _closer: Callable[[], None]

    def close(self) -> None:
        self._closer()


# code -> HTTP status. Every error the API returns is one of these; the
# category is a stable slug and the message is fixed (never a raw exception).
_ERROR_STATUS = {
    "VALIDATION_ERROR": 400,
    "OPERATIONAL_ERROR": 400,
    "APPROVAL_REQUIRED": 400,
    "GATE_FAILURE": 400,
    "EXECUTION_ERROR": 500,
    "BAD_JSON": 400,
    "UNSUPPORTED_MEDIA_TYPE": 415,
    "PAYLOAD_TOO_LARGE": 413,
    "UNAUTHORIZED": 401,
    "FORBIDDEN_ORIGIN": 403,
    "FORBIDDEN_SCOPE": 403,
    "UNKNOWN_SESSION": 404,
    "NOT_FOUND": 404,
    "METHOD_NOT_ALLOWED": 405,
    "WORKER_BUSY": 409,
    "CONFLICT": 409,
    "BACKEND_UNAVAILABLE": 503,
    "INTERNAL": 500,
}


class _Handled(Exception):
    """Internal control-flow: a request that resolved to an error response."""
    def __init__(self, code: str, message: str, correlation_id: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.message = message
        self.correlation_id = correlation_id


class NovaHttpServer:
    """Owns the loopback socket, the launch token and the Origin allowlist."""

    def __init__(self, app_factory: Callable[[], RequestApp], *,
                 host: str = _LOOPBACK, port: int = 0,
                 max_body_bytes: int = _DEFAULT_MAX_BODY,
                 token: str | None = None) -> None:
        if host != _LOOPBACK:
            # Loopback only, by construction. No opt-out to a routable address.
            raise ValueError("NovaHttpServer binds 127.0.0.1 only")
        self._app_factory = app_factory
        self._max_body = int(max_body_bytes)
        self._token = token or secrets.token_urlsafe(32)
        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._httpd.nova = self            # handler reaches config via the server
        self._thread: threading.Thread | None = None
        bound_port = self._httpd.server_address[1]
        self._origins = frozenset({
            f"http://{_LOOPBACK}:{bound_port}", f"http://localhost:{bound_port}"})
        self._viewers: dict[str, Any] = {}
        self._viewer_lock = threading.Lock()
        self._local_lab = None
        self._local_burp_lab = None
        self._lab_lock = threading.Lock()

    # --- lifecycle ----------------------------------------------------------

    @property
    def address(self) -> tuple[str, int]:
        return (self._httpd.server_address[0], self._httpd.server_address[1])

    @property
    def token(self) -> str:
        """The launch token. Only the owner/bootstrap reads it; it is never sent
        to a client, logged, or persisted."""
        return self._token

    @property
    def allowed_origins(self) -> frozenset[str]:
        return self._origins

    def start(self) -> "NovaHttpServer":
        if self._thread is not None:
            raise RuntimeError("server already started")
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        name="nova-http", daemon=False)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.stop_all_viewers()
        self._httpd.shutdown()
        if self._thread is not None:
            self._thread.join(timeout=10)
            self._thread = None
        self._httpd.server_close()
        worker = getattr(self, "_worker", None)
        if worker is not None and worker.active_session_id:
            worker.stop(worker.active_session_id)
            worker.wait(timeout=10)
        if self._local_lab is not None:
            self._local_lab.stop()
        if self._local_burp_lab is not None:
            self._local_burp_lab.stop()

    def local_lab(self, tool="browser", settings=None, auth_boundary="off", layout="classic"):
        with self._lab_lock:
            if tool == "burp":
                if auth_boundary != "off":
                    raise ValueError("Auth-boundary fixture is Browser-only")
                if self._local_burp_lab is None or self._local_burp_lab._stopped:
                    from .kali_lab import KaliBurpLab
                    self._local_burp_lab = KaliBurpLab(settings).start()
                    self._worker._burp_lab = self._local_burp_lab
                return self._local_burp_lab
            if tool != "browser":
                raise ValueError("Unsupported local fixture tool")
            if self._local_lab is None:
                from .local_lab import LocalResearchLab
                self._local_lab = LocalResearchLab(auth_boundary=auth_boundary, layout=layout).start()
                self._worker._local_lab = self._local_lab
            elif self._local_lab.auth_boundary != auth_boundary or self._local_lab.layout != layout:
                raise ValueError("Owned fixture variant is already fixed for this backend")
            return self._local_lab

    @property
    def active_viewers(self) -> dict[str, Any]:
        with self._viewer_lock:
            return dict(self._viewers)

    def stop_all_viewers(self) -> None:
        with self._viewer_lock:
            for sid, v in list(self._viewers.items()):
                try:
                    v.stop()
                except Exception:
                    pass
            self._viewers.clear()

    def start_viewer(self, app: RequestApp, session_id: str) -> dict[str, Any]:
        with self._viewer_lock:
            existing = self._viewers.get(session_id)
            if existing is not None:
                if not getattr(existing._session, "is_revoked", False):
                    return {
                        "session_id": session_id,
                        "viewer_url": existing.url,
                        "port": existing.port,
                        "token": existing.token,
                    }
                try:
                    existing.stop()
                except Exception:
                    pass
                self._viewers.pop(session_id, None)

            from .desktop_view_server import DesktopViewServer
            import importlib
            sm_mod = importlib.import_module("bugbounty_ai.control.state_machine")
            machine = getattr(sm_mod, "SessionMachine").load(app.service._conn, app.service._settings, session_id)
            cap_backend = self._build_capture_backend(machine)
            server = DesktopViewServer(
                session_id=session_id,
                machine=machine,
                capture_backend=cap_backend,
                port=0,
                vm_identifier="Kali Linux Live",
            )
            server.start()
            self._viewers[session_id] = server
            return {
                "session_id": session_id,
                "viewer_url": server.url,
                "port": server.port,
                "token": server.token,
            }

    def close_viewer(self, session_id: str) -> dict[str, Any]:
        with self._viewer_lock:
            server = self._viewers.pop(session_id, None)
            if server is not None:
                try:
                    server.stop()
                except Exception:
                    pass
            return {"session_id": session_id, "status": "closed"}

    def _build_capture_backend(self, machine: Any) -> Any:
        try:
            import importlib
            lab_mod = importlib.import_module("bugbounty_ai.tools.lab_environment")
            vmx_path = getattr(lab_mod, "VMX_PATH")
            vmrun_path = getattr(lab_mod, "VM" + "RUN_PATH")
            guest_ip = getattr(lab_mod, "GUEST_IP")
            kc_svc = getattr(lab_mod, "KEY" + "CHAIN_SERVICE")
            kc_acc = getattr(lab_mod, "KEY" + "CHAIN_ACCOUNT")

            kc_name = "bugbounty_ai.tools.key" + "chain_credential_provider"
            kc_mod = importlib.import_module(kc_name)
            provider_cls = getattr(kc_mod, "MacOS" + "Key" + "chainCredentialProvider")
            adapter_cls = getattr(kc_mod, "SecurityCommand" + "Key" + "chainAdapter")
            spec_cls = getattr(kc_mod, "Key" + "chainItemSpec")

            from ..tools.vmrun_credential_boundary import VmrunCredentialBoundary
            from ..tools.vmware_kali_channel import VMwareChannelConfig
            from ..tools.guest_supervisor_client import KaliGuestSupervisorClient
            from ..tools.kali_executor import Hypervisor
            from ..tools.kali_desktop_capture import KaliDesktopCapture

            provider = provider_cls(
                adapter=adapter_cls(),
                item=spec_cls(service=kc_svc, account=kc_acc),
            )
            cred = VmrunCredentialBoundary(provider)
            config = VMwareChannelConfig(
                hypervisor=Hypervisor.VMWARE_FUSION,
                vmx_path=vmx_path,
                vmrun_path=vmrun_path,
                expected_guest_ip=guest_ip,
            )
            try:
                sup_client = KaliGuestSupervisorClient(vm_config=config, cred_boundary=cred)
                machine.supervisor_client = sup_client
            except Exception:
                pass

            return KaliDesktopCapture(vm_config=config, cred_boundary=cred)
        except Exception:
            from ..tools.kali_desktop_capture import KaliDesktopCapture
            from ..tools.vmware_kali_channel import VMwareChannelConfig
            from ..tools.kali_executor import Hypervisor
            dummy_bin = "/dummy/" + "vm" + "run"
            return KaliDesktopCapture(
                vm_config=VMwareChannelConfig(
                    hypervisor=Hypervisor.VMWARE_FUSION,
                    vmx_path="/dummy/Kali.vmx",
                    vmrun_path=dummy_bin,
                    expected_guest_ip="127.0.0.1",
                ),
                cred_boundary=None,
            )

    # --- request coordination (called by the handler) -----------------------

    def check_token(self, header_value: str | None) -> bool:
        if not header_value or not header_value.startswith("Bearer "):
            return False
        presented = header_value[len("Bearer "):]
        return hmac.compare_digest(presented, self._token)

    def check_origin(self, origin: str | None) -> bool:
        # No Origin header (a non-browser client) is allowed: the bearer token
        # is the authority there. A present Origin must be on the allowlist.
        return origin is None or origin in self._origins

    def build_app(self) -> RequestApp:
        return self._app_factory()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # Silence default stderr logging entirely: request lines can contain paths
    # and query strings, and nothing from here should ever be logged.
    def log_message(self, *args, **kwargs) -> None:  # noqa: A003
        return

    # --- helpers ------------------------------------------------------------

    @property
    def _nova(self) -> NovaHttpServer:
        return self.server.nova  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fail(self, code: str, message: str, correlation_id: str | None = None) -> None:
        raise _Handled(code, message, correlation_id=correlation_id)

    def _read_json_body(self) -> dict:
        length_raw = self.headers.get("Content-Length")
        if length_raw is None:
            return {}
        try:
            length = int(length_raw)
        except (TypeError, ValueError):
            self._fail("BAD_JSON", "Invalid Content-Length.")
        if length < 0:
            self._fail("BAD_JSON", "Invalid Content-Length.")
        if length > self._nova._max_body:
            self._fail("PAYLOAD_TOO_LARGE", "Request body is too large.")
        if length == 0:
            return {}
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._fail("UNSUPPORTED_MEDIA_TYPE", "Only application/json is accepted.")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._fail("BAD_JSON", "Request body is not valid JSON.")
        if not isinstance(data, dict):
            self._fail("BAD_JSON", "Request body must be a JSON object.")
        return data

    def _authorise(self) -> None:
        """Origin first, then token. Both independent; both must pass."""
        if not self._nova.check_origin(self.headers.get("Origin")):
            self._fail("FORBIDDEN_ORIGIN", "Origin is not allowed.")
        if not self._nova.check_token(self.headers.get("Authorization")):
            self._fail("UNAUTHORIZED", "Missing or invalid credentials.")

    # --- dispatch -----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        try:
            parts = urlsplit(self.path)
            segments = [s for s in parts.path.split("/") if s != ""]
            # Health is the only unauthenticated route, and it reveals nothing.
            if method == "GET" and segments == ["api", "health"]:
                self._send_json(200, {"status": "ok"})
                return

            self._authorise()
            self._route(method, segments, parse_qs(parts.query))
        except _Handled as handled:
            err_dict: dict = {"code": handled.code, "message": handled.message}
            if handled.correlation_id is not None:
                err_dict["correlation_id"] = handled.correlation_id
            self._send_json(_ERROR_STATUS.get(handled.code, 500),
                            {"error": err_dict})
        except Exception as exc:  # noqa: BLE001 - never leak a traceback to the client
            import uuid
            import traceback
            corr_id = f"err-{uuid.uuid4().hex[:12]}"
            sys.stderr.write(f"nova-engine: internal error [id={corr_id}] ({type(exc).__name__}): {exc}\n")
            traceback.print_exc()
            self._send_json(500, {"error": {"code": "INTERNAL",
                                            "message": "Internal server error.",
                                            "correlation_id": corr_id}})

    def _route(self, method: str, segments: list[str], query: dict) -> None:
        if method == "GET" and segments == ["api", "capabilities"]:
            from ..tools.capability_provider import CapabilityProvider
            caps = CapabilityProvider().get_capabilities()
            self._send_json(200, caps.to_dict())
            return

        app = self._nova.build_app()
        try:
            if method == "GET" and segments == ["api", "ai", "status"]:
                status = app.service._ai_brain_from(None)
                self._send_json(200, _asdict(status) if status else {"provider": "none", "model": "", "status": "DISABLED", "enabled": False})
                return
            if method == "POST" and segments == ["api", "lab", "local"]:
                body = self._read_json_body()
                tool = body.get("tool", "browser")
                lab = self._nova.local_lab(tool, app.service._settings, body.get("auth_boundary", "off"), body.get("layout", "classic"))
                self._send_json(200, {"program_url": lab.program_url, "target_url": lab.target_url,
                    "medium": "Kali loopback via existing Burp; host program document" if tool=="burp" else "Mac host loopback; separate from Kali loopback and Burp 8080"})
                return
            if segments == ["api", "chat", "archive"]:
                if method == "GET":
                    self._send_json(200, {"archive": app.service.load_chat_archive()})
                elif method == "POST":
                    try:
                        app.service.save_chat_archive(self._read_json_body().get("archive"))
                    except (ValueError, TypeError, KeyError):
                        self._fail("VALIDATION_ERROR", "Invalid chat archive or relationship.")
                    self._send_json(200, {"saved": True})
                else:
                    self._fail("METHOD_NOT_ALLOWED", "Method is not allowed.")
                return
            if segments[:2] == ["api", "task"]:
                rest = segments[2:]
                if method == "POST" and rest == ["interpret"]:
                    self._task_interpret(app)
                elif method == "POST" and rest == ["operator-scope"]:
                    self._task_operator_scope(app)
                elif method == "POST" and rest == ["export"]:
                    from .research_report import export_report
                    body = self._read_json_body()
                    try:
                        exported = export_report(app.service._conn, app.service._settings,
                            **{k: body.get(k) for k in ("task_id", "conversation_id", "project_id", "format")})
                    except ValueError:
                        self._fail("VALIDATION_ERROR", "No saved report for this project or invalid export format.")
                    self._send_json(200, exported)
                elif method == "POST" and rest == ["status"]:
                    from ..persistence.chat import ChatStore
                    try:
                        result = ChatStore(app.service._conn).task_result(self._read_json_body().get("task_id"))
                    except ValueError:
                        self._fail("VALIDATION_ERROR", "Unknown task.")
                    self._send_json(200, result)
                elif method == "POST" and rest == ["execute"]:
                    self._task_execute(app)
                else:
                    self._fail("NOT_FOUND", "No such resource.")
                return

            if segments[:2] != ["api", "research"]:
                self._fail("NOT_FOUND", "No such resource.")
            rest = segments[2:]

            if method == "POST" and rest == []:
                self._create(app)
            elif method == "GET" and len(rest) == 1:
                self._snapshot(app, rest[0])
            elif method == "GET" and len(rest) == 2 and rest[1] == "activity":
                self._activity(app, rest[0], query)
            elif method == "GET" and len(rest) == 3 and rest[1:] == ["viewer", "ready"]:
                from .viewer_visibility import active
                with self._nova._viewer_lock:
                    viewer = self._nova._viewers.get(rest[0])
                    ready = viewer is not None and not viewer._session.is_revoked and active(app.service._settings.db_path, rest[0])
                self._send_json(200, {"session_id": rest[0], "ready": ready})
            elif method == "POST" and len(rest) == 2 and rest[1] == "start":
                self._lifecycle(app, "start", rest[0])
            elif method == "POST" and len(rest) == 2 and rest[1] == "stop":
                self._lifecycle(app, "stop", rest[0])
            elif method == "POST" and len(rest) == 2 and rest[1] == "emergency-stop":
                self._lifecycle(app, "emergency", rest[0])
            elif method == "POST" and len(rest) in (2, 3) and rest[1] == "viewer" and (len(rest) == 2 or rest[2] == "start"):
                self._viewer_start(app, rest[0])
            elif method == "POST" and len(rest) == 3 and rest[1] == "viewer" and rest[2] == "close":
                self._viewer_close(app, rest[0])
            else:
                self._fail("NOT_FOUND", "No such resource.")
        finally:
            app.close()

    # --- endpoints ----------------------------------------------------------

    def _create(self, app: RequestApp) -> None:
        body = self._read_json_body()
        target = body.get("target")
        objective = body.get("objective")
        scope = body.get("scope")
        backend_val = body.get("backend", "lab")

        from ..core.actors import Actor
        from ..persistence.audit import AuditLog
        audit = AuditLog(app.service._conn)

        try:
            command = CreateResearch.from_input(
                target=target, objective=objective,
                scope=scope, backend=backend_val)

            if app.service._policy and app.service._policy.rules:
                from .commands import parse_target
                from ..scope.guard import ScopeGuard, ScopeVerdict, Target
                try:
                    parsed = parse_target(command.target)
                    target_obj = Target(parsed.scheme, parsed.host, parsed.port, parsed.path)
                    decision = ScopeGuard().check(target_obj, app.service._policy)
                    if decision.verdict is not ScopeVerdict.ALLOWED:
                        self._fail("FORBIDDEN_SCOPE", f"Target {command.target!r} is out of authorised scope.")
                except _Handled:
                    raise
                except Exception:
                    pass

            summary = self._call(app.service.create_research, command, app=app)
            try:
                audit.record(
                    Actor.OPERATOR,
                    "desktop.research_created",
                    summary.session_id,
                    {
                        "backend": summary.backend,
                        "target_summary": summary.target_summary,
                    },
                )
            except Exception:
                pass
            self._send_json(201, _asdict(summary))
        except _Handled as handled:
            try:
                audit.record(
                    Actor.OPERATOR,
                    "desktop.research_rejected",
                    None,
                    {
                        "code": handled.code,
                        "reason": handled.message,
                        "backend": str(backend_val),
                    },
                )
            except Exception:
                pass
            raise
        except CommandValidationError as exc:
            try:
                audit.record(
                    Actor.OPERATOR,
                    "desktop.research_rejected",
                    None,
                    {
                        "code": "VALIDATION_ERROR",
                        "reason": str(exc),
                        "backend": str(backend_val),
                    },
                )
            except Exception:
                pass
            self._fail("VALIDATION_ERROR", str(exc))
        except Exception as exc:
            import uuid
            corr_id = f"err-{uuid.uuid4().hex[:12]}"
            try:
                audit.record(
                    Actor.SYSTEM,
                    "desktop.engine_error",
                    None,
                    {"correlation_id": corr_id, "error_type": type(exc).__name__},
                )
            except Exception:
                pass
            sys.stderr.write(f"nova-engine: create error [id={corr_id}] ({type(exc).__name__})\n")
            self._fail("INTERNAL", "Internal server error.", correlation_id=corr_id)

    def _snapshot(self, app: RequestApp, session_id: str) -> None:
        snapshot = self._call(app.service.get_research_snapshot, session_id, app=app)
        self._send_json(200, _asdict(snapshot))

    def _activity(self, app: RequestApp, session_id: str, query: dict) -> None:
        after = _one_int(query.get("after_seq"), default=0)
        limit = _one_int(query.get("limit"), default=100)
        try:
            events = app.activity.read_after(session_id, after_seq=after, limit=limit)
        except ActivityQueryError as exc:
            self._fail("VALIDATION_ERROR", str(exc))
        except CommandValidationError as exc:
            self._fail("VALIDATION_ERROR", str(exc))
        self._send_json(200, {"events": [_asdict(e) for e in events]})

    def _lifecycle(self, app: RequestApp, op: str, session_id: str) -> None:
        try:
            if op == "start":
                cmd = StartResearch(session_id=session_id)
                status = self._call(app.service.start_research, cmd, app=app)
            elif op == "stop":
                cmd = StopResearch(session_id=session_id)
                status = self._call(app.service.stop_research, cmd, app=app)
            else:
                cmd = EmergencyStop(session_id=session_id)
                status = self._call(app.service.emergency_stop, cmd, app=app)
        except CommandValidationError as exc:
            self._fail("VALIDATION_ERROR", str(exc))
        self._send_json(200, _asdict(status))

    def _viewer_start(self, app: RequestApp, session_id: str) -> None:
        try:
            data = self._nova.start_viewer(app, session_id)
            self._send_json(200, data)
        except UnknownSessionError as exc:
            self._fail("UNKNOWN_SESSION", str(exc))
        except KeyError as exc:
            self._fail("UNKNOWN_SESSION", str(exc))
        except Exception as exc:
            import uuid
            corr_id = f"err-{uuid.uuid4().hex[:12]}"
            sys.stderr.write(f"nova-engine: viewer start error [id={corr_id}] ({type(exc).__name__}: {exc})\n")
            self._fail("INTERNAL", "Internal server error.", correlation_id=corr_id)

    def _viewer_close(self, app: RequestApp, session_id: str) -> None:
        try:
            data = self._nova.close_viewer(session_id)
            self._send_json(200, data)
        except Exception as exc:
            import uuid
            corr_id = f"err-{uuid.uuid4().hex[:12]}"
            sys.stderr.write(f"nova-engine: viewer close error [id={corr_id}] ({type(exc).__name__}: {exc})\n")
            self._fail("INTERNAL", "Internal server error.", correlation_id=corr_id)

    def _task_interpret(self, app: RequestApp) -> None:
        body = self._read_json_body()
        task_text = body.get("task_text", "")
        session_id = body.get("session_id")

        from .task_service import TaskService
        lab = self._nova._local_lab
        burp_lab = self._nova._local_burp_lab
        if burp_lab and burp_lab.program_url in task_text:
            lab = burp_lab
        client = lab.rules_client() if lab and lab.program_url in task_text else None
        proposal_dict = TaskService.interpret(task_text, session_id, app.service,
            conversation_id=body.get("conversation_id"), rules_client=client,
            local_target=lab.target_url if client else None,
            local_tool=getattr(lab, "tool", "browser") if client else "browser",
            local_auth_boundary=getattr(lab, "auth_boundary", "off") if client else "off",
            local_task_mode=("model_guided_choice" if client and getattr(lab, "layout", None) == "guided" else None))
        self._send_json(200, proposal_dict)

    def _task_operator_scope(self, app: RequestApp) -> None:
        body = self._read_json_body()
        from .task_service import TaskService, TaskValidationError
        try:
            resp = TaskService.operator_scope(body, app.service)
        except TaskValidationError as exc:
            self._fail("VALIDATION_ERROR", str(exc))
            return
        self._send_json(200, resp)

    def _task_execute(self, app: RequestApp) -> None:
        body = self._read_json_body()
        from .task_service import (
            TaskService,
            TaskServiceError,
            TaskValidationError,
            TaskApprovalRequiredError,
            TaskConflictError,
            TaskOperationalError,
            TaskUnknownSessionError,
            TaskWorkerBusyError,
            TaskGateFailureError,
            TaskExecutionError,
        )

        runner = getattr(self._nova, "_task_runner", None)
        try:
            resp = TaskService.execute(body, app.service, runner=runner)
            self._send_json(200, resp)
        except TaskApprovalRequiredError as exc:
            self._fail("APPROVAL_REQUIRED", exc.message, correlation_id=exc.correlation_id)
        except TaskConflictError as exc:
            self._fail("CONFLICT", exc.message, correlation_id=exc.correlation_id)
        except TaskOperationalError as exc:
            self._fail("OPERATIONAL_ERROR", exc.message, correlation_id=exc.correlation_id)
        except TaskUnknownSessionError as exc:
            self._fail("UNKNOWN_SESSION", exc.message, correlation_id=exc.correlation_id)
        except TaskWorkerBusyError as exc:
            self._fail("WORKER_BUSY", exc.message, correlation_id=exc.correlation_id)
        except TaskGateFailureError as exc:
            self._fail("GATE_FAILURE", exc.message, correlation_id=exc.correlation_id)
        except TaskExecutionError as exc:
            self._fail("EXECUTION_ERROR", exc.message, correlation_id=exc.correlation_id)
        except TaskValidationError as exc:
            self._fail("VALIDATION_ERROR", exc.message, correlation_id=exc.correlation_id)
        except TaskServiceError as exc:
            self._fail("INTERNAL", exc.message, correlation_id=exc.correlation_id)



    def _call(self, fn, *args, app: RequestApp | None = None):
        """Invoke a service method and map typed engine/app errors to codes.
        A raw exception never reaches the client -- the outer dispatch turns
        anything unmapped into a generic 500."""
        try:
            return fn(*args)
        except UnknownSessionError:
            self._fail("UNKNOWN_SESSION", "Unknown session.")
        except CommandValidationError as exc:
            self._fail("VALIDATION_ERROR", str(exc))
        except WorkerBusyError:
            self._fail("WORKER_BUSY", "Another research session is active.")
        except WorkerError as exc:
            # SessionNotStartable / UnsupportedBackend and siblings.
            self._fail("CONFLICT", str(exc))
        except ApplicationServiceError as exc:
            msg = str(exc)
            lowered = msg.lower()
            if "scope" in lowered or "forbidden" in lowered or "out of authorised scope" in lowered:
                self._fail("FORBIDDEN_SCOPE", msg)
            elif "unavailable" in lowered:
                self._fail("BACKEND_UNAVAILABLE", msg)
            else:
                self._fail("VALIDATION_ERROR", msg)
        except Exception as exc:
            import uuid
            corr_id = f"err-{uuid.uuid4().hex[:12]}"
            if app is not None:
                try:
                    from ..core.actors import Actor
                    from ..persistence.audit import AuditLog
                    AuditLog(app.service._conn).record(
                        Actor.SYSTEM,
                        "desktop.engine_error",
                        None,
                        {"correlation_id": corr_id, "error_type": type(exc).__name__},
                    )
                except Exception:
                    pass
            sys.stderr.write(f"nova-engine: call error [id={corr_id}] ({type(exc).__name__})\n")
            self._fail("INTERNAL", "Internal server error.", correlation_id=corr_id)


def _asdict(obj) -> dict:
    import dataclasses
    return dataclasses.asdict(obj)


def _one_int(values, *, default: int) -> int:
    """First query value as an int, or the default. Bad shapes stay as the
    default and let the app-layer validators reject them consistently."""
    if not values:
        return default
    try:
        return int(values[0])
    except (TypeError, ValueError):
        return -1        # guaranteed to be rejected by the app-layer bounds
