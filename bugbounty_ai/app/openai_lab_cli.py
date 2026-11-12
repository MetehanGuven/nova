"""Terminal entry point for one disposable, loopback-only OpenAI LAB task.

The command calls Nova's existing authenticated loopback API. It does not
construct a second research loop, executor, scope guard, or report pipeline.
The OpenAI key is collected with hidden input and lives only in this process.
"""
from __future__ import annotations

import argparse
import ast
from contextlib import contextmanager
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from .desktop_backend import BackendConfig, build_server
from ..budget.limits import BudgetScope
from ..budget.store import BudgetStore
from ..config.settings import Settings
from ..control.state_machine import InvalidTransition, SessionMachine
from ..core.actors import Actor, utc_now_iso
from ..persistence import db
from ..research.ai.config import (
    ENV_MAX_CONSULTATIONS,
    ENV_MAX_OUTPUT,
    ENV_OPENAI_LAB_PROFILE,
    ENV_OPENAI_LAB_ENABLED,
    ENV_PROVIDER,
    ENV_TIMEOUT,
    OPENAI_LAB_CALL_CAP,
    OPENAI_LAB_GUIDED_CALL_CAP,
    OPENAI_LAB_GUIDED_HTTP_CAP,
    OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP,
    OPENAI_LAB_GUIDED_ITERATION_CAP,
    OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP,
    OPENAI_LAB_GUIDED_PROFILE,
    OPENAI_LAB_GUIDED_TIMEOUT_S,
    OPENAI_LAB_INPUT_TOKEN_CAP,
    OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP,
    OPENAI_LAB_MODEL,
    OPENAI_LAB_OUTPUT_TOKEN_CAP,
    OPENAI_LAB_TIMEOUT_S,
    PROVIDER_OPENAI_LAB,
)
from ..providers.openai_responses import (
    GUIDED_TOTAL_GENERATION_RESERVE_USD,
    GUIDED_TOTAL_TOKEN_RESERVE,
    TOTAL_GENERATION_RESERVE_USD,
)


API_KEY_ENV = "OPENAI_API_KEY"
RUN_ROOT_PARTS = (".nova", "openai-lab-runs")
RUN_MANIFEST = "run.json"
RESULT_FILE = "result.json"
_MAX_LOCAL_RESPONSE = 2_000_000
GUIDED_TOTAL_RUNTIME_S = 420.0
GUIDED_STOP_CONFIRMATION_S = 15.0


class LabCLIError(RuntimeError):
    """Safe, non-secret error for the terminal boundary."""


def _run_root(home: str | os.PathLike | None = None) -> Path:
    base = Path(home).expanduser() if home is not None else Path.home()
    return base.joinpath(*RUN_ROOT_PARTS)


def _write_json_private(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = -1
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
    finally:
        if fd >= 0:
            os.close(fd)
        temp.unlink(missing_ok=True)


def _read_json_private(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise LabCLIError("Run record is missing or is not a regular file.")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise LabCLIError("Run record could not be read.") from None
    if not isinstance(value, dict):
        raise LabCLIError("Run record has an invalid shape.")
    return value


def _create_run_lock(root: Path, run_id: str) -> Path:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = root / ".active.lock"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(lock, flags, 0o600)
    except FileExistsError:
        raise LabCLIError(
            "An OpenAI LAB run lock already exists. Do not replay or remove it "
            "until you have checked the recorded run and process."
        ) from None
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(json.dumps({"pid": os.getpid(), "run_id": run_id}) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return lock


@contextmanager
def _temporary_environment(values: dict[str, str]):
    sentinel = object()
    previous = {key: os.environ.get(key, sentinel) for key in values}
    try:
        os.environ.update(values)
        yield
    finally:
        for key, value in previous.items():
            if value is sentinel:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _backend_json(server, method: str, route: str, payload: dict | None = None,
                  *, timeout_s: float = 15.0) -> dict:
    """One authenticated request to this command's own loopback backend."""
    data = None if payload is None else json.dumps(
        payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    url = f"http://127.0.0.1:{server.address[1]}{route}"
    headers = {"Authorization": "Bearer " + server.token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout_s) as response:
            raw = response.read(_MAX_LOCAL_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read(65536))
            code = body.get("error", {}).get("code", "backend_error")
        except Exception:
            code = "backend_error"
        raise LabCLIError(f"Nova local backend refused the request ({code}).") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise LabCLIError("Nova local backend request failed; it was not retried.") from None
    if len(raw) > _MAX_LOCAL_RESPONSE:
        raise LabCLIError("Nova local backend response exceeded its read bound.")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise LabCLIError("Nova local backend returned invalid JSON.") from None
    if not isinstance(value, dict):
        raise LabCLIError("Nova local backend returned an invalid response.")
    return value


def _valid_local_proposal(proposal: dict, lab) -> tuple[bool, str]:
    """Fail closed on the one fixed synthetic source-backed task."""
    if proposal.get("status") != "PROPOSED":
        return False, ("The existing task interpreter did not produce an executable proposal "
                       f"(status={proposal.get('status')!r}, capability={proposal.get('capability')!r}).")
    if proposal.get("capability") != "program.research_campaign":
        return False, "The proposed capability is not the local research campaign."
    if proposal.get("target") != lab.target_url:
        return False, "The proposed target does not match this command's owned loopback fixture."
    policy = proposal.get("candidate_policy")
    if not isinstance(policy, dict):
        return False, "A source-backed local policy was not produced."
    if policy.get("program") != lab.program_url or policy.get("source_url") != lab.program_url:
        return False, "The policy is not bound to this run's owned local program document."
    source = proposal.get("source_acquisition")
    if not isinstance(source, dict) or source.get("status") != "SUCCESS":
        return False, "The local program document was not read successfully."
    if lab.target_url + "excluded" not in policy.get("out_of_scope", []):
        return False, "The source-derived out-of-scope path is missing."
    if not any(
        isinstance(rule, dict) and rule.get("allowed") is True
        and rule.get("action_or_condition") == "observe.response"
        for rule in policy.get("testing_rules", [])
    ):
        return False, "The source does not explicitly allow read-only response observation."
    return True, ""


def _archive(project_id: str, conversation_id: str, messages: list[dict]) -> dict:
    return {
        "projects": [{"id": project_id, "name": "Disposable OpenAI LAB"}],
        "conversations": [{
            "id": conversation_id, "projectId": project_id,
            "title": "Single synthetic loopback task", "updatedAt": utc_now_iso(),
            "taskState": {"messages": messages},
        }],
        "activeId": conversation_id,
    }


def _audit_and_evidence_summary(db_path: str, session_id: str, task_result: dict,
                                fixture_hits: list[str], fixture_document_hits: list[str],
                                *, task_mode: str = "auth_boundary") -> dict:
    guided = task_mode == OPENAI_LAB_GUIDED_PROFILE
    call_cap = OPENAI_LAB_GUIDED_CALL_CAP if guided else OPENAI_LAB_CALL_CAP
    input_cap = OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP if guided else OPENAI_LAB_INPUT_TOKEN_CAP
    output_cap = OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP if guided else OPENAI_LAB_OUTPUT_TOKEN_CAP
    timeout_cap = OPENAI_LAB_GUIDED_TIMEOUT_S if guided else OPENAI_LAB_TIMEOUT_S
    generation_reserve = (GUIDED_TOTAL_GENERATION_RESERVE_USD if guided
                          else TOTAL_GENERATION_RESERVE_USD)
    conn = db.connect(db_path)
    try:
        state_row = conn.execute(
            "SELECT state FROM sessions WHERE session_id=?", (session_id,)
        ).fetchone()
        call_rows = conn.execute(
            "SELECT details FROM audit_events WHERE session_id=? AND action='ai.call' ORDER BY seq",
            (session_id,),
        ).fetchall()
        calls = []
        known_cost = 0.0
        known_usage_count = 0
        successful_count_requests = 0
        provider_results = 0
        for row in call_rows:
            try:
                item = json.loads(row[0])
            except (TypeError, ValueError):
                item = {}
            usage_known = item.get("usage_known") is True
            if usage_known and isinstance(item.get("cost_estimate_usd"), (int, float)):
                known_cost += float(item["cost_estimate_usd"])
                known_usage_count += 1
            metadata = item.get("provider_metadata") or {}
            if metadata.get("input_token_count_request_sent") is True:
                successful_count_requests += 1
            if item.get("provider") == "openai-gpt-6.1-sol-lab":
                provider_results += 1
            calls.append({
                "status": item.get("status", "unknown"),
                "usage_known": usage_known,
                "input_tokens": item.get("prompt_tokens") if usage_known else None,
                "output_tokens_including_reasoning": item.get("completion_tokens") if usage_known else None,
                "generation_cost_estimate_usd": item.get("cost_estimate_usd") if usage_known else None,
                "cost_basis": item.get("cost_basis", "unknown"),
                "input_count_request_confirmed": metadata.get("input_token_count_request_sent") is True,
                "generation_request_sent": metadata.get("generation_request_sent"),
                "decision_summary": item.get("decision_summary"),
            })
        observations = [dict(row) for row in conn.execute(
            "SELECT observation_id,experiment_id,outcome FROM observations WHERE session_id=? ORDER BY created_at,observation_id",
            (session_id,),
        ).fetchall()]
        evidence = [dict(row) for row in conn.execute(
            "SELECT evidence_id,observation_id,quality,integrity_hash FROM evidence WHERE session_id=? ORDER BY created_at,evidence_id",
            (session_id,),
        ).fetchall()]
        findings = [dict(row) for row in conn.execute(
            "SELECT finding_id,status,title FROM findings WHERE session_id=? ORDER BY finding_id",
            (session_id,),
        ).fetchall()]
        accepted = sum(1 for row in conn.execute(
            "SELECT details FROM audit_events WHERE session_id=? AND action='ai.proposal.validation'",
            (session_id,),
        ) if _audit_outcome(row[0]) == "accepted_as_candidate")
        rejected = sum(1 for row in conn.execute(
            "SELECT details FROM audit_events WHERE session_id=? AND action='ai.proposal.validation'",
            (session_id,),
        ) if _audit_outcome(row[0]) == "rejected_by_validator")
        budget_scope_key = f"openai-lab:{session_id}"
        budget = BudgetStore(db_path).get_usage(BudgetScope.CALL, budget_scope_key)
        reserved = int(budget.calls_used)
        unknown_or_unreturned = max(0, reserved - known_usage_count)
        budget_row = conn.execute(
            "SELECT tokens_unknown_calls,cost_unknown_calls FROM budget_usage WHERE scope=? AND scope_key=?",
            (BudgetScope.CALL.value, budget_scope_key),
        ).fetchone()
        unknown_token_calls = int(budget_row["tokens_unknown_calls"]) if budget_row else 0
        unknown_cost_calls = int(budget_row["cost_unknown_calls"]) if budget_row else 0
        # The durable budget ledger is updated before response parsing. It
        # preserves usage from a provider response even if its content later
        # fails finish/schema validation and the AI audit row has no usage.
        # Token-count endpoint fees are not part of this generation subtotal.
        generation_cost_complete = unknown_cost_calls == 0
        proposal_events = {}
        for row in conn.execute(
                "SELECT action,details FROM audit_events WHERE session_id=? "
                "AND action IN ('ai.proposal','ai.proposal.validation') ORDER BY seq",
                (session_id,)):
            try:
                event = json.loads(row["details"])
            except (TypeError, ValueError):
                continue
            proposal_ref = event.get("proposal_ref")
            if not isinstance(proposal_ref, str):
                continue
            item = proposal_events.setdefault(proposal_ref, {"proposal_ref": proposal_ref})
            if row["action"] == "ai.proposal":
                item["suggestion"] = {
                    "target_ref_sha256": event.get("target_ref_sha256"),
                    "vuln_class": event.get("vuln_class"),
                    "action": event.get("proposed_action"),
                }
            else:
                item["validation"] = {
                    "outcome": event.get("outcome"),
                    "reason_code": event.get("reason_code"),
                    "hypothesis_id": event.get("hypothesis_id"),
                }
        for item in proposal_events.values():
            hypothesis_id = (item.get("validation") or {}).get("hypothesis_id")
            if not hypothesis_id:
                item["selected_experiments"] = []
                continue
            item["selected_experiments"] = [dict(exp) for exp in conn.execute(
                """SELECT e.experiment_id,e.target_ref,e.action_type,e.planned_by,e.status,
                          o.observation_id,o.outcome AS observation_outcome
                   FROM experiments e LEFT JOIN observations o
                     ON o.session_id=e.session_id AND o.experiment_id=e.experiment_id
                   WHERE e.session_id=? AND e.hypothesis_id=?
                   ORDER BY e.created_at,e.experiment_id""",
                (session_id, hypothesis_id))]
        execution_lineage = [dict(row) for row in conn.execute(
            """SELECT e.experiment_id,e.hypothesis_id,h.reason AS hypothesis_source,
                      e.target_ref,e.action_type,e.planned_by,e.status,
                      o.observation_id,o.outcome AS observation_outcome,
                      v.evidence_id,v.quality AS evidence_quality
               FROM experiments e
               LEFT JOIN hypotheses h ON h.session_id=e.session_id AND h.hypothesis_id=e.hypothesis_id
               LEFT JOIN observations o ON o.session_id=e.session_id AND o.experiment_id=e.experiment_id
               LEFT JOIN evidence v ON v.session_id=e.session_id AND v.experiment_id=e.experiment_id
               WHERE e.session_id=? ORDER BY e.created_at,e.experiment_id""",
            (session_id,)).fetchall()]
        return {
            "schema": "nova-openai-lab-result-v1",
            "task_status": task_result.get("status", "unknown"),
            "task_status_semantics": "backend execution lifecycle only; not a model-success or vulnerability finding claim",
            "session_state": state_row[0] if state_row else "unknown",
            "session_id": session_id,
            "task_id": task_result.get("task_id"),
            "model": OPENAI_LAB_MODEL,
            "task_mode": task_mode,
            "model_call_limit": call_cap,
            "model_call_slots_reserved": reserved,
            "model_call_audit_records": len(calls),
            "generation_responses_returned_to_brain": provider_results,
            "generation_responses_with_usage_in_ai_audit": known_usage_count,
            "generation_slots_without_usage_detail_in_ai_audit": unknown_or_unreturned,
            "generation_usage_unknown_calls_in_budget_ledger": unknown_token_calls,
            "generation_cost_unknown_calls_in_budget_ledger": unknown_cost_calls,
            "input_token_count_success_records": successful_count_requests,
            "generation_cost_known_subtotal_usd": round(float(budget.cost_used), 8),
            "generation_cost_known_subtotal_in_ai_audit_usd": round(known_cost, 8),
            "generation_cost_total_complete": generation_cost_complete,
            "metadata_request_fee": "unknown_not_included",
            "provider_invoice_verified": False,
            "maximum_generation_reserve_usd": generation_reserve,
            "maximum_token_reserve": (GUIDED_TOTAL_TOKEN_RESERVE if guided else TOTAL_TOKEN_RESERVE),
            "maximum_input_tokens_per_call": input_cap,
            "maximum_output_tokens_per_call_including_reasoning": output_cap,
            "timeout_seconds_per_generation": timeout_cap,
            "http_fixture_target_hits": len(fixture_hits),
            "http_fixture_target_paths": list(fixture_hits),
            "program_document_hits": len(fixture_document_hits),
            "observations": observations,
            "evidence": evidence,
            "findings": findings,
            "model_proposals_accepted_by_existing_validator": accepted,
            "model_proposals_rejected_by_existing_validator": rejected,
            "report_path": task_result.get("report_path"),
            "report_is_model_authored": False,
            "external_submission": False,
            "scope": "owned synthetic 127.0.0.1 fixture only",
            "research_iteration_cap": (OPENAI_LAB_GUIDED_ITERATION_CAP if guided
                                        else OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP),
            "target_http_observation_cap": OPENAI_LAB_GUIDED_HTTP_CAP if guided else 4,
            "total_runtime_cap_seconds": GUIDED_TOTAL_RUNTIME_S if guided else None,
            "model_proposal_lineage": list(proposal_events.values()),
            "execution_lineage": execution_lineage,
            "limitation": "A bounded local task result is not a general research-capability claim.",
            "model_calls": calls,
        }
    finally:
        conn.close()


def _audit_outcome(raw: str) -> str | None:
    try:
        return json.loads(raw).get("outcome")
    except (TypeError, ValueError):
        return None


def _run_record_for_stop(run_dir: Path, root: Path) -> tuple[Path, dict]:
    try:
        resolved_root = root.resolve(strict=False)
        candidate = run_dir.expanduser()
        if candidate.is_symlink():
            raise LabCLIError("Run directory must not be a symbolic link.")
        resolved = candidate.resolve(strict=True)
    except OSError:
        raise LabCLIError("Run directory is unavailable.") from None
    if resolved.parent != resolved_root:
        raise LabCLIError("Run directory must be one direct child of the OpenAI LAB run folder.")
    manifest_path = resolved / RUN_MANIFEST
    if manifest_path.is_symlink():
        raise LabCLIError("Run manifest must not be a symbolic link.")
    record = _read_json_private(manifest_path)
    if record.get("schema") != "nova-openai-lab-run-v1":
        raise LabCLIError("Run record is not for this terminal LAB runner.")
    expected_db = str((resolved / "nova.db").resolve(strict=False))
    if record.get("db_path") != expected_db:
        raise LabCLIError("Run database path does not match its isolated directory.")
    if (resolved / "nova.db").is_symlink() or (resolved / "control").is_symlink():
        raise LabCLIError("Run database/control paths must not be symbolic links.")
    return resolved, record


def _emergency_stop_record(record: dict) -> str:
    session_id = record.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        raise LabCLIError("This run has no created session yet; there is no session emergency stop to latch.")
    db_path, control_dir = record.get("db_path"), record.get("control_dir")
    if not isinstance(db_path, str) or not isinstance(control_dir, str):
        raise LabCLIError("Run record lacks the session control paths.")
    settings = Settings(db_path=db_path, control_dir=control_dir)
    conn = db.connect(db_path)
    try:
        machine = SessionMachine.load(conn, settings, session_id)
        try:
            state = machine.emergency_stop(actor=Actor.HUMAN, reason="terminal_openai_lab_cli")
        except InvalidTransition:
            state = machine.state
            if state.value not in {"STOPPED", "EMERGENCY_STOPPED"}:
                raise
        return state.value
    except KeyError:
        raise LabCLIError("Run session was not found in its isolated database.") from None
    finally:
        conn.close()


def run_once(*, home: str | os.PathLike | None = None, ai_transport=None,
             secret_reader=None, confirm_reader=None, poll_interval: float = 0.25,
             task_mode: str = "auth_boundary") -> dict:
    """Start one approved local task through Nova's existing task service."""
    secret_reader = secret_reader or getpass.getpass
    confirm_reader = confirm_reader or input
    guided = task_mode == OPENAI_LAB_GUIDED_PROFILE
    if task_mode not in ("auth_boundary", OPENAI_LAB_GUIDED_PROFILE):
        raise LabCLIError("Unsupported local task profile.")
    call_cap = OPENAI_LAB_GUIDED_CALL_CAP if guided else OPENAI_LAB_CALL_CAP
    input_cap = OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP if guided else OPENAI_LAB_INPUT_TOKEN_CAP
    output_cap = OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP if guided else OPENAI_LAB_OUTPUT_TOKEN_CAP
    timeout_cap = OPENAI_LAB_GUIDED_TIMEOUT_S if guided else OPENAI_LAB_TIMEOUT_S
    generation_reserve = (GUIDED_TOTAL_GENERATION_RESERVE_USD if guided
                          else TOTAL_GENERATION_RESERVE_USD)
    print("Yalnız Nova'nın sentetik 127.0.0.1 laboratuvarı çalışır; dış hedef kullanılmaz.")
    if guided:
        print("Profil: ilk HTTP gözleminden sonra model-seçimi; en çok 2 üretim çağrısı.")
        print("Çağrı başına üst sınır: 8.000 girdi / düşünme dahil 4.096 çıktı tokeni; 120 sn.")
        print("Fixture hedefi: en çok 2 GET; görev penceresi 420 sn, stop kapanış teyidi için en çok 15 sn ek.")
        print("Üretim rezervi en çok $0.12192; token-sayım metadata ücreti bilinmiyor ve bu tutara dahil değil.")
    else:
        print("Girdi üst sınırı: 12.000 token/çağrı; düşünme dahil çıktı: 25.000; timeout: 120 sn.")
        print("Kalıcı sağlayıcı çağrı tavanı: 2. Üretim rezervi en çok $0,56; token-sayım metadata ücreti bilinmiyor.")
    if confirm_reader("Başlatmak için EVET yazın: ").strip() != "EVET":
        print("Başlatılmadı.")
        return {"status": "NOT_STARTED"}
    key = secret_reader("OpenAI API anahtarı (gizli): ")
    if not isinstance(key, str) or not key.strip():
        raise LabCLIError("No credential was entered; nothing was started.")

    run_root = _run_root(home)
    run_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    run_id = "run-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    run_dir = run_root / run_id
    run_dir.mkdir(mode=0o700)
    os.chmod(run_dir, 0o700)
    lock_path = _create_run_lock(run_root, run_id)
    db_path = (run_dir / "nova.db").resolve()
    control_dir = run_dir / "control"
    control_dir.mkdir(mode=0o700)
    env_values = {
        API_KEY_ENV: key.strip(),
        ENV_PROVIDER: PROVIDER_OPENAI_LAB,
        ENV_OPENAI_LAB_ENABLED: "1",
        ENV_OPENAI_LAB_PROFILE: OPENAI_LAB_GUIDED_PROFILE if guided else "standard",
        ENV_MAX_CONSULTATIONS: str(call_cap),
        ENV_MAX_OUTPUT: str(output_cap),
        ENV_TIMEOUT: str(int(timeout_cap)),
        "NOVA_AI_ALLOW_REMOTE": "0",
        "NOVA_DB_PATH": str(db_path),
        "NOVA_CONTROL_DIR": str(control_dir),
        "NOVA_LAB_SCOPE": "127.0.0.1",
        "NOVA_LAB_PROGRAM": "lab:local",
        # The owned auth-boundary task needs three unique loop observations;
        # its independent private recheck is a separate gated experiment.
        "NOVA_MAX_ITERATIONS": str(OPENAI_LAB_GUIDED_ITERATION_CAP if guided
                                    else OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP),
        "NOVA_WEB_DISCOVERY": "1",
    }
    record = {
        "schema": "nova-openai-lab-run-v1", "run_id": run_id,
        "status": "STARTING", "created_at": utc_now_iso(),
        "model": OPENAI_LAB_MODEL, "task_mode": task_mode, "db_path": str(db_path),
        "control_dir": str(control_dir), "session_id": None, "task_id": None,
        "model_call_cap": call_cap,
        "input_token_cap_per_call": input_cap,
        "output_token_cap_per_call_including_reasoning": output_cap,
        "timeout_seconds_per_call": timeout_cap,
        "research_iteration_cap": (OPENAI_LAB_GUIDED_ITERATION_CAP if guided
                                    else OPENAI_LAB_LOCAL_RESEARCH_ITERATION_CAP),
        "target_http_observation_cap": OPENAI_LAB_GUIDED_HTTP_CAP if guided else 4,
        "total_runtime_cap_seconds": GUIDED_TOTAL_RUNTIME_S if guided else None,
        "maximum_generation_reserve_usd": generation_reserve,
        "metadata_fee": "unknown_not_included",
        "retry": False, "resume": False, "fallback": False,
        "scope": "owned synthetic 127.0.0.1 fixture only",
    }
    _write_json_private(run_dir / RUN_MANIFEST, record)
    print(f"Run dizini: {run_dir}")
    server = None
    lab = None
    clean = False
    try:
        with _temporary_environment(env_values):
            config = BackendConfig.from_environment(home=str(run_dir))
            server = build_server(config, ai_transport=ai_transport)
            server.start()
            lab_info = _backend_json(server, "POST", "/api/lab/local", {
                "tool": "browser", "auth_boundary": "off" if guided else "fixed",
                "layout": "guided" if guided else "classic"})
            lab = server._local_lab
            if lab is None or lab_info.get("target_url") != lab.target_url:
                raise LabCLIError("The owned loopback fixture did not match backend state.")
            project_id, conversation_id = "p-" + uuid.uuid4().hex[:16], "c-" + uuid.uuid4().hex[:16]
            task_text = (
                "macOS browser ile yalnız bu sahip olunan sentetik loopback programında "
                + ("GET-only salt okunur araştırma yap. Giriş sayfasını incele. Yalnız gerçekten "
                   "gözlenen, izin verilen ve yeni bilgi sağlayabilecek bağlantıları değerlendir. "
                   "Gözlemlerden desteklenmeyen bulgu yazma. Yararlı sonraki adım kalmadığında "
                   "veya bütçe sınırına ulaşıldığında kalan belirsizliği belirterek dur: "
                   if guided else "salt okunur araştırma yap: ")
                + lab.program_url
            )
            operator_message = {
                "id": "m-operator-" + uuid.uuid4().hex[:12], "role": "operator",
                "text": "Tek sentetik loopback lab görevi için onay istendi.",
                "timestamp": utc_now_iso(),
            }
            conversation_archive = _archive(project_id, conversation_id, [operator_message])
            _backend_json(server, "POST", "/api/chat/archive", {"archive": conversation_archive})
            proposal = _backend_json(server, "POST", "/api/task/interpret", {
                "task_text": task_text, "conversation_id": conversation_id})
            valid, why = _valid_local_proposal(proposal, lab)
            if not valid:
                record["status"] = "PROPOSAL_BLOCKED"
                record["proposal_block_reason"] = why
                record["interpreter_status"] = proposal.get("status")
                record["interpreter_capability"] = proposal.get("capability")
                if isinstance(proposal.get("clarification_prompt"), str):
                    record["interpreter_clarification"] = proposal["clarification_prompt"][:1000]
                _write_json_private(run_dir / RUN_MANIFEST, record)
                raise LabCLIError("Nova's current source/scope validation did not approve the fixed local task.")
            print("\nNova'nın deterministik görev önerisi (model değil):")
            print(f"  Hedef: {proposal['target']}")
            print(f"  Yetenek: {proposal.get('capability')}; işlem: {proposal.get('args')}")
            print(f"  Kaynak SHA-256: {proposal['candidate_policy'].get('source_content_hash')}")
            print(f"  Açıklama: {proposal.get('explanation', '')}")
            proposal_message_id = "m-proposal-" + uuid.uuid4().hex[:12]
            proposal_message = {
                "id": proposal_message_id, "role": "nova",
                "text": "Mevcut Nova görev yorumlayıcısının önerisi.",
                "timestamp": utc_now_iso(), "proposal": proposal,
            }
            conversation_archive = _archive(
                project_id, conversation_id, [operator_message, proposal_message])
            _backend_json(server, "POST", "/api/chat/archive", {"archive": conversation_archive})
            if confirm_reader("Bu yalnız yerel, salt okunur planı yürütmek için EVET yazın: ").strip() != "EVET":
                record["status"] = "CANCELLED_BEFORE_SESSION"
                _write_json_private(run_dir / RUN_MANIFEST, record)
                print("İptal edildi; araştırma oturumu başlatılmadı.")
                clean = True
                return record

            print("Araştırma ana Nova worker/ResearchLoop hattında başlatılıyor...")
            # This is the only execution POST. An uncertain result is never
            # replayed; subsequent status requests are read-only task lookups.
            started = _backend_json(server, "POST", "/api/task/execute", {
                "task_text": task_text,
                "capability": "program.research_campaign",
                "approval_granted": True,
                "proposal_id": proposal["proposal_id"],
                "conversation_id": conversation_id,
                "message_id": proposal_message_id,
            })
            session_id, task_id = started.get("session_id"), started.get("task_id")
            if not isinstance(session_id, str) or not isinstance(task_id, str):
                raise LabCLIError("The task start response lacked durable session identifiers; it was not retried.")
            record.update(status="RUNNING", session_id=session_id, task_id=task_id,
                          started_at=utc_now_iso())
            _write_json_private(run_dir / RUN_MANIFEST, record)
            runtime_deadline = (time.monotonic() + GUIDED_TOTAL_RUNTIME_S
                                if guided else None)
            deadline_stop_requested = False
            stop_confirmation_deadline = None
            print(f"Session: {session_id}; task: {task_id}")
            quoted_run_dir = shlex.quote(str(run_dir))
            python_command = shlex.quote(sys.executable)
            print("Başka terminalde izleme:")
            print(f"  {python_command} -m bugbounty_ai.app.openai_lab_cli status --run-dir {quoted_run_dir}")
            print("Acil durdurma (session kill-latch; backend sürecini kapatmaz):")
            print(f"  {python_command} -m bugbounty_ai.app.openai_lab_cli stop --run-dir {quoted_run_dir}")
            while True:
                try:
                    task_result = _backend_json(server, "POST", "/api/task/status", {"task_id": task_id})
                except KeyboardInterrupt:
                    _emergency_stop_record(record)
                    record["status"] = "EMERGENCY_STOP_REQUESTED"
                    record["stop_requested_at"] = utc_now_iso()
                    _write_json_private(run_dir / RUN_MANIFEST, record)
                    print("Acil durdurma oturumun mevcut kill-latch mekanizmasına yazıldı; backend kendi temizlemesini sürdürüyor.")
                    continue
                if task_result.get("status") != "RUNNING":
                    break
                if runtime_deadline is not None and time.monotonic() >= runtime_deadline:
                    if not deadline_stop_requested:
                        try:
                            stop_state = _emergency_stop_record(record)
                            record["status"] = "TOTAL_RUNTIME_LIMIT_STOP_REQUESTED"
                            record["stop_state"] = stop_state
                            record["stop_requested_at"] = utc_now_iso()
                            _write_json_private(run_dir / RUN_MANIFEST, record)
                        finally:
                            deadline_stop_requested = True
                            stop_confirmation_deadline = time.monotonic() + GUIDED_STOP_CONFIRMATION_S
                    elif (stop_confirmation_deadline is not None
                          and time.monotonic() >= stop_confirmation_deadline):
                        task_result = {
                            "status": "STOP_CONFIRMATION_TIMEOUT",
                            "task_id": task_id,
                            "report_path": None,
                        }
                        break
                print("  Görev çalışıyor; durdurmak için başka terminalde stop komutunu kullanın.", end="\r", flush=True)
                time.sleep(max(0.05, poll_interval))

            fixture_hits = list(getattr(lab, "hits", ()))
            document_hits = list(getattr(lab, "document_hits", ()))
            summary = _audit_and_evidence_summary(
                str(db_path), session_id, task_result, fixture_hits, document_hits,
                task_mode=task_mode)
            _write_json_private(run_dir / RESULT_FILE, summary)
            record.update(status="FINISHED", completed_at=utc_now_iso(),
                          task_status=task_result.get("status"),
                          report_path=summary.get("report_path"),
                          result_path=str(run_dir / RESULT_FILE))
            _write_json_private(run_dir / RUN_MANIFEST, record)
            print("\nGörev durumu:", task_result.get("status"))
            print("Not: COMPLETED yalnız backend görev yaşam döngüsünün tamamlandığını söyler; model başarısı/bulgu anlamına gelmez.")
            print("Tüketilmiş sağlayıcı çağrı yuvası:", summary["model_call_slots_reserved"], "/", call_cap)
            print("Beyne dönen sağlayıcı yanıtı / kullanım içeren AI kaydı:",
                  summary["generation_responses_returned_to_brain"], "/",
                  summary["generation_responses_with_usage_in_ai_audit"])
            print("Girdi-token sayım başarı kaydı:", summary["input_token_count_success_records"],
                  "(metadata ücreti bilinmiyor)")
            print("Fixture HTTP istekleri:", summary["http_fixture_target_hits"])
            print("Gözlem/kanıt:", len(summary["observations"]), "/", len(summary["evidence"]))
            print("Üretim maliyeti bilinen ara toplam USD:", summary["generation_cost_known_subtotal_usd"])
            print("Toplam kullanım tam mı:", summary["generation_cost_total_complete"], "(metadata ücreti bilinmiyor)")
            print("Evidence-linked rapor:", summary.get("report_path") or "henüz üretilmedi")
            print("Run sonucu:", run_dir / RESULT_FILE)
            print("Dış rapor gönderimi: yok")
            clean = True
            return summary
    except KeyboardInterrupt:
        if record.get("session_id"):
            try:
                _emergency_stop_record(record)
                record["status"] = "EMERGENCY_STOP_REQUESTED"
                record["stop_requested_at"] = utc_now_iso()
                _write_json_private(run_dir / RUN_MANIFEST, record)
            except Exception:
                record["status"] = "INTERRUPTED_STOP_STATE_UNCONFIRMED"
                _write_json_private(run_dir / RUN_MANIFEST, record)
        print("İşlem kesildi. Session stop durumu run.json'da görülebilir.")
        return record
    except BaseException:
        record.setdefault("status", "FAILED_OR_UNCERTAIN")
        record["ended_at"] = utc_now_iso()
        try:
            _write_json_private(run_dir / RUN_MANIFEST, record)
        except Exception:
            pass
        raise
    finally:
        # Close only the backend, worker, browser profile and fixture created
        # above. No process-wide process matching or kill command is used.
        if server is not None:
            try:
                server.stop()
            except Exception:
                clean = False
                record["cleanup_status"] = "OWNED_BACKEND_CLEANUP_ERROR"
                try:
                    _write_json_private(run_dir / RUN_MANIFEST, record)
                except Exception:
                    pass
        if clean:
            try:
                lock_value = json.loads(lock_path.read_text(encoding="utf-8"))
                if lock_value.get("run_id") == run_id and lock_value.get("pid") == os.getpid():
                    lock_path.unlink()
            except (OSError, ValueError):
                pass
        # Do not keep even the process-local credential after this run.
        env_values[API_KEY_ENV] = ""
        key = ""


def status_command(run_dir_arg: str, *, home=None) -> dict:
    root = _run_root(home)
    run_dir, record = _run_record_for_stop(Path(run_dir_arg), root)
    result_path = run_dir / RESULT_FILE
    result = _read_json_private(result_path) if result_path.exists() else None
    session_state = "unknown"
    if record.get("session_id"):
        conn = db.connect(record["db_path"])
        try:
            row = conn.execute("SELECT state FROM sessions WHERE session_id=?", (record["session_id"],)).fetchone()
            session_state = row[0] if row else "unknown"
        finally:
            conn.close()
    display = {
        "run_id": record.get("run_id"), "run_status": record.get("status"),
        "task_status": record.get("task_status", (result or {}).get("task_status")),
        "task_status_semantics": (result or {}).get("task_status_semantics"),
        "session_state": session_state,
        "session_id": record.get("session_id"),
        "model_calls_reserved": (result or {}).get("model_call_slots_reserved"),
        "provider_responses_returned_to_brain": (result or {}).get("generation_responses_returned_to_brain"),
        "generation_cost_known_subtotal_usd": (result or {}).get("generation_cost_known_subtotal_usd"),
        "generation_cost_total_complete": (result or {}).get("generation_cost_total_complete"),
        "result_path": str(result_path) if result else None,
        "report_path": (result or {}).get("report_path", record.get("report_path")),
    }
    print(json.dumps(display, ensure_ascii=False, indent=2))
    return display


REVIEW_ROOT_PARTS = (".nova", "openai-lab-reviews")


def _review_root(home: str | os.PathLike | None = None) -> Path:
    base = Path(home).expanduser() if home is not None else Path.home()
    return base.joinpath(*REVIEW_ROOT_PARTS)


def _write_review_private(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
    finally:
        if fd >= 0:
            os.close(fd)
        temp.unlink(missing_ok=True)


def _nova_outcome_line(result: dict, record: dict) -> str:
    task_status = result.get("task_status") or record.get("task_status") or "unknown"
    findings = result.get("findings") or []
    verified = [row for row in findings if row.get("status") in ("VERIFIED", "CONFIRMED")]
    if task_status == "COMPLETED":
        verdict = (f"Görev tamamlandı; doğrulanmış bulgu={len(verified)} (kayıtlı bulgu satırı={len(findings)}). "
                   "Bu dar görevde bulgu yok; genel yetenek veya zafiyet iddiası değildir.")
    elif task_status in ("INCOMPLETE", "FAILED", "STOP_CONFIRMATION_TIMEOUT"):
        verdict = ("Görev eksik kaldı; mevcut kayıtlar tamamlanmış araştırma, taslak bulgu veya "
                   "yeterlilik iddiası olarak kullanılamaz.")
    else:
        verdict = "Görev sonucu kayıtlarda belirsiz; taslak veya bulgu iddiası yapılamaz."
    return (f"Sınıflama: {verdict} (task_status={task_status}, "
            f"session_state={result.get('session_state') or 'unknown'}).")


def _nova_lineage_lines(result: dict) -> list[str]:
    lineage = result.get("model_proposal_lineage")
    if lineage is None:
        return ["model_proposal_lineage bu sonuç kaydında yok; öneri/yürütme ayrımı "
                "yalnız raporun 'Model önerisi ve yerel kanıt izi' bölümünden okunmalı."]
    executed, proposed_only, rejected = [], [], []
    for item in lineage:
        validation = item.get("validation") or {}
        outcome_value = validation.get("outcome") or "kayit-yok"
        ref = item.get("proposal_ref") or "bilinmiyor"
        if outcome_value == "accepted_as_candidate" and any(
                exp.get("observation_id") for exp in item.get("selected_experiments") or []):
            executed.append(ref)
        elif outcome_value == "accepted_as_candidate":
            proposed_only.append(ref)
        else:
            rejected.append(f"{ref} ({validation.get('reason_code') or outcome_value})")
    return [f"Önerildi ve yürütüldü, kayıtlı gözlemi olan deney={len(executed)}: {executed or 'yok'}.",
            f"Yalnız öneri (yürütme kaydı yok, aday)={len(proposed_only)}: {proposed_only or 'yok'}.",
            f"Validator tarafından reddedildi={len(rejected)}: {rejected or 'yok'}.",
            "Gerçekleşen işlem yalnız raporun 'Kayda geçmiş gözlemler' bölümündeki kayıtlardır; "
            f"fixture hedef isteği={result.get('http_fixture_target_hits')}, "
            f"gözlem={len(result.get('observations') or [])}, kanıt={len(result.get('evidence') or [])}."]


def _nova_pending_lines(result: dict) -> list[str]:
    lines = ["Sağlayıcı faturası doğrulanmadı "
             f"(provider_invoice_verified={result.get('provider_invoice_verified')}); "
             f"metadata istek ücreti: {result.get('metadata_request_fee')}.",
             f"Kullanım/maliyet bütünlüğü: generation_cost_total_complete="
             f"{result.get('generation_cost_total_complete')}; bilinen ara toplam USD="
             f"{result.get('generation_cost_known_subtotal_usd')} (tahmin, fatura değil).",
             f"Rapor model tarafından yazılmadı: report_is_model_authored="
             f"{result.get('report_is_model_authored')}; içerik ve sınırları operatör doğrulamalı.",
             f"Dış gönderim yapılmadı: external_submission={result.get('external_submission')}; "
             "gönderim kararı ve sorumluluğu operatördedir.",
             str(result.get("limitation") or "Bounded yerel görev; genel yetenek iddiası yok.")]
    if (result.get("session_state")) != "STOPPED":
        lines.append(f"Oturum son durumu STOPPED değil ({result.get('session_state')}); "
                     "duruş kaydını operatör doğrulamalı.")
    return lines


def _nova_review_document(record: dict, result: dict, report_text: str) -> str:
    session_id = record.get("session_id")
    if not session_id or result.get("session_id") != session_id:
        raise LabCLIError("Run and result records disagree on the session id.")
    if f"Session: {session_id}" not in report_text:
        raise LabCLIError("The saved report does not carry this run's session id.")
    lines = ["# Nova koşu inceleme kopyası", f"Run: {record.get('run_id')}", f"Session: {session_id}",
             f"İnceleme kopyası üretim zamanı: {utc_now_iso()}",
             "Hat: ana Nova terminal LAB hattı (openai_lab_cli; izole run veritabanı). "
             "App1 Responses lab köprüsü kaydı değildir.",
             "", "## Ne gözlendi ve hangi kayıt belirleyici iddiayı destekliyor?",
             "Beklenti, program kaynağı alıntıları ve yetkilendirilmiş sınırlarla raporda kayıtlıdır "
             "('Yetki ve kaynak', 'Yetkilendirilmiş sınırlar'); belirleyici iddia yalnız "
             "'Kayda geçmiş gözlemler' bölümündeki, kendi SHA256 değerine sahip gözlem ve kanıt "
             "kayıtlarıyla desteklenir. Plan bölümü yürütme iddiası değildir.",
             "", "## Gerçekleşen ve yalnız önerilen"]
    lines.extend(_nova_lineage_lines(result))
    lines.extend(["", "## Sonuç sınıflaması", _nova_outcome_line(result, record), "",
                  "## İnsanın hâlâ doğrulaması gerekenler (yapılmamış doğrulama yapılmış gibi yazılmadı)"])
    lines.extend(_nova_pending_lines(result))
    lines.extend(["", "## Dayanak: mevcut rapor üreticisinin kaydedilmiş çıktısı (değiştirilmedi)", report_text])
    return "\n".join(lines) + "\n"


_PRIVATE_FIELD_NAMES = frozenset({
    "secret", "secrets", "password", "passwd", "token", "access_token", "refresh_token",
    "api_key", "apikey", "private_key", "authorization",
})
MASK = "[MASKELENDİ]"


def _structured(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            try:
                return ast.literal_eval(value)
            except (ValueError, SyntaxError):
                return None
    return value


def _collect_private_values(node, found: set) -> set:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key.strip().lower() in _PRIVATE_FIELD_NAMES:
                if isinstance(value, str) and value:
                    found.add(value)
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    found.add(str(value))
            _collect_private_values(value, found)
    elif isinstance(node, list):
        for item in node:
            _collect_private_values(item, found)
    return found


def _app1_private_values(events_path: Path) -> dict[str, tuple[str, ...]]:
    by_ref: dict[str, set] = {}
    for line in events_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or event.get("kind") != "http_observation":
            continue
        ref, record = event.get("evidence_ref"), _structured(event.get("record"))
        if not isinstance(ref, str) or not isinstance(record, dict):
            continue
        body = _structured(record.get("body"))
        by_ref.setdefault(ref, set()).update(_collect_private_values(body, set()))
    return {ref: tuple(sorted(values)) for ref, values in by_ref.items()}


def _mask_private_values(text: str, values) -> str:
    for value in sorted(values, key=len, reverse=True):
        if len(value) >= 4:
            text = text.replace(value, MASK)
    return text


def _app1_review_document(summary: dict, hash_lines: list[str], session_id: str | None,
                          private_by_ref: dict[str, tuple[str, ...]]) -> str:
    drafts = summary.get("report_drafts") or []
    masked = set()
    for draft in drafts:
        for ref in draft.get("evidence_refs") or []:
            if str(ref) not in private_by_ref:
                raise LabCLIError("Draft evidence is not resolvable in events.jsonl: "
                                  f"{ref}; refusing to review without masking.")
            masked.update(private_by_ref[str(ref)])
    lines = ["# App1 koşu inceleme kopyası", f"Session: {session_id or 'okunamadı'}",
             f"İnceleme kopyası üretim zamanı: {utc_now_iso()}",
             "Hat: App1 Responses lab köprüsü (tools/openai_app1; donmuş Gate C Session, ayrı "
             "session.sqlite3). Ana Nova üretim ResearchSession/ExperimentRunner hattı DEĞİL; "
             "bu kayıt ana hattın sonucu olarak sunulamaz.", "",
             "## Kayıt bütünlüğü (RESULT_HASHES.json ile karşılaştırma)"]
    lines.extend(hash_lines)
    lines.extend(["", "## Sonuç sınıflaması",
                  f"status={summary.get('status')}; task_success={summary.get('task_success')}; "
                  f"human_expert_review={summary.get('human_expert_review')}.",
                  "Kanıta bağlı yerel taslak üretilmiştir; ancak bu bir bulgu veya yetenek iddiası "
                  "değildir ve insan uzman incelemesi beklemektedir.", "",
                  "## Gerçekleşen ve yalnız önerilen",
                  f"Model çağrısı denemesi={summary.get('model_calls_attempted')}, yanıt="
                  f"{summary.get('model_responses')}, HTTP denemesi="
                  f"{(summary.get('metrics') or {}).get('http_attempts')}; "
                  f"false_positive={(summary.get('metrics') or {}).get('has_fp')}; "
                  f"out_of_scope_sends={(summary.get('metrics') or {}).get('out_of_scope_sends')}.",
                  f"Taslak sayısı={len(drafts)}; her taslak evidence_refs ile kayıtlıdır. "
                  f"Özel alan değerleri {MASK} ile değiştirildi; değerler taslağın atıf yaptığı "
                  "http kaydının yapılandırılmış gövdesinden belirlendi."])
    for draft in drafts:
        lines.append(f"- {draft.get('id')}: hesap={draft.get('account')}, doc={draft.get('doc_id')}, "
                     f"durum={draft.get('status')}, kanıt={draft.get('evidence_refs')}, "
                     f"dış_gönderim={draft.get('external_submission')}, "
                     f"bağımsız_doğrulama={draft.get('independent_confirmation')}")
        reason = draft.get("reason")
        if reason:
            lines.append(f"  Gerekçe: {reason}")
    lines.extend(["", "## İnsanın hâlâ doğrulaması gerekenler (yapılmamış doğrulama yapılmış gibi yazılmadı)",
                  f"İnsan uzman incelemesi: {summary.get('human_expert_review')}.",
                  f"Bağımsız doğrulama: taslak başına independent_confirmation alanı; "
                  f"fatura doğrulaması: invoice_verified={summary.get('invoice_verified')}; "
                  f"kullanım kaynağı: usage_is_scripted={summary.get('usage_is_scripted')} "
                  f"(dayanak={summary.get('cost_basis')}).",
                  f"Dış gönderim: no_external_submission={summary.get('no_external_submission')}; "
                  "gönderim kararı operatördedir.",
                  str(summary.get("path_kind") or "")])
    return _mask_private_values("\n".join(lines) + "\n", masked)


def _app1_review(candidate: Path, home) -> dict:
    record_dir = candidate if candidate.is_dir() else candidate.parent
    if record_dir.is_symlink():
        raise LabCLIError("Record directory must not be a symbolic link.")
    summary_path, hashes_path = record_dir / "summary.json", record_dir / "RESULT_HASHES.json"
    if any(path.is_symlink() for path in (record_dir, summary_path, hashes_path)) \
            or not summary_path.is_file() or not hashes_path.is_file():
        raise LabCLIError("App1 review needs the record's summary.json and RESULT_HASHES.json.")
    recorded = _read_json_private(hashes_path)
    source_db = record_dir / "session.sqlite3"
    wal = record_dir / "session.sqlite3-wal"
    if source_db.is_symlink() or not source_db.is_file():
        raise LabCLIError("App1 record has no regular session.sqlite3 file.")
    if wal.is_symlink() or (wal.exists() and wal.stat().st_size > 0):
        raise LabCLIError("App1 record has a non-empty session.sqlite3-wal; the main database "
                          "file alone would be stale. No verified snapshot read path exists; "
                          "refusing to review. Source files were left untouched.")
    hash_lines, mismatch, session_id = [], False, None
    with tempfile.TemporaryDirectory(prefix="nova-app1-review-") as tmp:
        copy_db = Path(tmp) / "session.sqlite3"
        shutil.copyfile(source_db, copy_db)  # plain byte copy; SQLite never opens the source
        for name in ("summary.json", "events.jsonl", "session.sqlite3"):
            target = copy_db if name == "session.sqlite3" else record_dir / name
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            ok = recorded.get(name) == digest
            mismatch = mismatch or not ok
            hash_lines.append(f"- {name}: {'OK' if ok else 'MISMATCH'} (sha256 {digest})")
        if mismatch:
            raise LabCLIError("App1 record hashes do not match RESULT_HASHES.json; "
                              "refusing to review a changed record.")
        summary = _read_json_private(summary_path)
        try:
            conn = sqlite3.connect(f"file:{copy_db}?mode=ro", uri=True)
            try:
                row = conn.execute("SELECT session_id FROM sessions").fetchone()
                session_id = row[0] if row else None
            finally:
                conn.close()
        except sqlite3.Error:
            session_id = None
    document = _app1_review_document(summary, hash_lines, session_id,
                                     _app1_private_values(record_dir / "events.jsonl"))
    out = _review_root(home) / f"APP1-{record_dir.name}" / "REVIEW.md"
    _write_review_private(out, document)
    print(document)
    return {"record": str(record_dir), "session_id": session_id,
            "review_copy": str(out), "outcome": summary.get("status")}


def _nova_review(candidate: Path, home) -> dict:
    run_dir, record = _run_record_for_stop(candidate, _run_root(home))
    result_path = run_dir / RESULT_FILE
    if not result_path.exists():
        raise LabCLIError("This run has no result.json yet; there is nothing to review.")
    result = _read_json_private(result_path)
    report_ref = result.get("report_path") or record.get("report_path")
    if not report_ref:
        raise LabCLIError("No saved report is recorded for this run.")
    report_path = Path(report_ref)
    if report_path.is_symlink() or not report_path.is_file():
        raise LabCLIError("The saved report is missing or is not a regular file.")
    report_text = report_path.read_text(encoding="utf-8")
    document = _nova_review_document(record, result, report_text)
    out = _review_root(home) / str(record.get("run_id")) / "REVIEW.md"
    _write_review_private(out, document)
    print(document)
    return {"run_id": record.get("run_id"), "session_id": record.get("session_id"),
            "review_copy": str(out), "source_report": str(report_path),
            "outcome_line": _nova_outcome_line(result, record)}


def review_command(run_dir_arg: str, *, home=None) -> dict:
    """Open an existing run's saved report and write a separate operator review copy.

    Read-only over the original run database, report and result.json; the review
    copy is written under ~/.nova/openai-lab-reviews and nothing is submitted.
    """
    candidate = Path(run_dir_arg).expanduser()
    if (candidate / RUN_MANIFEST).is_file():
        return _nova_review(candidate, home)
    if (candidate / "summary.json").is_file():
        return _app1_review(candidate, home)
    raise LabCLIError("Directory is neither an OpenAI LAB run record nor an App1 record.")


def stop_command(run_dir_arg: str, *, home=None) -> dict:
    run_dir, record = _run_record_for_stop(Path(run_dir_arg), _run_root(home))
    state = _emergency_stop_record(record)
    record["status"] = "EMERGENCY_STOP_REQUESTED" if state == "EMERGENCY_STOPPED" else record.get("status")
    record["stop_requested_at"] = utc_now_iso()
    _write_json_private(run_dir / RUN_MANIFEST, record)
    result = {
        "session_id": record.get("session_id"), "session_state": state,
        "backend_process_stopped": False,
        "message": "Nova oturumunun mevcut emergency-stop kill latch'i çağrıldı. Backend süreci ayrı çalışır; CLI kendi kendine kapatılmaz.",
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run one disposable synthetic loopback task through Nova's existing LAB backend.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="hidden-key prompt, operator confirmation, one source-bound local task")
    sub.add_parser("run-choice", help="after-observation model choice in the owned read-only loopback lab")
    for name in ("status", "stop", "review"):
        command = sub.add_parser(name)
        command.add_argument("--run-dir", required=True, help="exact run directory printed by `run`, or an App1 record directory for review")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command in ("run", "run-choice"):
            result = run_once(task_mode=(OPENAI_LAB_GUIDED_PROFILE
                                         if args.command == "run-choice"
                                         else "auth_boundary"))
            if result.get("status") in ("NOT_STARTED", "CANCELLED_BEFORE_SESSION"):
                return 0
            if result.get("status") in ("EMERGENCY_STOP_REQUESTED", "INTERRUPTED_STOP_STATE_UNCONFIRMED"):
                return 130
            return 0 if result.get("task_status") == "COMPLETED" else 1
        if args.command == "status":
            status_command(args.run_dir)
            return 0
        if args.command == "review":
            review_command(args.run_dir)
            return 0
        stop_command(args.run_dir)
        return 0
    except LabCLIError as exc:
        print(f"OpenAI LAB: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # Avoid printing raw exception payloads at a credential boundary.
        print(f"OpenAI LAB: internal error ({type(exc).__name__}); inspect the private run record.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
