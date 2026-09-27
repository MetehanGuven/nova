"""Executor that runs http_observer in the EXISTING executor slot (Step 10).

It implements the same `ExperimentExecutor` ABC the runner already fills, so it
adds no gate, no second pipeline and no new authority. Given an already-gated
Experiment:

* if it is bound to `http_observer` and its action is observe.response, it makes
  ONE bounded, read-only GET through an `HttpTransport` and returns a
  `SimulatedResult`;
* otherwise it delegates to a fallback executor (the existing
  LabControlledToolExecutor), so every other action behaves exactly as before.

The URL is ONLY the experiment's own `target_ref` -- the value the scope gate
already approved upstream. Nothing here decides scope, follows a redirect out of
scope, sends a credential, or accepts a URL, method or header from a caller.

Outcome mapping (deterministic, documented, existing vocabulary only)
--------------------------------------------------------------------
`observe.response` serves anonymous-accessibility hypotheses. The real HTTP
status is mapped into the outcomes the critic already understands:

* 2xx  -> "access_differs"  an anonymous client received the resource, an access
                            anomaly relative to a protected baseline (critic: SUPPORTS);
* 401/403 -> "no_difference" access was correctly denied (critic: CONTRADICTS);
* anything else (3xx not followed, 404, 5xx) -> "unknown" (inconclusive).

A supporting result is NOT a confirmed vulnerability -- the critic only moves
research state and never reaches a Finding. Transport failure raises, so the
runner records the run as FAILED with no observation; nothing is invented.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3

from ..research.artifact import WebArtifactStore
from ..research.executor import ExecutorError, ExperimentExecutor, SimulatedResult
from ..research.experiment import Experiment, ExperimentStore, validate_action_type
from ..research.web_discovery import discover
from .http_observer import (
    DEFAULT_LIMITS,
    HTTP_OBSERVER_NAME,
    HttpObservationRequest,
    HttpObserverError,
    HttpTransport,
    ObservationLimits,
)
from .lab_executor import LabControlledToolExecutor

_OBSERVE_ACTION = "observe.response"

# HTTP status -> existing outcome vocabulary. Anything not listed is inconclusive.
_SUPPORT_MIN, _SUPPORT_MAX = 200, 299
_DENIED_STATUSES = frozenset({401, 403})


class HttpObserverExecutor(ExperimentExecutor):
    """Routes http_observer experiments to the transport; delegates the rest."""

    def __init__(self, *, conn: sqlite3.Connection, session_id: str,
                 transport: HttpTransport, limits: ObservationLimits = DEFAULT_LIMITS,
                 fallback: ExperimentExecutor | None = None,
                 lab_mode: bool = True) -> None:
        if not isinstance(transport, HttpTransport):
            raise HttpObserverError("a real HttpTransport is required")
        if not isinstance(limits, ObservationLimits):
            raise HttpObserverError("limits must be an ObservationLimits")
        self._conn = conn
        self._sid = session_id
        self._transport = transport
        self._limits = limits
        self._lab_mode = bool(lab_mode)
        # The existing controlled executor handles every non-http action, so
        # all prior behaviour is preserved unchanged.
        self._fallback = fallback or LabControlledToolExecutor(
            conn=conn, session_id=session_id, lab_mode=lab_mode)
        self._experiments = ExperimentStore(conn, session_id)
        self._artifacts = WebArtifactStore(conn, session_id)

    # --- routing ------------------------------------------------------------

    def _bound_tool_name(self, experiment_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT tool_name FROM experiment_tool_bindings "
            "WHERE session_id=? AND experiment_id=?",
            (self._sid, experiment_id),
        ).fetchone()
        return row["tool_name"] if row else None

    def execute(self, experiment: Experiment) -> SimulatedResult:
        tool_name = self._bound_tool_name(experiment.experiment_id)
        if tool_name == HTTP_OBSERVER_NAME and experiment.action_type == _OBSERVE_ACTION:
            return self._observe(experiment)
        return self._fallback.execute(experiment)

    # --- the read-only observation ------------------------------------------

    def _observe(self, experiment: Experiment) -> SimulatedResult:
        if not self._lab_mode:
            raise ExecutorError("HttpObserverExecutor refuses to run outside LAB mode")

        # Typed action or nothing (defence in depth; the gates already checked).
        validate_action_type(experiment.action_type)

        # Do not trust the object handed in: re-read the authoritative row.
        stored = self._experiments.get(experiment.experiment_id)
        if stored is None or stored.session_id != self._sid:
            raise ExecutorError(
                f"experiment {experiment.experiment_id!r} is not persisted in session "
                f"{self._sid!r}")
        target = stored.target_ref
        if not target:
            raise HttpObserverError("experiment has no target to observe")

        # The URL is the scope-approved target and nothing else. GET only.
        request = HttpObservationRequest(url=target)
        result = self._transport.observe(request, self._limits)   # may raise

        # Step 11: capture the fetched response as a bounded artifact, then
        # PARSE it into attack surface. This is FETCH -> STORE -> PARSE -> EXTRACT;
        # it fetches nothing further and follows no reference. Purely additive:
        # the Observation the runner builds next is unchanged.
        self._collect_artifacts(stored, result)

        outcome = self._outcome_for(result.status)
        detail = self._detail_for(result)
        return SimulatedResult(
            experiment_id=stored.experiment_id,
            observation_key=self._observation_key(stored),
            outcome=outcome, detail=detail)

    def _collect_artifacts(self, experiment: Experiment, result) -> None:
        """Store the response artifact and, for HTML, the parsed discovery.

        No new network call happens here: it operates only on the response
        already fetched under the gates. Binary content is stored as metadata
        (body None) and never handed to the HTML parser.
        """
        self._artifacts.record_response(
            experiment, source_url=experiment.target_ref, final_url=result.final_url,
            content_type=result.content_type, status=result.status,
            size=result.body_bytes, truncated=result.truncated, body=result.body_text)
        if result.body_text is not None and self._is_html(result.content_type):
            discovery = discover(experiment.target_ref, result.body_text)
            self._artifacts.record_discovery(experiment, discovery)

    @staticmethod
    def _is_html(content_type: str | None) -> bool:
        if not content_type:
            return False
        main = content_type.split(";")[0].strip().lower()
        return main in ("text/html", "application/xhtml+xml")

    @staticmethod
    def _outcome_for(status: int) -> str:
        if _SUPPORT_MIN <= status <= _SUPPORT_MAX:
            return "access_differs"          # anonymous read succeeded (SUPPORTS)
        if status in _DENIED_STATUSES:
            return "no_difference"           # access denied (CONTRADICTS)
        return "unknown"                     # inconclusive

    @staticmethod
    def _detail_for(result) -> str:
        """A bounded, human-readable, secret-free summary. No body, no header
        values -- only status, content type, size, truncation, final url and a
        header count."""
        content_type = (result.content_type or "").split(";")[0].strip()[:64]
        detail = (f"GET status={result.status} content_type={content_type or '-'} "
                  f"bytes={result.body_bytes} truncated={str(result.truncated).lower()} "
                  f"headers={result.header_count} url={result.final_url[:256]}")
        return detail[:512]

    @staticmethod
    def _observation_key(experiment: Experiment) -> str:
        basis = json.dumps({"x": experiment.experiment_id,
                            "idem": experiment.idempotency_key,
                            "action": experiment.action_type}, sort_keys=True)
        return f"obs-http-{hashlib.sha256(basis.encode()).hexdigest()[:16]}"
