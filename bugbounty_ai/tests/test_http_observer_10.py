"""Step 10 -- http_observer, Nova's first real security tool.

Read-only HTTP GET observation, wired into the EXISTING chain:

    hypothesis -> orchestrator -> ToolSelection(http_observer) -> experiment
      -> seven gates -> HttpObserverExecutor -> HttpTransport (GET)
      -> Observation -> Evidence -> Critic -> hypothesis update

Network isolation: the loop/chain tests use FixtureHttpTransport (no sockets).
The real transport is exercised only against a 127.0.0.1 server started inside
the test -- never the public internet.
"""
import ast
import http.client
import http.server
import pathlib
import threading
import time
import uuid

import pytest

from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db
from bugbounty_ai.research.attack_surface import EndpointSpec, ParameterSpec, TargetSpec
from bugbounty_ai.research.experiment import ActionRisk
from bugbounty_ai.research.hypothesis import HypothesisStatus
from bugbounty_ai.research.loop import LoopConfig, ResearchLoop
from bugbounty_ai.research.orchestrator import (
    ExperimentPlan, ResearchOrchestrator, ToolSelector)
from bugbounty_ai.research.runner import ExperimentRunner, RunOutcome
from bugbounty_ai.research.session import ResearchSession
from bugbounty_ai.resource.governor import ResourceGovernor
from bugbounty_ai.resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
from bugbounty_ai.scope.guard import ScopeGuard
from bugbounty_ai.scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
from bugbounty_ai.tools.execution_backend import ExecutionBackend
from bugbounty_ai.tools.http_observer import (
    DEFAULT_LIMITS,
    FixtureHttpTransport,
    HttpMethod,
    HttpObservationRequest,
    HttpObserverError,
    HttpTransport,
    LoopbackHttpTransport,
    ObservationLimits,
    default_http_observer_registry,
    http_observer_definition,
    register_http_observer,
)
from bugbounty_ai.tools.http_observer_executor import HttpObserverExecutor
from bugbounty_ai.tools.registry import (
    ToolCapability, ToolRegistry, default_lab_registry)

_ENGINE = pathlib.Path(__file__).resolve().parent.parent


# ===================== registry: the tool exists and is read-only ===========

def test_http_observer_is_registered_as_a_low_risk_read_only_lab_tool():
    tool = http_observer_definition()
    assert tool.name == "http_observer"
    assert tool.capabilities == frozenset({ToolCapability.READ_ONLY_OBSERVATION})
    assert tool.action_types == frozenset({"observe.response"})
    assert tool.effective_risk is ActionRisk.LOW
    assert tool.read_only is True
    assert tool.requires_human_approval is False
    assert tool.supported_backends == frozenset({ExecutionBackend.LAB})


def test_http_observer_does_not_support_kali():
    assert ExecutionBackend.KALI not in http_observer_definition().supported_backends


def test_registry_resolves_observation_only_to_http_observer():
    registry = default_http_observer_registry()
    supporting = registry.supporting("observe.response")
    assert [t.name for t in supporting] == ["http_observer"]
    # the comparison / probe slots are unchanged
    assert registry.supporting("compare.resource_access")[0].name == "lab.resource-compare"
    assert registry.supporting("probe.parameter")[0].name == "lab.parameter-probe"


def test_default_lab_registry_still_has_no_http_observer():
    """Regression: the plain LAB registry is untouched by Step 10."""
    names = {t.name for t in default_lab_registry().all()}
    assert "http_observer" not in names
    assert "lab.observer" in names


def test_registering_http_observer_replaces_the_observation_slot():
    registry = default_lab_registry()
    assert registry.supporting("observe.response")[0].name == "lab.observer"
    register_http_observer(registry)
    assert [t.name for t in registry.supporting("observe.response")] == ["http_observer"]


# ===================== selection / planning =================================

def test_selector_picks_http_observer_for_observation():
    selector = ToolSelector(default_http_observer_registry(),
                            backend=ExecutionBackend.LAB)
    selection = selector.select("observe.response")
    assert selection.tool_name == "http_observer"
    assert selection.risk_level is ActionRisk.LOW
    assert selection.read_only is True


def test_orchestrator_plans_http_observer_for_a_public_resource_hypothesis():
    from bugbounty_ai.research.hypothesis import Hypothesis
    orch = ResearchOrchestrator(ToolSelector(default_http_observer_registry()))
    hyp = Hypothesis(hypothesis_id="h1", session_id="s1", vuln_class="PUBLIC_RESOURCE",
                     statement="resource may be public", target_ref="http://lab.local/x")
    plan = orch.plan(hyp, target_ref=hyp.target_ref)
    assert isinstance(plan, ExperimentPlan)
    assert plan.action_type == "observe.response"
    assert plan.with_what == "http_observer"
    assert plan.approval == "NOT_REQUIRED"


# ===================== request / limits: typed and bounded ==================

def test_only_get_is_representable():
    assert list(HttpMethod) == [HttpMethod.GET]
    HttpObservationRequest(url="http://lab.local/")           # ok, defaults to GET


@pytest.mark.parametrize("bad", [
    "ftp://lab.local/", "file:///etc/passwd", "gopher://x/", "//lab.local",
    "lab.local", "", "http://lab.local/\r\nX: 1", "http://lab.local/ a",
    "http://lab.local/\x00",
])
def test_request_rejects_non_http_or_injection_urls(bad):
    with pytest.raises(HttpObserverError):
        HttpObservationRequest(url=bad)


def test_limits_are_bounded_and_cannot_be_made_unlimited():
    with pytest.raises(HttpObserverError):
        ObservationLimits(timeout_s=0)
    with pytest.raises(HttpObserverError):
        ObservationLimits(max_response_bytes=0)
    clamped = ObservationLimits(timeout_s=10_000, max_response_bytes=10**9)
    assert clamped.timeout_s <= 30.0
    assert clamped.max_response_bytes <= 1024 * 1024


# ===================== fixture transport ====================================

def test_fixture_transport_is_deterministic_and_offline():
    transport = FixtureHttpTransport(
        {"http://lab.local/": {"status": 200, "content_type": "text/html",
                               "body_size": 10}})
    result = transport.observe(HttpObservationRequest(url="http://lab.local/"),
                               DEFAULT_LIMITS)
    assert result.status == 200 and result.body_bytes == 10 and result.truncated is False


def test_fixture_unknown_url_is_a_connection_failure():
    with pytest.raises(HttpObserverError):
        FixtureHttpTransport().observe(
            HttpObservationRequest(url="http://nope.local/"), DEFAULT_LIMITS)


def test_fixture_marks_truncation_past_the_limit():
    transport = FixtureHttpTransport(default={"status": 200, "body_size": 5000})
    result = transport.observe(HttpObservationRequest(url="http://lab.local/"),
                               ObservationLimits(max_response_bytes=1000))
    assert result.truncated is True and result.body_bytes == 1000


# ===================== real transport, 127.0.0.1 only =======================

class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):        # keep the test output quiet
        return

    def do_GET(self):                 # noqa: N802
        captured_headers.append(dict(self.headers))
        if self.path == "/ok":
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/missing":
            self.send_response(404)
            self.end_headers()
        elif self.path == "/boom":
            self.send_response(500)
            self.end_headers()
        elif self.path == "/big":
            body = b"A" * 20000
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.example.com/")
            self.end_headers()
        elif self.path == "/slow":
            time.sleep(2.0)
            self.send_response(200)
            self.end_headers()
        else:
            self.send_response(204)
            self.end_headers()


captured_headers: list[dict] = []


@pytest.fixture()
def loopback_server():
    captured_headers.clear()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def test_real_transport_observes_a_200(loopback_server):
    result = LoopbackHttpTransport().observe(
        HttpObservationRequest(url=f"{loopback_server}/ok"), DEFAULT_LIMITS)
    assert result.status == 200
    assert result.content_type.startswith("text/html")
    assert result.body_bytes == len(b"<html>ok</html>")
    assert result.truncated is False


def test_real_transport_reports_404_and_500(loopback_server):
    assert LoopbackHttpTransport().observe(
        HttpObservationRequest(url=f"{loopback_server}/missing"), DEFAULT_LIMITS).status == 404
    assert LoopbackHttpTransport().observe(
        HttpObservationRequest(url=f"{loopback_server}/boom"), DEFAULT_LIMITS).status == 500


def test_real_transport_bounds_a_large_response(loopback_server):
    result = LoopbackHttpTransport().observe(
        HttpObservationRequest(url=f"{loopback_server}/big"),
        ObservationLimits(max_response_bytes=1000))
    assert result.truncated is True
    assert result.body_bytes == 1000          # never the full 20000


def test_real_transport_does_not_follow_redirects(loopback_server):
    result = LoopbackHttpTransport().observe(
        HttpObservationRequest(url=f"{loopback_server}/redirect"), DEFAULT_LIMITS)
    # The 3xx is reported verbatim; the observer never fetches evil.example.com.
    assert result.status == 302
    assert "127.0.0.1" in result.final_url


def test_real_transport_times_out(loopback_server):
    with pytest.raises(HttpObserverError):
        LoopbackHttpTransport().observe(
            HttpObservationRequest(url=f"{loopback_server}/slow"),
            ObservationLimits(timeout_s=0.5))


def test_real_transport_reports_connection_failure():
    # Port 1 on loopback: nothing listens; connect fails fast, no internet.
    with pytest.raises(HttpObserverError):
        LoopbackHttpTransport().observe(
            HttpObservationRequest(url="http://127.0.0.1:1/"),
            ObservationLimits(timeout_s=0.5))


def test_real_transport_sends_no_credentials(loopback_server):
    LoopbackHttpTransport().observe(
        HttpObservationRequest(url=f"{loopback_server}/ok"), DEFAULT_LIMITS)
    assert captured_headers, "the server saw no request"
    for headers in captured_headers:
        lower = {k.lower() for k in headers}
        assert "authorization" not in lower
        assert "cookie" not in lower


# ===================== executor: routing + outcome + secrecy ================

def _M(v):
    return MetricValue.ok(v)


_NORMAL = HostSnapshot(memory_pressure=_M(0.2), free_memory_gb=_M(6.0),
                       total_memory_gb=_M(16.0), swap_used_gb=_M(0.0),
                       cpu_load_ratio=_M(0.3), thermal_pressure=_M(0.1))


class _SpyTransport(HttpTransport):
    def __init__(self, inner):
        self.calls = 0
        self.urls: list[str] = []
        self._inner = inner

    def observe(self, request, limits):
        self.calls += 1
        self.urls.append(request.url)
        return self._inner.observe(request, limits)


def _policy(host="app.example.com"):
    return ProgramPolicy(program="lab:juice-shop", policy_version="p1", scope_version="s1",
                         authorization_source="lab:juice-shop",
                         rules=(ScopeRule(ScopeRuleKind.DOMAIN, host, True),))


def _spec(host="app.example.com"):
    return TargetSpec(program="lab:juice-shop", host=host, application="web",
                      endpoints=(EndpointSpec(path="/api/account", method="GET",
                                 parameters=(ParameterSpec(name="user_id"),),
                                 behaviors=("authorization",)),))


def _setup(tmp_path, *, transport, host=_NORMAL, sid=None, registry=None):
    sid = sid or f"s-{uuid.uuid4().hex[:8]}"
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=str(tmp_path / "ctl" / sid))
    machine = SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
    pol = _policy()
    rs = ResearchSession.create(conn, machine, pol.authorization(), objective="step10")
    machine.start()
    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    executor = HttpObserverExecutor(conn=conn, session_id=sid, transport=transport)
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(host)), executor=executor)
    loop = ResearchLoop(rs, runner, pol,
                        registry=registry or default_http_observer_registry(),
                        config=LoopConfig(max_iterations=6, vuln_classes=("PUBLIC_RESOURCE",)))
    return conn, machine, rs, sid, loop


def test_executor_delegates_non_http_actions_to_the_fallback(tmp_path):
    """A compare.* experiment (bound to a lab.* tool) never reaches the
    transport; it is handled by the existing simulator."""
    transport = _SpyTransport(FixtureHttpTransport(default={"status": 200}))
    conn, machine, rs, sid, _ = _setup(tmp_path, transport=transport)
    # Run the standard IDOR/BOLA loop (compare.resource_access) with the plain
    # LAB registry so the observation slot is NOT http_observer.
    from bugbounty_ai.research.runner import ExperimentRunner as _R  # noqa: F401
    loop = ResearchLoop(rs, _setup_runner(conn, machine, rs, sid, transport), _policy(),
                        registry=default_lab_registry(),
                        config=LoopConfig(max_iterations=4, vuln_classes=("IDOR",)))
    report = loop.run(_spec())
    assert report.executed > 0
    assert transport.calls == 0            # http transport untouched by compare.*
    conn.close()


def _setup_runner(conn, machine, rs, sid, transport):
    budget = BudgetStore(rs.conn.execute("PRAGMA database_list").fetchone()["file"])
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=50))
    executor = HttpObserverExecutor(conn=conn, session_id=sid, transport=transport)
    return ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(_NORMAL)), executor=executor)


@pytest.mark.parametrize("status,outcome", [
    (200, "response_received"), (204, "response_received"),
    (401, "no_difference"), (403, "no_difference"),
    (301, "unknown"), (404, "unknown"), (500, "unknown"),
])
def test_status_maps_to_the_existing_outcome_vocabulary(tmp_path, status, outcome):
    transport = FixtureHttpTransport(default={"status": status, "content_type": "text/html",
                                              "body_size": 3})
    conn, machine, rs, sid, loop = _setup(tmp_path, transport=transport)
    loop.run(_spec())
    observations = rs.observations().all()
    assert observations, "no observation was produced"
    assert observations[0].outcome == outcome
    conn.close()


def test_observation_detail_carries_no_body_or_header_values(tmp_path):
    transport = FixtureHttpTransport(default={"status": 200, "content_type": "text/html",
                                              "body_size": 4096})
    conn, machine, rs, sid, loop = _setup(tmp_path, transport=transport)
    loop.run(_spec())
    detail = rs.observations().all()[0].detail
    assert "status=200" in detail and "bytes=4096" in detail and "truncated=" in detail
    assert len(detail) <= 512
    # No cookie/token/secret concept ever appears.
    for bad in ("set-cookie", "authorization", "token", "password", "<html>"):
        assert bad not in detail.lower()
    conn.close()


# ===================== the Step 10 benchmark ================================

def test_full_chain_public_resource_supported(tmp_path):
    """Hypothesis -> orchestrator -> http_observer -> GET -> Observation
    -> Evidence -> Critic -> hypothesis update. Deterministic, offline."""
    transport = _SpyTransport(FixtureHttpTransport(
        default={"status": 200, "content_type": "text/html", "body_size": 1024}))
    conn, machine, rs, sid, loop = _setup(tmp_path, transport=transport)
    report = loop.run(_spec())

    assert report.executed == 1
    assert transport.calls == 1                       # exactly one real GET
    it = report.iterations[0]
    assert it.observation_id and it.evidence_id
    assert it.critic_edge is None
    assert it.hypothesis_status == HypothesisStatus.PROPOSED.value

    observation = rs.observations().all()[0]
    assert observation.outcome == "response_received"
    assert it.evidence_id
    evidence = rs.evidence().get(it.evidence_id)
    assert evidence.quality.value == "LOW"
    assert "status=200" in observation.detail
    # the tool that ran was really http_observer
    selected = [e for e in rs.audit.events(sid) if e.action == "tool.selected"]
    assert selected and selected[0].details["tool_id"] == it.tool_id
    conn.close()


def test_idempotent_no_duplicate_http_request(tmp_path):
    transport = _SpyTransport(FixtureHttpTransport(default={"status": 200, "body_size": 8}))
    conn, machine, rs, sid, loop = _setup(tmp_path, transport=transport)
    loop.run(_spec())
    assert transport.calls == 1
    obs_after_first = len(rs.observations().all())
    loop.run(_spec())                                 # resume / re-run
    assert transport.calls == 1                       # NOT called again
    assert len(rs.observations().all()) == obs_after_first
    conn.close()


def test_emergency_stop_makes_no_http_request(tmp_path):
    transport = _SpyTransport(FixtureHttpTransport(default={"status": 200, "body_size": 8}))
    conn, machine, rs, sid, loop = _setup(tmp_path, transport=transport)
    machine.emergency_stop()
    report = loop.run(_spec())
    assert report.executed == 0
    assert transport.calls == 0                       # the GET never happened
    assert rs.observations().all() == []
    conn.close()


def test_out_of_scope_target_makes_no_http_request(tmp_path):
    """The scope gate blocks before the executor, so the transport is never
    reached for a target the policy does not authorise."""
    transport = _SpyTransport(FixtureHttpTransport(default={"status": 200, "body_size": 8}))
    # Policy authorises app.example.com; the spec targets a different host.
    conn, machine, rs, sid, loop = _setup(tmp_path, transport=transport)
    report = loop.run(_spec(host="other.example.com"))
    assert report.executed == 0
    assert transport.calls == 0
    assert rs.observations().all() == []
    conn.close()


# ===================== security: no execution / credential surface ==========

_FORBIDDEN = {"subprocess", "socket", "shutil", "requests", "urllib3", "ctypes"}


def _string_literals(tree: ast.AST) -> list[str]:
    """Every string constant EXCEPT module/function/class docstrings, so a
    module's own prose ("sends no Authorization header") is not mistaken for
    the header itself."""
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            doc = ast.get_docstring(node, clean=False)
            if doc is not None:
                docstrings.add(doc)
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value not in docstrings:
                out.append(node.value)
    return out


def test_modules_import_no_shell_or_credential_provider():
    for rel in ("tools/http_observer.py", "tools/http_observer_executor.py"):
        tree = ast.parse((_ENGINE / rel).read_text())
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert imported & _FORBIDDEN == set(), (rel, imported & _FORBIDDEN)
        # No credential is CONSTRUCTED: no string literal (docstrings excluded)
        # names a credential header or scheme. The fixed request headers are
        # only User-Agent / Accept / Connection.
        literals = [lit.lower() for lit in _string_literals(tree)]
        for lit in literals:
            assert lit not in ("authorization", "cookie", "set-cookie",
                               "www-authenticate", "proxy-authorization"), (rel, lit)
            for bad in ("bearer ", "api_key", "apikey", "keychain", "password"):
                assert bad not in lit, (rel, lit)


def test_there_is_no_general_http_client_api():
    """No `request(url, method, headers, body, ...)` surface exists: the only
    verb is GET and the observation request carries a url and nothing else."""
    from bugbounty_ai.tools.http_observer import HttpObservationRequest as R
    assert {f for f in R.__dataclass_fields__} == {"url", "method"}
    # No public function anywhere in the module accepts caller headers/body/verb.
    tree = ast.parse((_ENGINE / "tools" / "http_observer.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = {a.arg for a in node.args.args} | {
                a.arg for a in node.args.kwonlyargs}
            assert "headers" not in params, node.name
            assert "body" not in params, node.name
            assert "method" not in params, node.name


def test_the_result_stores_only_bounded_text_never_headers_or_binary():
    """Step 11 introduced a BOUNDED, TEXT-ONLY `body_text` so the discovery
    parser has something to read. The strong guarantees remain: header VALUES
    are never stored (only a count), and there is no raw `content`/`headers`
    field. `body_bytes`/`truncated` still bound how much was read."""
    from bugbounty_ai.tools.http_observer import HttpObservationResult as R
    fields = {f for f in R.__dataclass_fields__}
    assert "content" not in fields and "headers" not in fields
    assert "body_bytes" in fields and "truncated" in fields
    assert "header_count" in fields          # count only, never the values
    assert "body_text" in fields             # bounded text, nullable, text/* only
