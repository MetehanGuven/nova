"""Actual localhost hit counters, Chrome CDP and proxy sockets; disposable state."""
from dataclasses import replace
import http.client
import http.server
import os
from pathlib import Path
import threading
import time
import uuid
from urllib.parse import urlsplit

import pytest

from bugbounty_ai.persistence import db
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.research.experiment import Experiment
from bugbounty_ai.scope.program import ProgramStore, ScopeRule, ScopeRuleKind
from bugbounty_ai.scope.guard import Target, ScopeGuard
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.tools.network_request_guard import NetworkRequestGuard, NetworkRequestDenied
from bugbounty_ai.tools.browser_bridge import ControlledBrowserBridge, find_chrome_executable
from bugbounty_ai.tools.browser_executor import BrowserRequestInterceptor, BrowserConnectionSpec, RealBrowserTransport, BrowserControlledExecutor
from bugbounty_ai.tools.execution_backend import BrowserExecutionConfig, BurpExecutionConfig
from bugbounty_ai.tools.burp_executor import RealBurpTransport, KaliGuestBurpTransport, BurpConnectionSpec, BurpAccessMethod, BurpControlledExecutor, BurpExecutionError
from bugbounty_ai.tests.test_controlled_browser_executor_31 import _setup_browser


class CounterServer:
    def __init__(self, callback=None):
        self.hits = []
        owner = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                owner.hits.append((self.command, self.path))
                if callback:
                    callback(self)
                else:
                    self.send_response(200); self.end_headers(); self.wfile.write(b"owned response")
            do_POST = do_GET
            do_HEAD = do_GET
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
    def close(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()


def pipeline(tmp_path, target):
    conn, machine, rs, sid, runner, *rest = _setup_browser(tmp_path, calls=100)
    policy = replace(rest[-1], rules=(ScopeRule(ScopeRuleKind.URL_PREFIX, target, True),
                                     ScopeRule(ScopeRuleKind.URL_PREFIX, target + "excluded", False)))
    ProgramStore(conn).save(policy)
    conn.execute("INSERT INTO chat_projects VALUES ('p-wire','Wire',?,?)", (policy.program, policy.policy_version))
    conn.execute("INSERT INTO chat_conversations VALUES ('c-wire','p-wire','Wire','2026-09-28')")
    conn.execute("INSERT INTO chat_messages VALUES ('c-wire','m-wire',0,'nova','Wire','00:00',NULL,NULL)")
    conn.execute("INSERT INTO chat_tasks VALUES ('t-wire','c-wire','m-wire',?,'program.research_campaign','RUNNING','{}')", (sid,))
    conn.commit()
    experiment = Experiment("wire-" + uuid.uuid4().hex, sid, None, target, "observe.response", uuid.uuid4().hex,
        scope_version=policy.scope_version, policy_version=policy.policy_version,
        authorization_source=policy.authorization_source)
    return conn, machine, runner, policy, experiment


def mutate(settings, sid, policy, scenario):
    conn = db.connect(settings.db_path)
    try:
        machine = SessionMachine.load(conn, settings, sid)
        if scenario == "stop": machine.stop(actor=Actor.HUMAN)
        elif scenario == "emergency": machine.emergency_stop(actor=Actor.HUMAN, reason="isolated acceptance")
        elif scenario == "global":
            root = Path(settings.control_dir); root.mkdir(parents=True, exist_ok=True)
            (root / "EMERGENCY_GLOBAL").write_text("isolated acceptance")
        elif scenario == "revoked":
            ProgramStore(conn).save(replace(policy, forbidden_actions=frozenset({"observe.response"})))
        elif scenario == "stale":
            ProgramStore(conn).save(replace(policy, metadata={"lifecycle_state": "STALE"}))
        elif scenario == "project_changed":
            conn.execute("UPDATE chat_projects SET policy_version='revoked-version' WHERE project_id='p-wire'")
            conn.commit()
    finally: conn.close()


@pytest.mark.parametrize("scenario", ["allowed", "redirect", "post", "stop", "emergency", "global", "revoked", "stale", "project_changed", "budget", "verification_error"])
def test_real_chrome_requests_counted_before_wire(tmp_path, scenario, monkeypatch):
    if os.environ.get("NOVA_TEST_OWNED_BROWSER") != "1":
        pytest.skip("Explicit opt-in owned Chrome only")
    assert find_chrome_executable(), "Owned Chrome acceptance requires installed Chrome"
    outside = CounterServer()
    context = {}
    def page(handler):
        if handler.path == "/":
            if scenario == "redirect":
                handler.send_response(302); handler.send_header("Location", outside.url); handler.end_headers(); return
            if scenario in ("stop", "emergency", "global", "revoked", "stale", "project_changed"):
                mutate(context["settings"], context["sid"], context["policy"], scenario)
            handler.send_response(200); handler.send_header("Content-Type", "text/html"); handler.end_headers()
            method = "POST" if scenario == "post" else "GET"
            handler.wfile.write(("<html><body>owned<script>setTimeout(()=>fetch('/late', {method:'" + method + "'}).catch(()=>{}),700)</script></body></html>").encode())
        else:
            handler.send_response(200); handler.end_headers(); handler.wfile.write(b"owned subresource")
    target = CounterServer(page)
    conn, machine, runner, policy, experiment = pipeline(tmp_path, target.url)
    guard = NetworkRequestGuard(machine.settings, machine.session_id, max_requests=1 if scenario == "budget" else 30)
    context.update(settings=machine.settings, sid=machine.session_id, policy=policy)
    if scenario == "verification_error":
        monkeypatch.setattr(guard._budget, "reserve", lambda *_: (_ for _ in ()).throw(RuntimeError("verification unavailable")))
    bridge = ControlledBrowserBridge(port=0, interceptor=BrowserRequestInterceptor(policy=policy, session_id=machine.session_id, request_guard=guard))
    try:
        bridge.start()
        class HoldObservation(BrowserControlledExecutor):
            def execute(self, experiment):
                result = super().execute(experiment)
                time.sleep(1.3)  # Observe page-generated delayed traffic while this gated experiment is EXECUTING.
                return result
        runner._executor = HoldObservation(config=BrowserExecutionConfig(
            spec=BrowserConnectionSpec(port=bridge.port), session_id=machine.session_id,
            enabled=True, transport=RealBrowserTransport(spec=BrowserConnectionSpec(port=bridge.port), control_token=bridge.control_token), policy=policy),
            machine=machine, conn=conn)
        outcome = runner.run(experiment, target=Target.from_url(target.url), policy=policy, scopes=[(BudgetScope.SESSION, machine.session_id)])
        assert outside.hits == []
        root = [hit for hit in target.hits if hit[1] == "/"]
        late = [hit for hit in target.hits if hit[1] == "/late"]
        assert len(root) == (0 if scenario == "verification_error" else 1), (scenario, target.hits, guard.decisions)
        assert len(late) == (1 if scenario == "allowed" else 0), (scenario, target.hits, guard.decisions)
        if scenario not in ("allowed", "redirect"):
            reason = {"post": "http_method", "stop": "operational_state", "emergency": "emergency", "global": "emergency",
                      "revoked": "policy", "stale": "policy", "project_changed": "project_policy_changed", "budget": "budget", "verification_error": "verification_error"}[scenario]
            assert any(d["control"] == reason and not d["allowed"] for d in guard.decisions), guard.decisions
        if scenario == "post": assert any(d["method"] == "POST" for d in guard.decisions)
        print({"transport": "real Chrome/CDP", "scenario": scenario, "root_hits": len(root), "late_hits": len(late), "outside_hits": len(outside.hits)})
    finally:
        bridge.stop(); conn.close(); target.close(); outside.close()


@pytest.mark.parametrize("kind", ["proxy", "guest_local"])
@pytest.mark.parametrize("scenario", ["allowed", "redirect", "stop", "emergency", "revoked", "project_changed", "project_during_reservation", "budget", "verification_error", "viewer_closed"])
def test_real_burp_transport_proxy_target_counts(tmp_path, kind, scenario, monkeypatch):
    outside = CounterServer()
    def response(handler):
        handler.send_response(302 if scenario == "redirect" else 200)
        if scenario == "redirect": handler.send_header("Location", outside.url)
        handler.end_headers(); handler.wfile.write(b"owned response")
    target = CounterServer(response)
    def forward(handler):
        parsed = urlsplit(handler.path)
        assert parsed.hostname == "127.0.0.1" and parsed.port == target.server.server_port
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port)
        try:
            connection.request(handler.command, parsed.path or "/")
            response = connection.getresponse(); body = response.read()
            handler.send_response(response.status); handler.end_headers(); handler.wfile.write(body)
        finally: connection.close()
    proxy = CounterServer(forward)
    conn, machine, runner, policy, experiment = pipeline(tmp_path, target.url)
    spec = BurpConnectionSpec(access_method=BurpAccessMethod.LOCAL_PROXY, proxy_host="127.0.0.1", proxy_port=proxy.server.server_port)
    transport = RealBurpTransport(spec=spec) if kind == "proxy" else KaliGuestBurpTransport(proxy_port=proxy.server.server_port, session_id=machine.session_id, conn=conn)
    executor = BurpControlledExecutor(config=BurpExecutionConfig(spec=spec, session_id=machine.session_id, enabled=True, transport=transport), machine=machine)
    guard = transport._request_guard
    class AtWire(BurpControlledExecutor):
        def execute(self, experiment):
            if scenario in ("stop", "emergency", "revoked", "project_changed"):
                mutate(machine.settings, machine.session_id, policy, scenario)
            elif scenario == "viewer_closed":
                from bugbounty_ai.app.viewer_visibility import register, close
                register(machine.settings.db_path, machine.session_id)
                close(machine.settings.db_path, machine.session_id)
            elif scenario == "budget":
                BudgetStore(machine.settings.db_path).set_limit(BudgetScope.CALL, guard._key, LimitSet(call_limit=0))
            elif scenario == "verification_error":
                monkeypatch.setattr(guard._budget, "reserve", lambda *_: (_ for _ in ()).throw(RuntimeError("verification unavailable")))
            elif scenario == "project_during_reservation":
                original = guard._budget.reserve
                def reserve(scopes):
                    mutate(machine.settings, machine.session_id, policy, "project_changed")
                    return original(scopes)
                monkeypatch.setattr(guard._budget, "reserve", reserve)
            return super().execute(experiment)
    runner._executor = AtWire(config=executor._config, machine=machine)
    # The wrapper's constructor installed the guard used by the transport.
    guard = transport._request_guard
    try:
        runner.run(experiment, target=Target.from_url(target.url), policy=policy, scopes=[(BudgetScope.SESSION, machine.session_id)])
        assert len(proxy.hits) == len(target.hits) == (1 if scenario in ("allowed", "redirect") else 0), (kind, scenario, proxy.hits, target.hits)
        assert outside.hits == []
        print({"transport": kind + " / real owned forwarding proxy (not Burp Suite)", "scenario": scenario, "proxy_hits": len(proxy.hits), "target_hits": len(target.hits)})
    finally: conn.close(); target.close(); proxy.close(); outside.close()


def test_guest_two_legs_preserve_first_send_after_stop(tmp_path):
    target = CounterServer()
    def forward(handler):
        parsed = urlsplit(handler.path)
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port)
        try:
            connection.request("GET", parsed.path or "/")
            response = connection.getresponse(); body = response.read()
            mutate(context["settings"], context["sid"], context["policy"], "stop")
            handler.send_response(response.status); handler.end_headers(); handler.wfile.write(body)
        finally: connection.close()
    context = {}
    proxy = CounterServer(forward)
    conn, machine, runner, policy, experiment = pipeline(tmp_path, target.url)
    context.update(settings=machine.settings, sid=machine.session_id, policy=policy)
    experiment = replace(experiment, action_type="compare.resource_access", parameters={"comparison_url": target.url + "second"})
    transport = KaliGuestBurpTransport(proxy_port=proxy.server.server_port, session_id=machine.session_id, conn=conn)
    spec = BurpConnectionSpec(access_method=BurpAccessMethod.KALI_GUEST_PROXY, proxy_port=proxy.server.server_port)
    runner._executor = BurpControlledExecutor(config=BurpExecutionConfig(spec=spec, session_id=machine.session_id, transport=transport, enabled=True), machine=machine)
    try:
        outcome = runner.run(experiment, target=Target.from_url(target.url), policy=policy, scopes=[(BudgetScope.SESSION, machine.session_id)])
        assert len(proxy.hits) == len(target.hits) == 1
        assert outcome.observation_id
        observed = conn.execute("SELECT outcome,detail FROM observations WHERE observation_id=?", (outcome.observation_id,)).fetchone()
        assert observed[0] == "comparison_aborted" and "Leg 1 already dispatched; leg 2 not sent" in observed[1]
    finally: conn.close(); target.close(); proxy.close()


def test_burp_approval_lookup_error_never_dispatches(tmp_path):
    target = CounterServer()
    class BrokenConnection:
        def execute(self, *args): raise RuntimeError("verification unavailable")
    transport = KaliGuestBurpTransport(conn=BrokenConnection())
    try:
        with pytest.raises(BurpExecutionError, match="Approval verification failed"):
            transport.execute_observe(target_ref=target.url, parameters={}, limits={})
        assert target.hits == []
    finally: target.close()


def test_cdp_worker_interception_failure_terminates_owned_browser(monkeypatch):
    bridge = ControlledBrowserBridge(port=0)
    stopped = []
    class BrokenCDP:
        def on(self, *args): pass
        def send_command(self, method, *args):
            if method == "Target.setAutoAttach": raise RuntimeError("interception unavailable")
            return {}
    bridge._page_cdp = BrokenCDP()
    monkeypatch.setattr(bridge, "_stop_chrome", lambda: stopped.append(True))
    with pytest.raises(Exception, match="Worker interception unavailable"):
        bridge._setup_cdp_security()
    assert stopped == [True]


def test_live_listener_is_not_reported_as_authorized_guest_data_plane():
    from types import SimpleNamespace
    from bugbounty_ai.tools.capability_provider import CapabilityProvider, AvailabilityStatus
    from bugbounty_ai.tools.kali_readiness import ReadinessStatus
    from bugbounty_ai.tools.kali_burp_readiness import KaliBurpReadinessStatus
    kali = SimpleNamespace(check=lambda: SimpleNamespace(is_ready=True, detail="isolated mock readiness", status=ReadinessStatus.READY))
    burp = SimpleNamespace(check=lambda: SimpleNamespace(is_ready=True, live_verified=True, detail="listener ready", status=KaliBurpReadinessStatus.READY))
    caps = CapabilityProvider(readiness_checker=kali, burp_checker=burp).get_capabilities()
    assert caps.burp_kali_real_data_plane.availability is AvailabilityStatus.UNAVAILABLE
    assert caps.burp_real_integration.availability is AvailabilityStatus.UNAVAILABLE
    assert "authority channel" in caps.burp_real_integration.detail


def test_decision_audit_omits_destination_secrets(tmp_path):
    # Runtime-generated marker, never a reusable fixture credential.
    marker = uuid.uuid4().hex
    conn, machine, runner, policy, experiment = pipeline(tmp_path, "http://127.0.0.1:1/")
    guard = NetworkRequestGuard(machine.settings, machine.session_id)
    try:
        with pytest.raises(NetworkRequestDenied, match="destination"):
            guard.authorize("http://operator:" + marker + "@127.0.0.1:1/path?q=" + marker + "#" + marker, "GET")
        assert guard.decisions[0]["url"] == "http://127.0.0.1:1/path"
        audit = conn.execute("SELECT details FROM audit_events WHERE action='network.send_decision'").fetchone()
        assert audit and marker not in str(audit[0])
    finally:
        conn.close()


@pytest.mark.parametrize("path", ["missing_authority", "rest", "https", "remote"])
def test_unguardable_transports_send_nothing(tmp_path, path):
    from types import SimpleNamespace
    target, proxy = CounterServer(), CounterServer()
    transport = RealBurpTransport(spec=BurpConnectionSpec(access_method=BurpAccessMethod.LOCAL_PROXY, proxy_port=proxy.server.server_port))
    transport._request_guard = SimpleNamespace(authorize=lambda *args, **kwargs: pytest.fail("No request can be authorized"))
    try:
        with pytest.raises(BurpExecutionError):
            if path == "missing_authority":
                del transport._request_guard
                transport.execute_observe(target_ref=target.url, parameters={}, limits={})
            elif path == "rest":
                transport._execute_rest_api("observe.response", target.url, {}, {})
            elif path == "https":
                transport.execute_observe(target_ref=target.url.replace("http:", "https:"), parameters={}, limits={})
            else:
                guest = KaliGuestBurpTransport(supervisor_client=object())
                guest._request_guard = transport._request_guard
                guest._dispatch_leg(SimpleNamespace())
        assert proxy.hits == target.hits == []
    finally:
        target.close(); proxy.close()
