"""Manual real-Browser execution harness (Step 31) -- NOT part of the test suite.

Run ONLY by hand, against a prepared local lab with Browser bridge daemon running:

    python3 -m bugbounty_ai.tools.real_browser_smoke_test

It performs a read-only readiness pre-flight and, only if the result is READY,
drives exactly ONE iteration of the REAL production route:

    ResearchLoop -> Registry -> ToolAdapter -> ExecutionRequest
      -> ExecutionBoundary -> ExperimentRunner -> 7 gates
      -> BrowserControlledExecutor -> RealBrowserTransport
      -> Browser Bridge -> Local Lab Target -> ToolResult

No shortcut and no second execution path: every authority component above is the
production one.

The loop is bounded to a single iteration. Secrets never enter this harness or logs.
This module defines NO test_* functions, so pytest never collects it.
"""
from __future__ import annotations

import os
import sys
import time
import uuid

from .browser_executor import (
    BrowserConnectionSpec,
    BrowserReadinessResult,
    BrowserReadinessStatus,
    RealBrowserTransport,
)


def _line(k: str, v: object) -> None:
    print(f"{k}: {v}")


def run_smoke() -> int:
    """Readiness pre-flight, then one gated real execution if Browser bridge is available."""
    from ..budget.limits import BudgetScope, LimitSet
    from ..budget.store import BudgetStore
    from ..config.settings import Settings
    from ..control.state_machine import SessionMachine
    from ..persistence import db
    from ..research.attack_surface import EndpointSpec, TargetSpec
    from ..research.loop import LoopConfig, ResearchLoop
    from ..research.runner import ExperimentRunner, RunOutcome
    from ..research.session import ResearchSession
    from ..resource.governor import ResourceGovernor
    from ..resource.metrics import FakeMetricProvider, HostSnapshot, MetricValue
    from ..scope.guard import ScopeGuard
    from ..scope.program import ProgramPolicy, ScopeRule, ScopeRuleKind
    from .browser_adapter import BrowserControlledAdapter, default_browser_registry
    from .browser_executor import BrowserControlledExecutor
    from .execution_backend import BrowserExecutionConfig, ExecutionBackend, build_executor
    from .registry import tool_id_for

    print("REAL BROWSER EXECUTION")
    print("----------------------")

    host = os.environ.get("BROWSER_BRIDGE_HOST", "127.0.0.1")
    port = int(os.environ.get("BROWSER_BRIDGE_PORT", "9222"))

    spec = BrowserConnectionSpec(
        host=host,
        port=port,
        driver_type="controlled_bridge",
        tls_enabled=False,
    )

    control_token = os.environ.get("NOVA_BROWSER_BRIDGE_TOKEN")
    if not control_token:
        print("result: NOT RUN (owned bridge control credential unavailable)")
        return 2
    transport = RealBrowserTransport(spec=spec, control_token=control_token)
    readiness = transport.check_readiness(spec)
    _line("readiness", readiness.status.value)
    if readiness.status is not BrowserReadinessStatus.READY:
        _line("detail", readiness.detail)
        print("result: NOT RUN (environment not ready)")
        return 3

    _line("browser_version", readiness.version)

    # Scoped to local lab target
    lab_host = "127.0.0.1"
    sid = f"smoke-browser-{uuid.uuid4().hex[:8]}"
    path = f"/tmp/nova-browser-smoke-{uuid.uuid4().hex[:8]}.db"
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=f"/tmp/nova-browser-ctl-{sid}")
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-browser")
    from ..scope.program import ProgramPolicy, ProgramStore, ScopeRule, ScopeRuleKind
    policy = ProgramPolicy(
        program="lab:local-browser", policy_version="p1", scope_version="s1",
        authorization_source="lab:local-browser",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, lab_host, True),)
    )
    ProgramStore(conn).save(policy)
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="step31")
    machine.start()

    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=5))

    browser_config = BrowserExecutionConfig(
        spec=spec,
        session_id=sid,
        transport=transport,
        enabled=True,
        policy=policy,
    )
    executor = build_executor(
        ExecutionBackend.BROWSER, conn=conn, session_id=sid, browser_config=browser_config
    )

    registry = default_browser_registry()
    adapter = BrowserControlledAdapter(executor=executor, machine=machine, session_id=sid)

    runner = ExperimentRunner(
        conn=conn,
        session_id=sid,
        machine=machine,
        scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(),
        budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(HostSnapshot(
            memory_pressure=MetricValue.ok(0.2), free_memory_gb=MetricValue.ok(8.0),
            total_memory_gb=MetricValue.ok(16.0), swap_used_gb=MetricValue.ok(0.0),
            cpu_load_ratio=MetricValue.ok(0.2), thermal_pressure=MetricValue.ok(0.1),
        ))),
        executor=executor,
    )

    loop = ResearchLoop(
        rs,
        runner,
        policy,
        config=LoopConfig(max_iterations=1, vuln_classes=("PUBLIC_RESOURCE",)),
        registry=registry,
    )
    surface = TargetSpec(
        program="lab:local-browser", host=lab_host, application="lab",
        endpoints=(EndpointSpec(path="/", method="GET", behaviors=("availability",)),)
    )

    started = time.monotonic()
    report = loop.run(surface)
    duration = time.monotonic() - started

    executed = [i for i in report.iterations if i.run_outcome == RunOutcome.EXECUTED.value]
    _line("loop stop_reason", report.stop_reason.value)
    _line("iterations", len(report.iterations))
    _line("duration_s", f"{duration:.3f}")

    ok = bool(executed)
    conn.close()
    print("result: " + ("SUCCESS" if ok else "FAILED"))
    return 0 if ok else 1


def main() -> int:
    try:
        return run_smoke()
    except Exception as exc:  # noqa: BLE001
        print(f"result: FAILED ({type(exc).__name__})")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
