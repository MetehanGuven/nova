"""Manual real-Burp execution harness (Step 30) -- NOT part of the test suite.

Run ONLY by hand, against a prepared local lab with Burp Suite running:

    python3 -m bugbounty_ai.tools.real_burp_smoke_test

It performs a read-only readiness pre-flight and, only if the result is READY,
drives exactly ONE iteration of the REAL production route:

    ResearchLoop -> Registry -> ToolAdapter -> ExecutionRequest
      -> ExecutionBoundary -> ExperimentRunner -> 7 gates
      -> BurpControlledExecutor -> RealBurpTransport
      -> Burp Suite -> Local Lab Target -> ToolResult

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

from .burp_executor import (
    BurpAccessMethod,
    BurpConnectionSpec,
    BurpReadinessResult,
    BurpReadinessStatus,
    RealBurpTransport,
)


def _line(k: str, v: object) -> None:
    print(f"{k}: {v}")


def run_smoke() -> int:
    """Readiness pre-flight, then one gated real execution if Burp is available."""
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
    from .burp_adapter import BurpControlledAdapter, default_burp_registry
    from .burp_executor import BurpControlledExecutor
    from .execution_backend import BurpExecutionConfig, ExecutionBackend, build_executor
    from .registry import tool_id_for

    print("REAL BURP EXECUTION")
    print("-------------------")

    host = os.environ.get("BURP_HOST", "127.0.0.1")
    port = int(os.environ.get("BURP_PORT", "1337"))

    spec = BurpConnectionSpec(
        host=host,
        port=port,
        access_method=BurpAccessMethod.REST_API,
        api_key_env_var="BURP_API_KEY",
        tls_enabled=False,
    )

    transport = RealBurpTransport(spec=spec)
    readiness = transport.check_readiness(spec)
    _line("readiness", readiness.status.value)
    if readiness.status is not BurpReadinessStatus.READY:
        _line("detail", readiness.detail)
        print("result: NOT RUN (environment not ready)")
        return 3

    _line("burp_version", readiness.version)

    # Scoped to local lab target
    lab_host = "127.0.0.1"
    sid = f"smoke-burp-{uuid.uuid4().hex[:8]}"
    path = f"/tmp/nova-burp-smoke-{uuid.uuid4().hex[:8]}.db"
    conn = db.connect(path)
    settings = Settings(db_path=path, control_dir=f"/tmp/nova-burp-ctl-{sid}")
    machine = SessionMachine.create(conn, settings, sid, program="lab:local-burp")
    policy = ProgramPolicy(
        program="lab:local-burp", policy_version="p1", scope_version="s1",
        authorization_source="lab:local-burp",
        rules=(ScopeRule(ScopeRuleKind.DOMAIN, lab_host, True),)
    )
    rs = ResearchSession.create(conn, machine, policy.authorization(), objective="step30")
    machine.start()

    budget = BudgetStore(path)
    budget.set_limit(BudgetScope.SESSION, sid, LimitSet(call_limit=5))

    burp_config = BurpExecutionConfig(
        spec=spec,
        session_id=sid,
        transport=transport,
        enabled=True,
    )
    executor = build_executor(
        ExecutionBackend.BURP, conn=conn, session_id=sid, burp_config=burp_config
    )

    def _m(v: float) -> MetricValue:
        return MetricValue.ok(v)

    snapshot = HostSnapshot(
        memory_pressure=_m(0.2), free_memory_gb=_m(6.0), total_memory_gb=_m(16.0),
        swap_used_gb=_m(0.0), cpu_load_ratio=_m(0.3), thermal_pressure=_m(0.1)
    )
    runner = ExperimentRunner(
        conn=conn, session_id=sid, machine=machine, scope_guard=ScopeGuard(),
        approval_gate=rs.approval_gate(), budget_store=budget,
        resource_governor=ResourceGovernor(FakeMetricProvider(snapshot)),
        executor=executor,
    )

    loop = ResearchLoop(
        rs, runner, policy,
        config=LoopConfig(max_iterations=1, vuln_classes=("PUBLIC_RESOURCE",))
    )
    surface = TargetSpec(
        program="lab:local-burp", host=lab_host, application="lab",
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
