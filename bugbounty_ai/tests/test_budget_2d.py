import threading

import pytest

from bugbounty_ai.budget.governor import BudgetOutcome, evaluate_scope, UsageCounters
from bugbounty_ai.budget.limits import BudgetScope, LimitSet
from bugbounty_ai.budget.store import BudgetStore
from bugbounty_ai.budget.usage import Usage
from bugbounty_ai.config.settings import Settings
from bugbounty_ai.models.call_recorder import CallRecorder, CallStatus, ErrorCategory
from bugbounty_ai.models.capabilities import Locality, ReasoningTier
from bugbounty_ai.models.classification import DataClassification as DC
from bugbounty_ai.models.messages import Message, ModelRequest
from bugbounty_ai.models.registry import ProviderRegistry
from bugbounty_ai.models.router import ModelRouter
from bugbounty_ai.models.stub import DeterministicStubProvider
from bugbounty_ai.models.tasks import TaskType
from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.persistence.model_calls import ModelCallStore, make_call_id


# ---- helpers ----------------------------------------------------------------

def _router_with(*providers):
    reg = ProviderRegistry()
    for p in providers:
        reg.register(p)
    return ModelRouter(reg)


def _local(pid="host"):
    return DeterministicStubProvider(pid, reasoning_tier=ReasoningTier.STRONG,
                                     locality=Locality.LOCAL)


def _req(rid="r1", session="s1", task=TaskType.SECURITY_REASONING, classification=DC.PUBLIC,
         content="benign analysis request"):
    return ModelRequest(
        request_id=rid, task_type=task, classification=classification,
        session_id=session, messages=(Message("user", content),),
    )


def _make_recorder(path, router):
    conn = db.connect(path)
    audit = AuditLog(conn)
    calls = ModelCallStore(conn)
    budget = BudgetStore(path)
    return CallRecorder(audit, calls, budget, router), conn, calls, budget, audit


def _ok_provider(prompt=10, completion=5, cost=0.01, latency=1.0):
    def invoke(_req, _pid):
        return Usage.of(prompt, completion, cost), latency
    return invoke


def _unknown_provider(latency=1.0):
    def invoke(_req, _pid):
        return Usage.unknown(), latency
    return invoke


def _raising_provider(exc):
    def invoke(_req, _pid):
        raise exc
    return invoke


# ---- pure budget evaluation -------------------------------------------------

def test_evaluate_available_nearly_exhausted_exhausted():
    limits = LimitSet(call_limit=10)
    assert evaluate_scope(limits, UsageCounters(calls_used=0))[0] is BudgetOutcome.AVAILABLE
    assert evaluate_scope(limits, UsageCounters(calls_used=8))[0] is BudgetOutcome.NEARLY_EXHAUSTED
    assert evaluate_scope(limits, UsageCounters(calls_used=10))[0] is BudgetOutcome.EXHAUSTED


def test_unlimited_is_available():
    assert evaluate_scope(LimitSet(), UsageCounters(calls_used=10_000))[0] is BudgetOutcome.AVAILABLE


def test_token_and_cost_caps_block_when_at_limit():
    assert evaluate_scope(LimitSet(token_limit=100), UsageCounters(tokens_used=100))[0] is BudgetOutcome.EXHAUSTED
    assert evaluate_scope(LimitSet(cost_limit=1.0), UsageCounters(cost_used=1.0))[0] is BudgetOutcome.EXHAUSTED


# ---- store: durability across restart ---------------------------------------

def test_budget_survives_restart(tmp_path):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()  # create schema
    store = BudgetStore(path)
    store.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=5))
    assert store.reserve([(BudgetScope.SESSION, "s1")]).granted
    store.commit([(BudgetScope.SESSION, "s1")], Usage.of(10, 5, 0.02))

    # "Restart": brand new store object, same file.
    store2 = BudgetStore(path)
    counters = store2.get_usage(BudgetScope.SESSION, "s1")
    assert counters.calls_used == 1
    assert counters.tokens_used == 15
    assert abs(counters.cost_used - 0.02) < 1e-9


def test_model_call_row_survives_restart(tmp_path):
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    calls = ModelCallStore(conn)
    cid = make_call_id("s1", "t1", "r1")
    calls.open(cid, session_id="s1", task_id="t1", program="lab",
               task_type="SECURITY_REASONING", classification="PUBLIC",
               provider_id="host", model_id="stub-host",
               routing_outcome="SELECTED", budget_decision="AVAILABLE")
    calls.complete(cid, usage=Usage.of(10, 5, 0.01), latency_ms=2.0)
    conn.close()

    conn2 = db.connect(path)
    row = ModelCallStore(conn2).get(cid)
    assert row["status"] == "COMPLETED"
    assert row["prompt_tokens"] == 10 and row["usage_known"] == 1


# ---- budget enforcement end-to-end ------------------------------------------

def test_budget_exhausted_blocks_and_does_not_invoke_provider(tmp_path):
    path = str(tmp_path / "bb.db")
    router = _router_with(_local())
    rec, conn, calls, budget, audit = _make_recorder(path, router)
    budget.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=1))

    calls_made = {"n": 0}

    def counting_provider(_r, _p):
        calls_made["n"] += 1
        return Usage.of(1, 1, 0.0), 1.0

    scopes = [(BudgetScope.SESSION, "s1")]
    r1 = rec.process(_req(rid="a"), program="lab", task_id="t1", scopes=scopes,
                     provider_invoke=counting_provider)
    r2 = rec.process(_req(rid="b"), program="lab", task_id="t1", scopes=scopes,
                     provider_invoke=counting_provider)
    assert r1.status is CallStatus.COMPLETED
    assert r2.status is CallStatus.FAILED
    assert r2.error_category == ErrorCategory.BUDGET_EXHAUSTED.value
    assert calls_made["n"] == 1  # provider NOT invoked on exhausted call
    conn.close()


def test_hierarchical_program_limit_wins_and_all_or_nothing(tmp_path):
    path = str(tmp_path / "bb.db")
    store = BudgetStore(path)
    db.connect(path).close()
    store.set_limit(BudgetScope.PROGRAM, "prog", LimitSet(call_limit=1))
    store.set_limit(BudgetScope.SESSION, "sess", LimitSet(call_limit=100))
    scopes = [(BudgetScope.PROGRAM, "prog"), (BudgetScope.SESSION, "sess")]

    assert store.reserve(scopes).granted is True
    d2 = store.reserve(scopes)
    assert d2.granted is False
    assert d2.outcome is BudgetOutcome.EXHAUSTED
    # All-or-nothing: SESSION must NOT have been incremented on the refused call.
    assert store.get_usage(BudgetScope.SESSION, "sess").calls_used == 1
    assert store.get_usage(BudgetScope.PROGRAM, "prog").calls_used == 1


# ---- concurrency: no race can bypass the budget -----------------------------

def test_concurrent_reserve_exactly_k_grants(tmp_path):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()
    store = BudgetStore(path)
    K = 5
    N = 40
    store.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=K))

    barrier = threading.Barrier(N)
    results = []
    lk = threading.Lock()

    def worker():
        barrier.wait()
        granted = store.reserve([(BudgetScope.SESSION, "s1")]).granted
        with lk:
            results.append(granted)

    threads = [threading.Thread(target=worker) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == K
    assert store.get_usage(BudgetScope.SESSION, "s1").calls_used == K


def test_concurrent_recorders_respect_budget(tmp_path):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()
    router = _router_with(_local())
    BudgetStore(path).set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=3))

    barrier = threading.Barrier(12)
    outcomes = []
    lk = threading.Lock()

    def worker(i):
        rec, conn, *_ = _make_recorder(path, router)
        barrier.wait()
        r = rec.process(_req(rid=f"r{i}"), program="lab", task_id="t1",
                        scopes=[(BudgetScope.SESSION, "s1")],
                        provider_invoke=_ok_provider())
        with lk:
            outcomes.append(r.status)
        conn.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count(CallStatus.COMPLETED) == 3
    assert outcomes.count(CallStatus.FAILED) == 9


# ---- unknown usage is not fabricated ----------------------------------------

def test_unknown_usage_recorded_explicitly(tmp_path):
    path = str(tmp_path / "bb.db")
    router = _router_with(_local())
    rec, conn, calls, budget, audit = _make_recorder(path, router)
    budget.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=10))
    r = rec.process(_req(), program="lab", task_id="t1",
                    scopes=[(BudgetScope.SESSION, "s1")],
                    provider_invoke=_unknown_provider())
    assert r.status is CallStatus.COMPLETED
    assert r.usage_known is False
    row = calls.get(r.call_id)
    assert row["usage_known"] == 0
    assert row["prompt_tokens"] is None  # never fabricated
    assert row["cost_estimate"] is None
    # Budget: call counted, tokens untouched, unknown counter bumped.
    c = budget.get_usage(BudgetScope.SESSION, "s1")
    assert c.calls_used == 1 and c.tokens_used == 0
    conn.close()


# ---- provider failure -------------------------------------------------------

def test_provider_failure_records_category_and_no_trace(tmp_path):
    path = str(tmp_path / "bb.db")
    router = _router_with(_local())
    rec, conn, calls, budget, audit = _make_recorder(path, router)
    budget.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=10))
    # Exception message deliberately contains a secret-looking token.
    r = rec.process(_req(), program="lab", task_id="t1",
                    scopes=[(BudgetScope.SESSION, "s1")],
                    provider_invoke=_raising_provider(TimeoutError("api_key=SEKRET123 boom")))
    assert r.status is CallStatus.FAILED
    assert r.error_category == ErrorCategory.TIMEOUT.value
    row = calls.get(r.call_id)
    assert row["status"] == "FAILED"
    assert row["error_category"] == "TIMEOUT"
    # The raw exception text / secret must never be stored anywhere.
    assert "SEKRET123" not in str(row)
    for e in audit.events("s1"):
        assert "SEKRET123" not in str(e.details)
    conn.close()


# ---- secret redaction / non-persistence -------------------------------------

def test_secret_in_prompt_never_persisted(tmp_path):
    path = str(tmp_path / "bb.db")
    router = _router_with(_local())
    rec, conn, calls, budget, audit = _make_recorder(path, router)
    budget.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=10))
    r = rec.process(
        _req(content="please analyze token=TOPSECRET_ABC and password=hunter2"),
        program="lab", task_id="t1", scopes=[(BudgetScope.SESSION, "s1")],
        provider_invoke=_ok_provider(),
    )
    row = calls.get(r.call_id)
    # The prompt is never stored in model_calls at all.
    assert "TOPSECRET_ABC" not in str(row)
    assert "hunter2" not in str(row)
    # Nor in the audit trail.
    for e in audit.events("s1"):
        assert "TOPSECRET_ABC" not in str(e.details)
        assert "hunter2" not in str(e.details)
    conn.close()


# ---- no eligible provider (routing) -----------------------------------------

def test_no_eligible_provider_not_charged(tmp_path):
    path = str(tmp_path / "bb.db")
    # Only an API provider, but SECRET classification -> systemic egress refusal.
    api = DeterministicStubProvider("cloud", reasoning_tier=ReasoningTier.STRONG,
                                    locality=Locality.API,
                                    allowed_classifications=frozenset({DC.PUBLIC}))
    router = _router_with(api)
    rec, conn, calls, budget, audit = _make_recorder(path, router)
    budget.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=10))
    r = rec.process(_req(classification=DC.SECRET), program="lab", task_id="t1",
                    scopes=[(BudgetScope.SESSION, "s1")],
                    provider_invoke=_ok_provider())
    assert r.status is CallStatus.FAILED
    assert r.error_category == ErrorCategory.NO_ELIGIBLE_PROVIDER.value
    # No budget consumed because no call happened.
    assert budget.get_usage(BudgetScope.SESSION, "s1").calls_used == 0
    conn.close()


# ---- audit-chain integrity + checkpoint safety ------------------------------

def test_audit_chain_intact_after_calls(tmp_path):
    path = str(tmp_path / "bb.db")
    router = _router_with(_local())
    rec, conn, calls, budget, audit = _make_recorder(path, router)
    budget.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=10))
    for i in range(4):
        rec.process(_req(rid=f"r{i}"), program="lab", task_id="t1",
                    scopes=[(BudgetScope.SESSION, "s1")], provider_invoke=_ok_provider())
    ok, bad = audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_checkpoint_redacts_model_call_metadata(tmp_path):
    from bugbounty_ai.persistence.checkpoint import CheckpointStore
    path = str(tmp_path / "bb.db")
    conn = db.connect(path)
    # A session row is required for FK on checkpoints.
    conn.execute(
        "INSERT INTO sessions (session_id, mode, state, created_at, updated_at) "
        "VALUES ('s1','LAB','RUNNING','t','t')"
    )
    conn.commit()
    store = CheckpointStore(conn)
    cp = store.save("s1", {"last_call": {"api_key": "LEAK", "provider_id": "host"}}, reason="unit")
    assert cp.payload["last_call"]["api_key"] == "***REDACTED***"
    assert cp.payload["last_call"]["provider_id"] == "host"
    conn.close()


# ---- determinism ------------------------------------------------------------

def test_call_id_is_deterministic():
    assert make_call_id("s1", "t1", "r1") == make_call_id("s1", "t1", "r1")
    assert make_call_id("s1", "t1", "r1") != make_call_id("s1", "t1", "r2")


def test_same_budget_state_same_decision(tmp_path):
    path = str(tmp_path / "bb.db")
    db.connect(path).close()
    s = BudgetStore(path)
    s.set_limit(BudgetScope.SESSION, "s1", LimitSet(call_limit=2))
    # Fresh identical state each time via a separate key.
    d1 = evaluate_scope(LimitSet(call_limit=2), UsageCounters(calls_used=1))
    d2 = evaluate_scope(LimitSet(call_limit=2), UsageCounters(calls_used=1))
    assert d1 == d2


# ---- control_dir isolation (2d/14) ------------------------------------------

def test_per_session_control_dir_is_unique():
    base = Settings.lab()
    a = base.for_session("sess-a", base_dir="/tmp/x")
    b = base.for_session("sess-b", base_dir="/tmp/x")
    assert a.control_dir != b.control_dir
    assert "sess-a" in a.control_dir and "sess-b" in b.control_dir
    # The shared default is not silently reused.
    assert a.control_dir != base.control_dir
