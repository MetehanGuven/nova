import json

from bugbounty_ai.models.capabilities import Locality, ReasoningTier
from bugbounty_ai.models.classification import DataClassification as DC
from bugbounty_ai.models.messages import Message, ModelRequest
from bugbounty_ai.models.policy_gate import GateReason, evaluate
from bugbounty_ai.models.registry import ProviderRegistry
from bugbounty_ai.models.router import (
    ModelRouter,
    RejectReason,
    RoutingOutcome,
)
from bugbounty_ai.models.stub import DeterministicStubProvider
from bugbounty_ai.models.tasks import TaskType


# ---- helpers ----------------------------------------------------------------

def api(pid, allowed, tier=ReasoningTier.STRONG, available=True, cost=1.0):
    return DeterministicStubProvider(
        pid,
        reasoning_tier=tier,
        locality=Locality.API,
        allowed_classifications=frozenset(allowed),
        approx_ram_gb=None,
        cost_per_1k_tokens=cost,
        available=available,
    )


def local(pid, tier=ReasoningTier.STRONG, available=True, allowed=None):
    return DeterministicStubProvider(
        pid,
        reasoning_tier=tier,
        locality=Locality.LOCAL,
        allowed_classifications=(frozenset(allowed) if allowed else frozenset(DC)),
        approx_ram_gb=4.5,
        cost_per_1k_tokens=0.0,
        available=available,
    )


def req(task, classification, rid="r", **kw):
    return ModelRequest(
        request_id=rid,
        task_type=task,
        classification=classification,
        messages=(Message("user", "payload SECRET_TOKEN=abc123 do analysis"),),
        **kw,
    )


def route(providers, request):
    reg = ProviderRegistry()
    for p in providers:
        reg.register(p)
    return ModelRouter(reg).route(request)


# ---- policy gate (pure predicate) -------------------------------------------

def test_gate_secret_to_api_refused_even_if_declared():
    # Provider tries to declare it accepts SECRET -- declaration must NOT win.
    p = api("evil", allowed={DC.SECRET, DC.PUBLIC})
    res = evaluate(p.capabilities(), DC.SECRET)
    assert res.allowed is False
    assert res.reason is GateReason.SYSTEMIC_NEVER_EGRESS


def test_gate_credential_to_api_refused():
    p = api("x", allowed={DC.CREDENTIAL, DC.PUBLIC})
    assert evaluate(p.capabilities(), DC.CREDENTIAL).reason is GateReason.SYSTEMIC_NEVER_EGRESS


def test_gate_secret_to_local_allowed():
    p = local("host")
    assert evaluate(p.capabilities(), DC.SECRET).allowed is True


def test_gate_public_to_api_allowed_when_declared():
    p = api("openish", allowed={DC.PUBLIC})
    assert evaluate(p.capabilities(), DC.PUBLIC).allowed is True


def test_gate_program_conf_requires_declaration():
    permitted = api("ok", allowed={DC.PUBLIC, DC.PROGRAM_CONFIDENTIAL})
    denied = api("no", allowed={DC.PUBLIC})
    assert evaluate(permitted.capabilities(), DC.PROGRAM_CONFIDENTIAL).allowed is True
    r = evaluate(denied.capabilities(), DC.PROGRAM_CONFIDENTIAL)
    assert r.allowed is False and r.reason is GateReason.PROVIDER_NOT_PERMITTED


# ---- router: security boundary ----------------------------------------------

def test_secret_never_routes_to_api_only():
    d = route(
        [api("cloud", allowed={DC.SECRET, DC.PUBLIC})],
        req(TaskType.SECURITY_REASONING, DC.SECRET),
    )
    assert d.outcome is RoutingOutcome.NO_ELIGIBLE_PROVIDER
    assert d.provider_id is None
    assert any(r.reason is RejectReason.GATE_SYSTEMIC_NEVER_EGRESS for r in d.rejections)


def test_credential_never_routes_to_api_only():
    d = route(
        [api("cloud", allowed={DC.CREDENTIAL, DC.PUBLIC})],
        req(TaskType.SECURITY_REASONING, DC.CREDENTIAL),
    )
    assert d.outcome is RoutingOutcome.NO_ELIGIBLE_PROVIDER


def test_secret_routes_to_local_when_available():
    d = route(
        [api("cloud", allowed={DC.PUBLIC}), local("host")],
        req(TaskType.SECURITY_REASONING, DC.SECRET),
    )
    assert d.selected
    assert d.provider_id == "host"
    assert d.egress_required is False


def test_public_selects_api_when_only_api_present():
    d = route(
        [api("cloud", allowed={DC.PUBLIC})],
        req(TaskType.SECURITY_REASONING, DC.PUBLIC),
    )
    assert d.selected and d.provider_id == "cloud"
    assert d.egress_required is True  # remote => egress transform required


def test_program_confidential_only_permitted_provider():
    d = route(
        [api("no", allowed={DC.PUBLIC}), api("yes", allowed={DC.PUBLIC, DC.PROGRAM_CONFIDENTIAL})],
        req(TaskType.SECURITY_REASONING, DC.PROGRAM_CONFIDENTIAL),
    )
    assert d.selected and d.provider_id == "yes"


def test_target_confidential_routed_per_policy():
    # local accepts all; api "t" declares TARGET_CONFIDENTIAL, api "n" does not.
    d = route(
        [api("n", allowed={DC.PUBLIC}), api("t", allowed={DC.PUBLIC, DC.TARGET_CONFIDENTIAL})],
        req(TaskType.SECURITY_REASONING, DC.TARGET_CONFIDENTIAL),
    )
    assert d.selected and d.provider_id == "t"


# ---- router: safe failure & elimination -------------------------------------

def test_no_eligible_provider_is_explicit_not_silent():
    d = route([], req(TaskType.SECURITY_REASONING, DC.PUBLIC))
    assert d.outcome is RoutingOutcome.NO_ELIGIBLE_PROVIDER
    assert d.provider_id is None


def test_unhealthy_provider_eliminated():
    d = route(
        [local("dead", available=False), local("live", available=True)],
        req(TaskType.SECURITY_REASONING, DC.PUBLIC),
    )
    assert d.selected and d.provider_id == "live"
    assert any(r.reason is RejectReason.UNHEALTHY for r in d.rejections)


def test_tier_too_low_eliminated():
    d = route(
        [local("weak", tier=ReasoningTier.LIGHT)],
        req(TaskType.SECURITY_REASONING, DC.PUBLIC),  # needs STRONG
    )
    assert d.outcome is RoutingOutcome.NO_ELIGIBLE_PROVIDER
    assert any(r.reason is RejectReason.TIER_TOO_LOW for r in d.rejections)


def test_min_tier_enforced_selects_only_strong():
    d = route(
        [local("weak", tier=ReasoningTier.LIGHT), local("strong", tier=ReasoningTier.STRONG)],
        req(TaskType.SECURITY_REASONING, DC.PUBLIC),
    )
    assert d.selected and d.provider_id == "strong"


# ---- router: independence & exclusion ---------------------------------------

def test_independence_selects_different_provider():
    d = route(
        [local("producer"), local("validator")],
        req(TaskType.CRITICAL_VALIDATION, DC.PUBLIC, exclude_providers=frozenset({"producer"})),
    )
    assert d.selected and d.provider_id == "validator"


def test_independence_no_distinct_provider_fails_safely():
    d = route(
        [local("producer")],
        req(TaskType.CRITICAL_VALIDATION, DC.PUBLIC, exclude_providers=frozenset({"producer"})),
    )
    assert d.outcome is RoutingOutcome.NO_ELIGIBLE_PROVIDER  # never reuse producer
    assert any(r.reason is RejectReason.EXCLUDED for r in d.rejections)
    assert any(r.reason is RejectReason.INDEPENDENCE_CONFLICT for r in d.rejections)


def test_excluded_provider_applied():
    d = route(
        [local("a"), local("b")],
        req(TaskType.SECURITY_REASONING, DC.PUBLIC, exclude_providers=frozenset({"a"})),
    )
    assert d.selected and d.provider_id == "b"


# ---- determinism ------------------------------------------------------------

def test_same_conditions_same_decision():
    providers = [local("a"), local("b"), api("c", allowed={DC.PUBLIC})]
    r1 = route(providers, req(TaskType.SECURITY_REASONING, DC.PUBLIC))
    r2 = route(providers, req(TaskType.SECURITY_REASONING, DC.PUBLIC))
    assert r1.provider_id == r2.provider_id
    assert r1.outcome == r2.outcome


def test_registry_order_does_not_change_selection():
    import itertools

    base = [local("a"), local("b"), local("c")]
    chosen = set()
    for perm in itertools.permutations(base):
        d = route(list(perm), req(TaskType.SECURITY_REASONING, DC.PUBLIC))
        chosen.add(d.provider_id)
    assert len(chosen) == 1  # identical selection regardless of insertion order


def test_cost_sensitive_prefers_local_zero_cost():
    d = route(
        [api("paid", allowed={DC.PUBLIC}, tier=ReasoningTier.LIGHT, cost=5.0),
         local("free", tier=ReasoningTier.LIGHT)],
        req(TaskType.CLASSIFY, DC.PUBLIC),
    )
    assert d.selected and d.provider_id == "free"


# ---- audit surface: no sensitive payload in the decision --------------------

def test_decision_carries_no_payload_or_secret():
    d = route(
        [local("host")],
        req(TaskType.SECURITY_REASONING, DC.SECRET, rid="sensitive"),
    )
    # The RoutingDecision is what a later phase (2d) would audit. It must contain
    # only ids/reasons/classification -- never the message payload or a secret.
    blob = json.dumps(
        {
            "outcome": d.outcome.value,
            "task": d.task_type,
            "classification": d.classification,
            "provider_id": d.provider_id,
            "egress_required": d.egress_required,
            "rejections": [(r.provider_id, r.reason.value) for r in d.rejections],
        }
    )
    assert "SECRET_TOKEN" not in blob
    assert "abc123" not in blob
