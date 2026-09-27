import dataclasses

import pytest

from bugbounty_ai.models.capabilities import Locality, ReasoningTier
from bugbounty_ai.models.classification import (
    NEVER_EGRESS,
    DataClassification,
    is_egress_sensitive,
)
from bugbounty_ai.models.messages import Message, ModelRequest, ModelResponse
from bugbounty_ai.models.registry import (
    DuplicateProviderError,
    ProviderRegistry,
    UnknownProviderError,
)
from bugbounty_ai.models.stub import DeterministicStubProvider
from bugbounty_ai.models.tasks import TaskType, requirements_for


def _req(task=TaskType.SIMPLE_REASONING, rid="r1", **kw):
    return ModelRequest(
        request_id=rid,
        task_type=task,
        classification=DataClassification.PUBLIC,
        messages=(Message("user", "hello world"),),
        **kw,
    )


# --- request/response invariants ---------------------------------------------

def test_request_has_no_provider_field():
    # Requirement 1: the Research Engine never names a provider.
    fields = {f.name for f in dataclasses.fields(ModelRequest)}
    assert "provider" not in fields
    assert "provider_id" not in fields
    assert "model" not in fields


def test_response_model_confidence_not_evidence_default_none():
    r = DeterministicStubProvider("p1").generate(_req())
    assert isinstance(r, ModelResponse)
    assert r.model_confidence is None  # a model's confidence is never evidence


def test_never_egress_contains_credential_and_secret():
    assert DataClassification.CREDENTIAL in NEVER_EGRESS
    assert DataClassification.SECRET in NEVER_EGRESS
    assert is_egress_sensitive(DataClassification.CREDENTIAL) is True
    assert is_egress_sensitive(DataClassification.PUBLIC) is False


# --- stub determinism --------------------------------------------------------

def test_stub_is_deterministic():
    p = DeterministicStubProvider("p1")
    a = p.generate(_req())
    b = p.generate(_req())
    assert a.output_text == b.output_text
    assert a.token_usage.total == b.token_usage.total


def test_stub_varies_with_input():
    p = DeterministicStubProvider("p1")
    a = p.generate(_req(rid="a"))
    b = p.generate(
        ModelRequest(
            request_id="b",
            task_type=TaskType.SIMPLE_REASONING,
            classification=DataClassification.PUBLIC,
            messages=(Message("user", "different content"),),
        )
    )
    assert a.output_text != b.output_text


def test_stub_embeddings_for_embed_task():
    p = DeterministicStubProvider("emb", supports_embedding=True)
    req = ModelRequest(
        request_id="e1",
        task_type=TaskType.EMBED,
        classification=DataClassification.PUBLIC,
        inputs=("alpha", "beta"),
    )
    resp = p.generate(req)
    assert len(resp.embeddings) == 2
    assert resp.output_text == ""
    # Deterministic across calls.
    assert p.generate(req).embeddings == resp.embeddings


def test_stub_cost_uses_capabilities_rate():
    cheap = DeterministicStubProvider("cheap", cost_per_1k_tokens=0.0)
    paid = DeterministicStubProvider(
        "paid", locality=Locality.API, cost_per_1k_tokens=10.0
    )
    long_req = ModelRequest(
        request_id="c",
        task_type=TaskType.SIMPLE_REASONING,
        classification=DataClassification.PUBLIC,
        messages=(Message("user", " ".join(["word"] * 1000)),),
    )
    assert cheap.generate(long_req).cost_estimate == 0.0
    assert paid.generate(long_req).cost_estimate > 0.0


# --- registry ----------------------------------------------------------------

def test_registry_register_get_duplicate():
    reg = ProviderRegistry()
    p = DeterministicStubProvider("p1")
    reg.register(p)
    assert reg.get("p1") is p
    with pytest.raises(DuplicateProviderError):
        reg.register(DeterministicStubProvider("p1"))
    with pytest.raises(UnknownProviderError):
        reg.get("missing")


def test_registry_candidates_filter_by_tier():
    reg = ProviderRegistry()
    reg.register(DeterministicStubProvider("light", reasoning_tier=ReasoningTier.LIGHT))
    reg.register(DeterministicStubProvider("strong", reasoning_tier=ReasoningTier.STRONG))
    # A STRONG task excludes the LIGHT provider.
    strong_ids = [c.capabilities().provider_id for c in reg.candidates(TaskType.SECURITY_REASONING)]
    assert strong_ids == ["strong"]
    # A LIGHT task admits both, in deterministic id order.
    light_ids = [c.capabilities().provider_id for c in reg.candidates(TaskType.CLASSIFY)]
    assert light_ids == ["light", "strong"]


def test_registry_candidates_embedding_requirement():
    reg = ProviderRegistry()
    reg.register(
        DeterministicStubProvider("noembed", supports_embedding=False, reasoning_tier=ReasoningTier.TRIVIAL)
    )
    reg.register(
        DeterministicStubProvider("embed", supports_embedding=True, reasoning_tier=ReasoningTier.TRIVIAL)
    )
    ids = [c.capabilities().provider_id for c in reg.candidates(TaskType.EMBED)]
    assert ids == ["embed"]


def test_task_requirements_lookup_covers_all_tasks():
    for t in TaskType:
        spec = requirements_for(t)
        assert spec.task_type is t
    assert requirements_for(TaskType.CRITICAL_VALIDATION).independence_required is True
