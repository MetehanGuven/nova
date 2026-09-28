"""Readiness is real inventory; task interpretation never pretends model authorship."""
from types import SimpleNamespace
import pytest

from bugbounty_ai.providers.ollama_provider import OllamaLocalProvider
from bugbounty_ai.providers.transport import FakeTransport, HttpResponse
from bugbounty_ai.research.ai.brain import AIBrainStatus, LocalAIBrain
from bugbounty_ai.research.ai.config import AIBrainConfig
from bugbounty_ai.tools.task_interpreter import AIProviderKind, IntentInterpreter
from bugbounty_ai.tests.test_local_program_flow_41 import server
from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call


@pytest.mark.parametrize("models,present", [([], False), ([{"name": "other:latest"}], False), ([{"name": "chosen:latest"}], True)])
def test_health_get_checks_selected_installed_model(models, present):
    transport = FakeTransport(lambda *args: HttpResponse(200, {"models": models}))
    provider = OllamaLocalProvider("local", "chosen", transport)
    health = provider.health()
    assert health.available is present
    assert transport.calls[0]["method"] == "GET"
    assert transport.calls[0]["url"].endswith("/api/tags")
    if not present:
        assert health.detail == "MODEL_NOT_FOUND"


def test_missing_inventory_model_has_truthful_brain_status():
    brain = LocalAIBrain(AIBrainConfig(model="chosen"), transport=FakeTransport(lambda *a: HttpResponse(200, {"models": []})))
    assert brain.status() is AIBrainStatus.MODEL_NOT_FOUND


@pytest.mark.parametrize("status", [AIBrainStatus.AVAILABLE, AIBrainStatus.DISABLED, AIBrainStatus.UNAVAILABLE, AIBrainStatus.MODEL_NOT_FOUND])
def test_task_plan_authorship_remains_deterministic(status):
    interpreter = IntentInterpreter(ai_brain=SimpleNamespace(status=lambda: status))
    p = interpreter.interpret("Kali IP adreslerini terminalde göster")
    assert p.provider is AIProviderKind.DETERMINISTIC_FALLBACK
    assert p.provider_status == status.value
    assert p.capability == "system.network_summary"
    assert p.requires_approval


def test_authenticated_ai_status_without_research_session(server):
    srv, _, _ = server
    status, body = _http_call(srv, "GET", "/api/ai/status")
    assert status == 200
    assert body["status"] == "DISABLED"
    assert body["enabled"] is False
