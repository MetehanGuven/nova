"""OpenAI Responses provider, restricted to Nova's explicit local LAB mode.

The provider is an adapter for the existing ModelProvider/ModelRouter seam. It
does not expose model tools: the model returns a typed proposal document, which
the existing ProposalValidator and experiment gates handle. Network transport
uses one fixed HTTPS endpoint, no proxy, no redirect, and no retry.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Mapping

from ..models.capabilities import Locality, ProviderCapabilities, ReasoningTier
from ..models.classification import NEVER_EGRESS, DataClassification
from ..models.egress import EgressTransformer
from ..models.messages import ModelRequest, ModelResponse, TokenUsage
from ..models.provider import ModelProvider, ProviderHealth
from ..budget.limits import BudgetScope, LimitSet
from ..budget.store import BudgetStore
from ..budget.usage import Usage
from ..research.ai.config import (
    OPENAI_LAB_GUIDED_CALL_CAP, OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP,
    OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP, OPENAI_LAB_GUIDED_PROFILE,
)
from .credentials import env_api_key
from .errors import (
    EgressRefused, MalformedResponse, ProviderBudgetBlocked, ProviderError,
    ProviderTimeout, ProviderUnavailable,
)
from .transport import HttpResponse, HttpTransport

API_URL = "https://api.openai.com/v1/responses"
INPUT_TOKENS_URL = API_URL + "/input_tokens"
API_KEY_ENV = "OPENAI_API_KEY"
MODEL_ID = "gpt-6.1-sol"
INPUT_TOKEN_CAP = 12_000
OUTPUT_TOKEN_CAP = 25_000  # Includes reasoning and other non-visible output tokens.
PRODUCTION_CALL_CAP = 2
COUNT_TIMEOUT_S = 30.0
INPUT_WRITE_RATE_PER_MILLION = 2.50  # Highest standard short-cache-write rate.
OUTPUT_RATE_PER_MILLION = 10.00
PER_CALL_GENERATION_RESERVE_USD = (
    INPUT_TOKEN_CAP * INPUT_WRITE_RATE_PER_MILLION
    + OUTPUT_TOKEN_CAP * OUTPUT_RATE_PER_MILLION
) / 1_000_000
TOTAL_GENERATION_RESERVE_USD = PRODUCTION_CALL_CAP * PER_CALL_GENERATION_RESERVE_USD
TOTAL_TOKEN_RESERVE = PRODUCTION_CALL_CAP * (INPUT_TOKEN_CAP + OUTPUT_TOKEN_CAP)
GUIDED_PER_CALL_GENERATION_RESERVE_USD = (
    OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP * INPUT_WRITE_RATE_PER_MILLION
    + OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP * OUTPUT_RATE_PER_MILLION
) / 1_000_000
GUIDED_TOTAL_GENERATION_RESERVE_USD = (
    OPENAI_LAB_GUIDED_CALL_CAP * GUIDED_PER_CALL_GENERATION_RESERVE_USD
)
GUIDED_TOTAL_TOKEN_RESERVE = OPENAI_LAB_GUIDED_CALL_CAP * (
    OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP + OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP
)


def _budget_profile(request: ModelRequest) -> tuple[int, int, int, int, float]:
    """Return the fixed cap tuple for an authorized task profile.

    The smaller profile is selected only by the server-marked, source-bound
    local model-guided task. Caller text and arbitrary environment values do
    not choose a profile after a ModelRequest has been built.
    """
    if request.metadata.get("local_task_mode") == OPENAI_LAB_GUIDED_PROFILE:
        return (OPENAI_LAB_GUIDED_INPUT_TOKEN_CAP,
                OPENAI_LAB_GUIDED_OUTPUT_TOKEN_CAP,
                OPENAI_LAB_GUIDED_CALL_CAP,
                GUIDED_TOTAL_TOKEN_RESERVE,
                GUIDED_TOTAL_GENERATION_RESERVE_USD)
    return (INPUT_TOKEN_CAP, OUTPUT_TOKEN_CAP, PRODUCTION_CALL_CAP,
            TOTAL_TOKEN_RESERVE, TOTAL_GENERATION_RESERVE_USD)


def input_count_payload(body: Mapping[str, Any]) -> dict[str, Any]:
    """Use the existing Responses input-token counter shape for this exact request.

    These are the prompt-affecting fields also sent to Responses. Generation
    controls such as max_output_tokens are accounted separately as a reserve.
    """
    return {key: body[key] for key in ("model", "input", "text", "reasoning", "truncation")}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OpenAIResponsesHttpTransport(HttpTransport):
    """Fixed-endpoint stdlib transport; no proxy, redirect, retry, or SDK."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def post_json(self, url, payload, headers=None, timeout_s=60.0) -> HttpResponse:
        if url not in (API_URL, INPUT_TOKENS_URL):
            raise ProviderUnavailable("OpenAI endpoint is fixed")
        data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(data) > 1_000_000:
            raise MalformedResponse("request exceeds provider adapter limit")
        auth = dict(headers or {})
        request = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json", **auth},
        )
        try:
            with self._opener.open(request, timeout=timeout_s) as response:
                raw = response.read(2_000_001)
                status = response.status
        except urllib.error.HTTPError as exc:
            exc.close()
            raise ProviderError("OpenAI Responses request rejected") from None
        except TimeoutError as exc:
            raise ProviderTimeout("OpenAI Responses request timed out") from exc
        except urllib.error.URLError as exc:
            if isinstance(getattr(exc, "reason", None), TimeoutError):
                raise ProviderTimeout("OpenAI Responses request timed out") from None
            raise ProviderUnavailable("OpenAI Responses transport unavailable") from exc
        if len(raw) > 2_000_000:
            raise MalformedResponse("provider response exceeds adapter limit")
        try:
            body = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise MalformedResponse("provider response is not JSON") from exc
        if not isinstance(body, dict):
            raise MalformedResponse("provider response has an invalid shape")
        return HttpResponse(status=status, body=body)

    def get_json(self, url, headers=None, timeout_s=5.0) -> HttpResponse:
        raise ProviderUnavailable("OpenAI Responses transport has no health endpoint")


class OpenAIResponsesProvider(ModelProvider):
    """GPT-6.1 Sol through Responses; accepts only marked PROGRAM_CONFIDENTIAL LAB requests."""

    def __init__(self, transport: HttpTransport, *, egress: EgressTransformer,
                 budget_store: BudgetStore | None, timeout_s: float = 120.0,
                 model_id: str = MODEL_ID) -> None:
        if model_id != MODEL_ID:
            raise ValueError("the controlled LAB provider is fixed to gpt-6.1-sol")
        self._transport = transport
        self._egress = egress
        self._timeout = timeout_s
        self._budget = budget_store
        self._caps = ProviderCapabilities(
            provider_id="openai-gpt-6.1-sol-lab", model_id=MODEL_ID,
            family="openai-responses", locality=Locality.API,
            reasoning_tier=ReasoningTier.STRONG,
            context_window=1_050_000, max_output_tokens=128_000,
            supports_generation=True, supports_embedding=False,
            allowed_classifications=frozenset({DataClassification.PROGRAM_CONFIDENTIAL}),
            # Conservative per-token upper rate for router ordering, not a bill.
            cost_per_1k_tokens=0.01,
        )

    def capabilities(self) -> ProviderCapabilities:
        return self._caps

    def estimate_cost(self, request: ModelRequest) -> float:
        # Best-effort upper-rate estimate: UTF-8 bytes bound visible prompt text;
        # role/format overhead and tokenization are not measured here.
        prompt_bytes = sum(len(m.content.encode("utf-8")) for m in request.messages)
        return round(prompt_bytes * 2.5 / 1_000_000 + request.max_tokens * 10 / 1_000_000, 8)

    def health(self) -> ProviderHealth:
        # Local checks only; never sends a health request. A durable budget
        # store is required before any LAB API send can be admitted.
        if self._budget is None:
            return ProviderHealth(available=False, detail="budget_store_missing")
        available = env_api_key(API_KEY_ENV) is not None
        return ProviderHealth(available=available,
                              detail="credential_present" if available else "credential_missing")

    @staticmethod
    def _budget_scope(request: ModelRequest):
        if not request.session_id:
            raise ProviderBudgetBlocked("session_id_required_for_openai_budget")
        # BudgetScope.CALL is separate from the session HTTP/action budget. Its
        # durable counter survives worker recreation and is not reset on retry.
        key = f"openai-lab:{request.session_id}"
        return [(BudgetScope.CALL, key)]

    def _reserve_generation_slot(self, request: ModelRequest):
        if self._budget is None:
            raise ProviderBudgetBlocked("durable_budget_store_missing")
        scopes = self._budget_scope(request)
        scope, key = scopes[0]
        _input_cap, _output_cap, call_cap, token_reserve, cost_reserve = _budget_profile(request)
        self._budget.set_limit(scope, key, LimitSet(
            token_limit=token_reserve,
            cost_limit=cost_reserve,
            call_limit=call_cap,
        ))
        decision = self._budget.reserve(scopes)
        if not decision.granted:
            raise ProviderBudgetBlocked("openai_lab_production_call_cap_reached",
                                        {"production_call_cap": call_cap})
        calls_used = self._budget.get_usage(scope, key).calls_used
        return scopes, calls_used

    @staticmethod
    def _generation_reserve(input_tokens: int, output_tokens: int) -> float:
        return round((input_tokens * INPUT_WRITE_RATE_PER_MILLION
                      + output_tokens * OUTPUT_RATE_PER_MILLION) / 1_000_000, 8)

    def generate(self, request: ModelRequest) -> ModelResponse:
        return self._generate(request, pre_send_check=None)

    def generate_with_pre_send_check(self, request: ModelRequest, pre_send_check) -> ModelResponse:
        """LAB entry used to recheck emergency/scope after the count request."""
        return self._generate(request, pre_send_check=pre_send_check)

    def _generate(self, request: ModelRequest, *, pre_send_check) -> ModelResponse:
        if request.classification in NEVER_EGRESS:
            raise EgressRefused("refusing never-egress data")
        if (request.classification is not DataClassification.PROGRAM_CONFIDENTIAL
                or request.metadata.get("controlled_local_lab") is not True
                or request.metadata.get("response_format") != "json_schema"):
            raise EgressRefused("OpenAI provider accepts controlled LAB proposal requests only")
        input_cap, output_cap, call_cap, token_reserve, total_cost_reserve = _budget_profile(request)
        if request.max_tokens != output_cap:
            raise ProviderBudgetBlocked("openai_lab_output_cap_mismatch",
                                        {"output_token_cap": output_cap})
        key = env_api_key(API_KEY_ENV)
        if key is None:
            raise ProviderUnavailable("OpenAI credential is not configured")

        safe_request = self._egress.apply(request)
        input_items = []
        for message in safe_request.messages:
            role = "developer" if message.role == "system" else message.role
            if role not in ("developer", "user", "assistant"):
                raise MalformedResponse("unsupported message role")
            input_items.append({"role": role, "content": message.content})
        schema = safe_request.metadata.get("response_schema")
        if not isinstance(schema, dict):
            raise MalformedResponse("structured response schema is missing")
        body = {
            "model": MODEL_ID,
            "input": input_items,
            "text": {"format": {"type": "json_schema", "name": "nova_research_proposals",
                                 "strict": True, "schema": schema}},
            "reasoning": {"effort": "medium"},
            "max_output_tokens": output_cap,
            "store": False,
            "stream": False,
            "truncation": "disabled",
        }
        encoded = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if key.encode("utf-8") in encoded:
            raise EgressRefused("credential appeared in model input")

        # Durable CALL-scope reservation occurs before the count request. Any
        # failed/uncertain attempt consumes the slot, so restarting cannot replay.
        scopes, call_number = self._reserve_generation_slot(request)
        headers = {"Authorization": f"Bearer {key}"}
        count_body = input_count_payload(body)
        count_response = self._transport.post_json(
            INPUT_TOKENS_URL, count_body, headers,
            timeout_s=min(COUNT_TIMEOUT_S, request.timeout_s, self._timeout))
        if count_response.status < 200 or count_response.status >= 300:
            raise ProviderError("OpenAI input-token count request failed")
        count_result = count_response.body
        input_tokens = count_result.get("input_tokens") if isinstance(count_result, dict) else None
        if (not isinstance(count_result, dict)
                or count_result.get("object") != "response.input_tokens"
                or type(input_tokens) is not int or input_tokens <= 0):
            raise MalformedResponse("OpenAI input-token count was missing or invalid")
        if input_tokens > input_cap:
            raise ProviderBudgetBlocked(
                "openai_lab_input_token_cap_exceeded",
                {"input_tokens_counted": input_tokens, "input_token_cap": input_cap,
                 "call_slot_consumed": call_number},
            )

        generation_reserve = self._generation_reserve(input_tokens, output_cap)
        scope, budget_key = scopes[0]
        current = self._budget.get_usage(scope, budget_key)
        if (current.tokens_used + input_tokens + output_cap > token_reserve
                or current.cost_used + generation_reserve > total_cost_reserve):
            raise ProviderBudgetBlocked(
                "openai_lab_generation_reservation_exceeded",
                {"input_tokens_counted": input_tokens,
                 "input_token_cap": input_cap,
                 "output_token_cap_including_reasoning": output_cap,
                 "generation_cost_reserve_usd": generation_reserve,
                 "generation_reserve_total_usd": total_cost_reserve},
            )

        # A stop can be engaged while input counting is in flight. The count
        # request cannot be recalled, but no generation request follows the stop.
        if pre_send_check is not None and not pre_send_check():
            raise ProviderBudgetBlocked(
                "openai_lab_session_or_scope_changed_before_generation",
                {"input_tokens_counted": input_tokens,
                 "production_call_slot_consumed": call_number,
                 "generation_request_sent": False},
            )

        started = time.monotonic()
        try:
            response = self._transport.post_json(
                API_URL, body, headers, timeout_s=min(request.timeout_s, self._timeout))
        except BaseException:
            # The request may have reached the provider. Preserve the attempt
            # and mark actual usage unknown; the durable call slot is not freed.
            self._budget.commit(scopes, Usage.unknown())
            raise
        latency_ms = (time.monotonic() - started) * 1000.0

        result = response.body if isinstance(response.body, dict) else {}
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        inp, out = usage.get("input_tokens"), usage.get("output_tokens")
        usage_known = type(inp) is int and inp >= 0 and type(out) is int and out >= 0
        actual_cost = self._generation_reserve(inp, out) if usage_known else None
        if usage_known:
            self._budget.commit(scopes, Usage.of(inp, out, actual_cost))
        else:
            self._budget.commit(scopes, Usage.unknown())

        provider_metadata = {
            "input_token_count_request_sent": True,
            "input_tokens_counted": input_tokens,
            "input_token_cap": input_cap,
            "output_token_cap_including_reasoning": output_cap,
            "production_call_cap_per_session": call_cap,
            "production_call_slot": call_number,
            "production_call_slot_reserved": True,
            "generation_cost_reserve_usd": generation_reserve,
            "generation_cost_reserve_total_usd": total_cost_reserve,
            "profile": request.metadata.get("local_task_mode", "standard"),
            "generation_reserve_rate_basis": "standard_input_at_30m_cache_write_rate_plus_output; estimate_not_invoice",
            "metadata_count_fee": "unknown_not_included",
            "reported_usage_within_reserve": bool(
                usage_known and inp == input_tokens and inp <= input_cap
                and out <= output_cap and actual_cost <= generation_reserve
            ),
        }
        if response.status < 200 or response.status >= 300:
            raise ProviderError("OpenAI Responses returned a non-success status")
        if not isinstance(result, dict) or result.get("model") != MODEL_ID:
            raise MalformedResponse("OpenAI model identity did not match")
        if usage_known and (inp != input_tokens or inp > input_cap or out > output_cap):
            raise ProviderBudgetBlocked("openai_lab_reported_usage_exceeded_reserved_bounds",
                                        provider_metadata)
        token_usage = TokenUsage(prompt_tokens=inp, completion_tokens=out) if usage_known else TokenUsage()
        cost = actual_cost if usage_known else 0.0

        if result.get("status") != "completed":
            reason = (result.get("incomplete_details") or {}).get("reason")
            finish_reason = "incomplete" if reason != "max_output_tokens" else "length"
            text = ""
        else:
            output = result.get("output")
            if not isinstance(output, list):
                raise MalformedResponse("OpenAI output list is missing")
            messages = [item for item in output if isinstance(item, dict) and item.get("type") == "message"]
            if any(block.get("type") == "refusal"
                   for item in messages for block in item.get("content", []) if isinstance(block, dict)):
                finish_reason, text = "refusal", ""
            else:
                if len(messages) != 1 or messages[0].get("role") != "assistant":
                    raise MalformedResponse("OpenAI final message is missing")
                if messages[0].get("status", "completed") != "completed":
                    raise MalformedResponse("OpenAI final message is incomplete")
                content = messages[0].get("content")
                if not isinstance(content, list) or any(
                    not isinstance(block, dict) or block.get("type") != "output_text"
                    for block in content
                ):
                    raise MalformedResponse("OpenAI final content is invalid")
                text = "".join(block.get("text", "") for block in content)
                finish_reason = "stop"
        return ModelResponse(
            request_id=request.request_id, provider_id=self._caps.provider_id,
            model_id=MODEL_ID, task_type=request.task_type, token_usage=token_usage,
            latency_ms=latency_ms, cost_estimate=cost, finish_reason=finish_reason,
            output_text=text, usage_known=usage_known, provider_metadata=provider_metadata,
        )
