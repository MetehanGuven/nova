"""Redacting egress transformer (spec section 59; 2e/5,10).

The real implementation of the EgressTransformer hook left in place in phase 2b.
Before any request leaves the host for an API provider, its message/input text is
run through the same redact() used by the audit log, so obvious secrets (keys,
tokens, bearer headers, sensitive-keyed values) are masked. `guarantees_redaction`
is True so callers can distinguish it from the identity transform.

This is defence-in-depth ON TOP of the systemic gate, which already forbids
CREDENTIAL/SECRET classes from reaching any API provider at all. Redaction does
NOT license sending secret-classified data; the gate remains authoritative.
"""
from __future__ import annotations

from dataclasses import replace

from ..core.redaction import redact
from ..models.egress import EgressTransformer
from ..models.messages import Message, ModelRequest


class RedactingEgressTransformer(EgressTransformer):
    guarantees_redaction = True

    def apply(self, request: ModelRequest) -> ModelRequest:
        new_messages = tuple(
            Message(role=m.role, content=redact({"c": m.content})["c"]) for m in request.messages
        )
        new_inputs = tuple(redact({"c": t})["c"] for t in request.inputs)
        return replace(request, messages=new_messages, inputs=new_inputs)
