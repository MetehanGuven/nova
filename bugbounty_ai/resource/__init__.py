"""Resource governance (spec section 48).

Principle: HOST STABILITY > RESEARCH SPEED. This package measures host (and,
separately, guest) resource signals, produces a deterministic, provider-agnostic
verdict, and owns the local-model load lock. It never changes session state, never
touches scope/authorization, never calls an LLM, and executes nothing.
"""
