"""Real provider adapters (phase 2e).

Concrete ModelProvider implementations live here, behind the same interface the
Router/Registry already use. Nothing in this package bypasses the
DataClassification -> Policy Gate -> Router -> Egress -> Budget -> Audit chain;
adapters are only invoked for an already-routed, already-budgeted request.

No real network call is a mandatory part of any test: transports are injectable
and tests use a FakeTransport. API credentials are read only from the
environment, never hard-coded, never stored.
"""
