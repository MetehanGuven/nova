"""Model layer: provider-agnostic reasoning capability for the Research Engine.

The Research Engine never imports a concrete provider and never sees a provider
name in code. It expresses work as a TaskType + DataClassification + payload;
the ModelRouter (phase 2b) decides which provider runs it. Swapping models is a
registry/config change, not a Research Engine change.

Phase 2a scope: interfaces, capability descriptors, the provider registry, and a
DeterministicStubProvider. No real model, no network, no execution.
"""
