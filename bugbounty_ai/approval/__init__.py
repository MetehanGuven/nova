"""Human approval boundary (Phase 3d minimal contract).

Approvals are NEVER auto-granted. A request creates a PENDING record; granting
requires an explicit HUMAN actor. This is the minimal contract needed by the
experiment gate pipeline; Phase 3h will extend it into the full HumanApprovalGate.
"""
