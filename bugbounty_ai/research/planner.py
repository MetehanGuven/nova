"""Experiment planner (spec 3d).

Turns a hypothesis into a STRUCTURED experiment: picks a typed action, sets scope
and authorization references, marks whether approval is required, and derives a
deterministic idempotency key. It runs NO command and touches NO network. Same
inputs => same experiment id/key.
"""
from __future__ import annotations

import uuid

from ..scope.authorization import AuthorizationContext
from .experiment import (
    Experiment,
    ExperimentStatus,
    requires_human_approval,
    validate_action_type,
)
from .hypothesis import Hypothesis

_NS = uuid.UUID("e6f7a8b9-0c1d-4e2f-8a3b-4c5d6e7f8a90")

# Deterministic mapping from vulnerability class to a typed, simulated action.
_ACTION_FOR_CLASS = {
    "BOLA": "compare.resource_access",
    "IDOR": "compare.resource_access",
    "ROLE_CONFUSION": "compare.role_access",
    "OWNERSHIP_FAILURE": "compare.resource_access",
    "TENANT_ISOLATION": "compare.resource_access",
    "PUBLIC_RESOURCE": "observe.response",
    "TEST_METHODOLOGY_ERROR": "observe.response",
}
_DEFAULT_ACTION = "probe.parameter"

# Vulnerability classes whose experiments require human approval by default.
_APPROVAL_REQUIRED_CLASSES = frozenset({"ROLE_CONFUSION", "TENANT_ISOLATION"})

# Step 26: Deterministic multi-action research strategy per vulnerability class.
# When an action is completed, subsequent iterations can select the next action
# in the sequence. If all are completed, no further actions are generated.
RESEARCH_STRATEGY_ACTIONS: dict[str, tuple[str, ...]] = {
    "IDOR": ("compare.resource_access", "probe.parameter", "observe.response"),
    "BOLA": ("compare.resource_access", "probe.parameter", "observe.response"),
    "ROLE_CONFUSION": ("compare.role_access", "compare.resource_access", "observe.response"),
    "TENANT_ISOLATION": ("compare.resource_access", "compare.role_access", "probe.parameter"),
    "OWNERSHIP_FAILURE": ("compare.resource_access", "probe.parameter", "observe.response"),
    "PUBLIC_RESOURCE": ("observe.response",),
    "TEST_METHODOLOGY_ERROR": ("observe.response",),
}
DEFAULT_STRATEGY_ACTIONS: tuple[str, ...] = ("probe.parameter", "observe.response")


def strategy_actions_for_class(vuln_class: str) -> tuple[str, ...]:
    """Deterministic sequence of typed strategy actions for a vulnerability class."""
    actions = RESEARCH_STRATEGY_ACTIONS.get(vuln_class, DEFAULT_STRATEGY_ACTIONS)
    for a in actions:
        validate_action_type(a)
    return actions


def action_for_class(vuln_class: str) -> str:
    """The typed action the planner will choose for a vulnerability class.

    Public, deterministic, and the single source of that mapping: the tool
    orchestrator resolves a tool for this action BEFORE the planner runs, and
    `ExperimentPlanner.plan` must reach the same action or the adapter refuses
    to substitute it. Same class => same allowlisted action, always.
    """
    action_type = _ACTION_FOR_CLASS.get(vuln_class, _DEFAULT_ACTION)
    # Defence in depth: the mapping must only ever yield allowlisted actions.
    return validate_action_type(action_type)


def approval_required_for(vuln_class: str, action_type: str) -> bool:
    """The planner's own approval rule, exposed for read-only inspection.

    It is the UNION of two deterministic rules -- the action's risk class and
    the vulnerability-class list -- exactly as `plan` applies it, so a plan
    preview can never understate the approval a real experiment would require.
    """
    return (requires_human_approval(action_type)
            or vuln_class in _APPROVAL_REQUIRED_CLASSES)


def experiment_id_for(session_id: str, hypothesis_id: str, action_type: str, target_ref: str | None) -> str:
    return str(uuid.uuid5(_NS, f"{session_id}|{hypothesis_id}|{action_type}|{target_ref or '-'}"))


def idempotency_key_for(session_id: str, hypothesis_id: str, action_type: str, target_ref: str | None) -> str:
    return str(uuid.uuid5(_NS, f"idem|{session_id}|{hypothesis_id}|{action_type}|{target_ref or '-'}"))


class ExperimentPlanner:
    def plan(
        self,
        hypothesis: Hypothesis,
        *,
        target_ref: str,
        auth: AuthorizationContext,
        parameters: dict | None = None,
        force_approval: bool | None = None,
        action_type: str | None = None,
    ) -> Experiment:
        if action_type is not None:
            chosen_action = validate_action_type(action_type)
        else:
            chosen_action = action_for_class(hypothesis.vuln_class)
        if parameters and "_policy_hash" in parameters:
            raise ValueError("parameters must not contain reserved security field '_policy_hash'")
        xid = experiment_id_for(hypothesis.session_id, hypothesis.hypothesis_id, chosen_action, target_ref)
        key = idempotency_key_for(hypothesis.session_id, hypothesis.hypothesis_id, chosen_action, target_ref)
        # Approval is the UNION of two deterministic rules, never a replacement:
        # the action's own risk class, plus the pre-existing vulnerability-class
        # list. A union can only ever require more approval, never less, so no
        # previously-gated class is silently released.
        requires_approval = (
            force_approval
            if force_approval is not None
            else approval_required_for(hypothesis.vuln_class, chosen_action)
        )
        return Experiment(
            experiment_id=xid,
            session_id=hypothesis.session_id,
            hypothesis_id=hypothesis.hypothesis_id,
            target_ref=target_ref,
            action_type=chosen_action,
            idempotency_key=key,
            parameters=parameters or {},
            planned_by="ExperimentPlanner",
            scope_ref=target_ref,
            authorization_source=auth.authorization_source,
            scope_version=auth.scope_version,
            policy_version=auth.policy_version,
            policy_hash=auth.policy_hash,
            requires_approval=bool(requires_approval),
            status=ExperimentStatus.PLANNED,
        )

