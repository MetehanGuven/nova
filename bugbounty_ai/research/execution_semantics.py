"""Execution result -> research semantics (Phase 6.19A).

One principle, made structural:

    EXECUTION SUCCESS != SECURITY OBSERVATION

A process that exits 0 proves the execution plumbing worked. It says nothing
about the target's security behaviour. This module is the deterministic, typed
boundary between "what the execution layer knows" (a process ran, or did not)
and "what the research layer may conclude" (whether there is anything to reason
about at all).

It introduces NO second Observation model: it classifies the EXISTING
Observation's already-typed `outcome` against an explicit allowlist. It reads no
stdout, no stderr and no exit code, parses no free text, consults no model and
has no provider or network dependency.

Three states:

* OBSERVATION_AVAILABLE -- the executor reported one of the modelled security
  outcomes, so the existing Evidence/critic/synthesis pipeline may consume it.
* EXECUTION_SUCCESS_NO_OBSERVATION -- the process ran fine but produced no
  security-relevant observation (e.g. /bin/true). Nothing downstream may treat
  this as support for a hypothesis.
* EXECUTION_FAILURE -- the controlled execution did not complete (gate
  rejection, auth failure, non-zero exit, timeout, executor error). There is no
  observation at all, and none may be invented.

Fail closed: an outcome outside the allowlist is never OBSERVATION_AVAILABLE.
"""
from __future__ import annotations

from enum import Enum


class ExecutionSemantics(str, Enum):
    """What an execution result means for research, and nothing more."""
    OBSERVATION_AVAILABLE = "OBSERVATION_AVAILABLE"
    EXECUTION_SUCCESS_NO_OBSERVATION = "EXECUTION_SUCCESS_NO_OBSERVATION"
    EXECUTION_FAILURE = "EXECUTION_FAILURE"


# The typed outcome an executor emits when a guest process completed
# successfully but yielded no security-relevant signal. Deliberately distinct
# from "unknown": "unknown" is an INCONCLUSIVE security observation from a
# security action, whereas this means there was no security observation at all.
NO_OBSERVATION_OUTCOME = "no_observation"

# Outcomes the research layer actually models (see research/evidence.py, which
# grades exactly these). Anything else is not a security observation.
SECURITY_OBSERVATION_OUTCOMES = frozenset({
    "access_differs",     # differential
    "access_denied",      # recorded denial, graded LOW by Evidence
    "no_difference",      # non-differential
    "unknown",            # inconclusive, but still an observation of the target
    "response_received",  # HTTP success only; not an access differential
})


def classify_outcome(outcome: str) -> ExecutionSemantics:
    """Classify a raw observation outcome. Allowlist only: an unrecognised or
    non-string outcome is never treated as a security observation."""
    if isinstance(outcome, str) and outcome in SECURITY_OBSERVATION_OUTCOMES:
        return ExecutionSemantics.OBSERVATION_AVAILABLE
    return ExecutionSemantics.EXECUTION_SUCCESS_NO_OBSERVATION


def classify_observation(observation) -> ExecutionSemantics:
    """Classify a persisted Observation. A missing observation is not a
    success-without-signal -- it means nothing executed to completion."""
    if observation is None:
        return ExecutionSemantics.EXECUTION_FAILURE
    return classify_outcome(getattr(observation, "outcome", None))


def classify_execution(*, executed: bool, observation=None) -> ExecutionSemantics:
    """Full three-state classification from execution facts.

    `executed` is the runner's own verdict (RunOutcome.EXECUTED), never a string
    or a model judgement. A run that did not execute is always a failure,
    regardless of what any caller might pass as an observation.
    """
    if not executed:
        return ExecutionSemantics.EXECUTION_FAILURE
    return classify_observation(observation)


def is_security_observation(observation) -> bool:
    """True only when the existing Evidence pipeline may consume this."""
    return classify_observation(observation) is ExecutionSemantics.OBSERVATION_AVAILABLE
