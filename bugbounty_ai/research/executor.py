"""Experiment executor contract + LabSimulatedExecutor (spec 3d).

The executor is a provider-independent contract so a real (carefully gated) Kali
executor could be added in a much later, separately-approved phase. THIS phase
ships ONLY a simulator.

LabSimulatedExecutor:
  * runs no network, socket, subprocess, shell, browser, Burp, or external API;
  * returns a deterministic result derived purely from the experiment content
    and an in-memory fixture map (same experiment + fixtures => same result);
  * refuses to run unless it is explicitly in LAB mode (defence in depth).

This module intentionally imports only hashlib/json (see the 3d test that asserts
no forbidden modules are imported).
"""
from __future__ import annotations

import abc
import hashlib
import json
from dataclasses import dataclass

from .experiment import Experiment


@dataclass(frozen=True)
class SimulatedResult:
    experiment_id: str
    observation_key: str      # deterministic id for the produced observation
    outcome: str              # e.g. "access_differs", "no_difference", "unknown"
    detail: str               # short, non-sensitive description


class ExperimentExecutor(abc.ABC):
    """A capability that turns an already-gated Experiment into an observation.
    Implementations assume ALL safety gates have already passed."""

    @abc.abstractmethod
    def execute(self, experiment: Experiment) -> SimulatedResult:
        ...


class ExecutorError(RuntimeError):
    pass


class LabSimulatedExecutor(ExperimentExecutor):
    def __init__(self, *, lab_mode: bool, fixtures: dict[str, str] | None = None) -> None:
        # lab_mode must be True; a real target executor is not part of this phase.
        self._lab_mode = bool(lab_mode)
        self._fixtures = fixtures or {}

    def execute(self, experiment: Experiment) -> SimulatedResult:
        if not self._lab_mode:
            raise ExecutorError("LabSimulatedExecutor refuses to run outside LAB mode")
        basis = json.dumps({
            "action": experiment.action_type,
            "target": experiment.target_ref,
            "params": experiment.parameters,
            "idem": experiment.idempotency_key,
        }, sort_keys=True)
        digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()
        observation_key = f"obs-{digest[:16]}"
        # Deterministic outcome: fixture override if provided, else derived.
        fixture_outcome = self._fixtures.get(experiment.idempotency_key)
        if fixture_outcome is not None:
            outcome = fixture_outcome
        else:
            outcome = "access_differs" if int(digest[:2], 16) % 2 == 0 else "no_difference"
        return SimulatedResult(
            experiment_id=experiment.experiment_id,
            observation_key=observation_key,
            outcome=outcome,
            detail=f"simulated {experiment.action_type}",
        )
