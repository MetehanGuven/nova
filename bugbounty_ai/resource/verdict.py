"""Deterministic governor verdict (spec section 48; 2c/3-6,13,16).

evaluate() is a pure function of the host snapshot (primary) and guest snapshot
(auxiliary). Same input => same verdict (2c/13). Thresholds are explicit
constants. UNKNOWN metrics are treated conservatively: an unknown signal is
assumed to be at its worst *plausible* level for the purpose of that check, so we
never green-light heavy work on missing data (2c/2).

The verdict is provider-agnostic (2c/16): it carries booleans and 0..1 scales the
ModelRouter/Scheduler can act on, plus auditable reasons. It contains no provider
names and makes no scope/authorization decision (2c/15).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .metrics import GuestSnapshot, HostSnapshot, MetricValue


class VerdictLevel(str, Enum):
    NORMAL = "NORMAL"
    DEGRADED = "DEGRADED"
    CRITICAL = "CRITICAL"


# --- thresholds (explicit, so the decision is auditable & testable) ----------
MEM_PRESSURE_DEGRADED = 0.60
MEM_PRESSURE_CRITICAL = 0.85
FREE_MEM_GB_DEGRADED = 3.0
FREE_MEM_GB_CRITICAL = 1.5
SWAP_GB_DEGRADED = 1.0
SWAP_GB_CRITICAL = 3.0
CPU_LOAD_DEGRADED = 0.85     # load/cores
CPU_LOAD_CRITICAL = 1.50
THERMAL_DEGRADED = 0.50
THERMAL_CRITICAL = 0.80


@dataclass(frozen=True)
class GovernorVerdict:
    level: VerdictLevel
    allow_local_load: bool
    pause_requested: bool
    prefer_api_offload: bool
    context_scale: float          # 0..1 multiplier hint
    parallelism_scale: float      # 0..1 multiplier hint
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_critical(self) -> bool:
        return self.level is VerdictLevel.CRITICAL


def _level_for_higher_is_worse(m: MetricValue, degraded: float, critical: float, name: str,
                               reasons: list[str]) -> VerdictLevel:
    if not m.is_known:
        # Conservative: unknown "worse-is-higher" signal -> assume DEGRADED.
        reasons.append(f"{name}=UNKNOWN->assume_degraded")
        return VerdictLevel.DEGRADED
    if m.value >= critical:
        reasons.append(f"{name}={m.value:.2f}>=crit{critical}")
        return VerdictLevel.CRITICAL
    if m.value >= degraded:
        reasons.append(f"{name}={m.value:.2f}>=deg{degraded}")
        return VerdictLevel.DEGRADED
    return VerdictLevel.NORMAL


def _level_for_lower_is_worse(m: MetricValue, degraded: float, critical: float, name: str,
                              reasons: list[str]) -> VerdictLevel:
    if not m.is_known:
        reasons.append(f"{name}=UNKNOWN->assume_degraded")
        return VerdictLevel.DEGRADED
    if m.value <= critical:
        reasons.append(f"{name}={m.value:.2f}<=crit{critical}")
        return VerdictLevel.CRITICAL
    if m.value <= degraded:
        reasons.append(f"{name}={m.value:.2f}<=deg{degraded}")
        return VerdictLevel.DEGRADED
    return VerdictLevel.NORMAL


def _worst(a: VerdictLevel, b: VerdictLevel) -> VerdictLevel:
    order = {VerdictLevel.NORMAL: 0, VerdictLevel.DEGRADED: 1, VerdictLevel.CRITICAL: 2}
    return a if order[a] >= order[b] else b


def evaluate(host: HostSnapshot, guest: GuestSnapshot | None = None) -> GovernorVerdict:
    reasons: list[str] = []
    level = VerdictLevel.NORMAL

    # HOST is primary. Each signal can only make things worse, never better.
    level = _worst(level, _level_for_higher_is_worse(
        host.memory_pressure, MEM_PRESSURE_DEGRADED, MEM_PRESSURE_CRITICAL, "mem_pressure", reasons))
    level = _worst(level, _level_for_lower_is_worse(
        host.free_memory_gb, FREE_MEM_GB_DEGRADED, FREE_MEM_GB_CRITICAL, "free_mem_gb", reasons))
    level = _worst(level, _level_for_higher_is_worse(
        host.swap_used_gb, SWAP_GB_DEGRADED, SWAP_GB_CRITICAL, "swap_gb", reasons))
    level = _worst(level, _level_for_higher_is_worse(
        host.cpu_load_ratio, CPU_LOAD_DEGRADED, CPU_LOAD_CRITICAL, "cpu_load", reasons))
    level = _worst(level, _level_for_higher_is_worse(
        host.thermal_pressure, THERMAL_DEGRADED, THERMAL_CRITICAL, "thermal", reasons))

    # GUEST is auxiliary: it may only TIGHTEN, never loosen (2c/12). A guest in
    # trouble nudges us toward DEGRADED but can never push host CRITICAL down.
    if guest is not None:
        if guest.reachable.is_known and guest.reachable.value == 0.0:
            reasons.append("guest_unreachable->tighten_degraded")
            level = _worst(level, VerdictLevel.DEGRADED)
        if guest.disk_free_gb.is_known and guest.disk_free_gb.value <= 1.0:
            reasons.append("guest_disk_low->tighten_degraded")
            level = _worst(level, VerdictLevel.DEGRADED)

    # Map level -> action flags.
    if level is VerdictLevel.NORMAL:
        return GovernorVerdict(level, True, False, False, 1.0, 1.0, tuple(reasons))
    if level is VerdictLevel.DEGRADED:
        # Do not auto-kill research (2c/5). Restrict heavy local load, shrink
        # context/parallelism, suggest API offload (API doesn't use host RAM).
        return GovernorVerdict(level, True, False, True, 0.5, 0.5, tuple(reasons))
    # CRITICAL: refuse local load, request a pause via the control plane (2c/6).
    return GovernorVerdict(level, False, True, True, 0.25, 0.0, tuple(reasons))
