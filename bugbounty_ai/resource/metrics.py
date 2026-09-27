"""Metric primitives and the MetricProvider interface (spec section 48; 2c/1,2,12).

A metric is never a bare number: it is a MetricValue that is either OK with a
value, or UNKNOWN. UNKNOWN is a first-class outcome -- when a signal needs
privileged access we cannot get (e.g. some macOS thermal data without sudo), we
record UNKNOWN and let the evaluator be conservative, rather than inventing a
number (2c/2).

Host and guest snapshots are kept as SEPARATE types so host and guest resources
can never be accidentally conflated (2c/12). The governor's verdict is driven by
the HOST snapshot; the guest snapshot is an auxiliary signal only.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from enum import Enum


class MetricStatus(str, Enum):
    OK = "OK"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class MetricValue:
    status: MetricStatus
    value: float | None = None

    @classmethod
    def ok(cls, value: float) -> "MetricValue":
        return cls(MetricStatus.OK, float(value))

    @classmethod
    def unknown(cls) -> "MetricValue":
        return cls(MetricStatus.UNKNOWN, None)

    @property
    def is_known(self) -> bool:
        return self.status is MetricStatus.OK


@dataclass(frozen=True)
class HostSnapshot:
    """Mac host signals. All fractions are 0..1 where noted."""
    memory_pressure: MetricValue = field(default_factory=MetricValue.unknown)   # 0..1, higher = worse
    free_memory_gb: MetricValue = field(default_factory=MetricValue.unknown)
    total_memory_gb: MetricValue = field(default_factory=MetricValue.unknown)
    swap_used_gb: MetricValue = field(default_factory=MetricValue.unknown)
    cpu_load_ratio: MetricValue = field(default_factory=MetricValue.unknown)    # load/cores
    thermal_pressure: MetricValue = field(default_factory=MetricValue.unknown)  # 0..1, higher = worse
    on_battery: MetricValue = field(default_factory=MetricValue.unknown)        # 0 or 1
    # RAM the host reserves for the VMware VM allocation (fixed reservation, not
    # the guest's internal usage). Host-side accounting only.
    vm_reserved_gb: MetricValue = field(default_factory=MetricValue.unknown)


@dataclass(frozen=True)
class GuestSnapshot:
    """VMware/Kali guest signals -- auxiliary only, never overrides host."""
    reachable: MetricValue = field(default_factory=MetricValue.unknown)         # 0 or 1
    free_memory_gb: MetricValue = field(default_factory=MetricValue.unknown)
    swap_used_gb: MetricValue = field(default_factory=MetricValue.unknown)
    disk_free_gb: MetricValue = field(default_factory=MetricValue.unknown)


class MetricProvider(abc.ABC):
    """Abstraction over telemetry sources so tests use deterministic fakes and
    the real macOS/VMware adapters live behind the same interface."""

    @abc.abstractmethod
    def host(self) -> HostSnapshot:
        ...

    @abc.abstractmethod
    def guest(self) -> GuestSnapshot:
        ...


class FakeMetricProvider(MetricProvider):
    """Deterministic telemetry for tests. No real system access."""

    def __init__(self, host: HostSnapshot, guest: GuestSnapshot | None = None) -> None:
        self._host = host
        self._guest = guest or GuestSnapshot()

    def host(self) -> HostSnapshot:
        return self._host

    def guest(self) -> GuestSnapshot:
        return self._guest
