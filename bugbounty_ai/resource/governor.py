"""ResourceGovernor facade (spec section 48; 2c/all).

Ties a MetricProvider to the deterministic verdict and the load lock. It:
  - samples host (primary) + guest (auxiliary) telemetry,
  - produces a provider-agnostic GovernorVerdict,
  - gates local-model loads through the ownership lock,
  - exposes a `pause_requested` SIGNAL for the control plane to act on.

Deliberate boundaries:
  * It NEVER changes SessionMachine state. It only signals; Phase 1's control
    plane remains the sole owner of state transitions (2c/7). It does not import
    SessionMachine at all.
  * It is NOT the emergency stop. Emergency stop is a separate human/system path
    from Phase 1 and is unaffected by the governor (2c/8).
  * It makes NO scope/authorization/security-policy decision (2c/15) and uses no
    LLM (2c/14).
  * API network/rate/cost governance is intentionally OUT OF SCOPE here; the seam
    is documented for phases 2d/2e (see api_boundary note below). API providers
    consume no host RAM and never take the load lock (2c/17).
"""
from __future__ import annotations

from .load_lock import LoadDecision, LocalModelLoadLock
from .metrics import MetricProvider
from .verdict import GovernorVerdict, VerdictLevel, evaluate


class ResourceGovernor:
    def __init__(
        self,
        metrics: MetricProvider,
        load_lock: LocalModelLoadLock | None = None,
    ) -> None:
        self._metrics = metrics
        self._lock = load_lock or LocalModelLoadLock()

    # --- assessment ---------------------------------------------------------

    def verdict(self) -> GovernorVerdict:
        """Deterministic given the metric provider's snapshots."""
        return evaluate(self._metrics.host(), self._metrics.guest())

    def pause_requested(self) -> bool:
        """Signal for the control plane. The governor does NOT pause itself."""
        return self.verdict().pause_requested

    # --- local model residency (host RAM) -----------------------------------

    def can_load_local(self, owner_id: str, approx_ram_gb: float) -> LoadDecision:
        """Gate a local-model load by (1) current verdict, then (2) ownership.

        CRITICAL refuses outright (2c/6). Otherwise the ownership lock enforces
        single residency (2c/9).
        """
        v = self.verdict()
        return self._lock.acquire(owner_id, approx_ram_gb, allow_load=v.allow_local_load)

    def release_local(self, owner_id: str) -> bool:
        return self._lock.release(owner_id)

    @property
    def local_loaded(self) -> bool:
        return self._lock.is_loaded

    @property
    def local_owner(self) -> str | None:
        return self._lock.current_owner

    # --- api_boundary -------------------------------------------------------
    # API providers are governed on the network/rate/cost axis, NOT host RAM.
    # That governance (budgets, rate limits, backoff) belongs to phases 2d/2e and
    # is intentionally not implemented here. This method is the documented seam;
    # it is not a stub pretending to enforce anything.
    def api_load_is_governed_here(self) -> bool:
        return False
