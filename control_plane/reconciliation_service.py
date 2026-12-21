"""Leader-elected reconciliation service loop for local AEGIS deployments."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import threading
from typing import Callable, Optional

from .agent_commands import AgentCommandInbox
from .durable_scheduler import (
    ControllerLease, DurableSchedulerStore, FencingError, LeaseBusyError,
)
from .outbox import OutboxDeliveryResult
from .reconciliation_controller import ReconciliationController
from .state_store import SQLiteStateRepository


@dataclass(frozen=True)
class ReconciliationCycleResult:
    scope: str
    controller_id: str
    controller_epoch: int
    deliveries: tuple[OutboxDeliveryResult, ...]


class ReconciliationService:
    """Renew a fenced controller lease and reconcile all persisted scopes.

    This is a callable service loop, not a process supervisor. The caller owns
    lifecycle, signals, and deployment. Multiple instances may share the same
    SQLite scheduler database; only the current lease holder may plan/enqueue.
    """

    def __init__(
        self,
        *,
        controller_id: str,
        repository: SQLiteStateRepository,
        scheduler: DurableSchedulerStore,
        reconciler: ReconciliationController,
        inbox_for_node: Callable[[str], AgentCommandInbox],
        lease_seconds: float = 30,
        worker_id: Optional[str] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if not isinstance(controller_id, str) or not controller_id.strip():
            raise ValueError("controller_id is required")
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        self.controller_id = controller_id
        self.repository = repository
        self.scheduler = scheduler
        self.reconciler = reconciler
        self.inbox_for_node = inbox_for_node
        self.lease_seconds = lease_seconds
        self.worker_id = worker_id or f"reconcile-{controller_id}"
        self.clock = clock
        self._lease: Optional[ControllerLease] = None
        self._lock = threading.Lock()

    def run_once(self) -> tuple[ReconciliationCycleResult, ...]:
        if not self._lock.acquire(blocking=False):
            return ()
        try:
            lease = self._ensure_lease()
            results = []
            for scope in self.repository.list_scopes():
                lease = self._ensure_lease()
                batch = self.reconciler.plan(
                    scope, controller_id=lease.controller_id,
                    controller_epoch=lease.epoch,
                )
                deliveries = self.reconciler.enqueue(
                    batch,
                    inbox_for_node=self.inbox_for_node,
                    current_controller_id=lease.controller_id,
                    current_controller_epoch=lease.epoch,
                    worker_id=f"{self.worker_id}-{scope}",
                    current_controller=self._current_fence,
                )
                results.append(
                    ReconciliationCycleResult(
                        scope, lease.controller_id, lease.epoch, deliveries
                    )
                )
            return tuple(results)
        finally:
            self._lock.release()

    def run_forever(
        self,
        stop_event: threading.Event,
        *,
        interval_seconds: float = 5.0,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        """Run until stop_event is set; errors are surfaced to the callback."""
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        while not stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
            stop_event.wait(interval_seconds)

    def _ensure_lease(self) -> ControllerLease:
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("service clock must be timezone-aware")
        if self._lease is not None:
            try:
                self._lease = self.scheduler.renew_controller(
                    self.controller_id, self._lease.epoch,
                    lease_seconds=self.lease_seconds, now=now,
                )
                return self._lease
            except FencingError:
                self._lease = None
        self._lease = self.scheduler.acquire_controller(
            self.controller_id, lease_seconds=self.lease_seconds, now=now
        )
        return self._lease

    def current_lease(self) -> tuple[str, int, str]:
        """Return the current live controller ID, epoch, and lease expiry."""
        self._current_fence()
        lease = self.scheduler.current_controller_lease()
        if lease is None:
            raise FencingError("controller lease is unavailable")
        return lease.controller_id, lease.epoch, lease.lease_until

    def _current_fence(self) -> tuple[str, int]:
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("service clock must be timezone-aware")
        lease = self.scheduler.current_controller_lease()
        if (
            lease is None
            or lease.controller_id != self.controller_id
            or self._lease is None
            or lease.epoch != self._lease.epoch
            or datetime.fromisoformat(lease.lease_until) <= now.astimezone(timezone.utc)
        ):
            raise FencingError("reconciliation service no longer holds the controller lease")
        return lease.controller_id, lease.epoch
