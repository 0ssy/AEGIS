"""Durable local scheduler coordination for self-hosted AEGIS.

This module provides a transactional SQLite coordination store. It records a
single controller epoch, workload leases, and idempotent dispatch outcomes.
The store is a coordination boundary, not a distributed consensus system or a
remote execution layer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import sqlite3
import threading
from functools import wraps
from typing import Callable, Optional


def _serialized(method):
    """Serialize access to a shared SQLite connection across runtime threads."""
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class FencingError(PermissionError):
    """Raised when a controller does not hold the current epoch lease."""


class LeaseBusyError(RuntimeError):
    """Raised when another live owner holds a workload lease."""


@dataclass(frozen=True)
class ControllerLease:
    controller_id: str
    epoch: int
    lease_until: str


@dataclass(frozen=True)
class WorkloadLease:
    workload_id: str
    node_id: str
    controller_id: str
    epoch: int
    lease_until: str
    attempts: int


@dataclass(frozen=True)
class DurableDispatch:
    workload_id: str
    node_id: str
    accepted: bool
    duplicate: bool
    attempts: int
    error: Optional[str] = None


class DurableSchedulerStore:
    """SQLite-backed scheduler coordination with fail-closed fencing."""

    def __init__(self, path: str = ":memory:", *, failure_injector: Optional[Callable[[str], None]] = None) -> None:
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.failure_injector = failure_injector
        self._initialize()

    @_serialized
    def close(self) -> None:
        self.connection.close()

    def _initialize(self) -> None:
        self.connection.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS controller_lease (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                controller_id TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK (epoch > 0),
                lease_until TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workload_lease (
                workload_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                controller_id TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK (epoch > 0),
                lease_until TEXT NOT NULL,
                attempts INTEGER NOT NULL CHECK (attempts >= 0),
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS dispatch_record (
                workload_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                controller_id TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK (epoch > 0),
                status TEXT NOT NULL CHECK (status IN ('accepted', 'rejected')),
                attempts INTEGER NOT NULL CHECK (attempts >= 0),
                error TEXT,
                updated_at TEXT NOT NULL
            );
            """
        )

    def _inject(self, point: str) -> None:
        if self.failure_injector is not None:
            self.failure_injector(point)

    @staticmethod
    def _now(value: Optional[datetime] = None) -> datetime:
        current = value or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        return current.astimezone(timezone.utc)

    @staticmethod
    def _stamp(value: datetime) -> str:
        return value.isoformat()

    def _begin(self) -> None:
        self.connection.execute("BEGIN IMMEDIATE")

    def _require_fence(self, controller_id: str, epoch: int, now: datetime) -> sqlite3.Row:
        row = self.connection.execute(
            "SELECT * FROM controller_lease WHERE singleton = 1"
        ).fetchone()
        if row is None or row["controller_id"] != controller_id or int(row["epoch"]) != epoch:
            raise FencingError("controller does not hold the current epoch")
        if datetime.fromisoformat(row["lease_until"]) <= now:
            raise FencingError("controller lease has expired")
        return row

    @_serialized
    def current_controller_lease(self) -> Optional[ControllerLease]:
        """Return the current persisted controller lease, if one exists."""
        row = self.connection.execute(
            "SELECT * FROM controller_lease WHERE singleton = 1"
        ).fetchone()
        if row is None:
            return None
        return ControllerLease(
            controller_id=row["controller_id"],
            epoch=int(row["epoch"]),
            lease_until=row["lease_until"],
        )

    @_serialized
    def acquire_controller(self, controller_id: str, *, lease_seconds: float = 30, now: Optional[datetime] = None) -> ControllerLease:
        if not controller_id.strip() or lease_seconds <= 0:
            raise ValueError("controller_id and positive lease_seconds are required")
        current = self._now(now)
        until = current + timedelta(seconds=lease_seconds)
        self._begin()
        try:
            row = self.connection.execute("SELECT * FROM controller_lease WHERE singleton = 1").fetchone()
            if row is None:
                epoch = 1
            elif row["controller_id"] == controller_id and datetime.fromisoformat(row["lease_until"]) > current:
                epoch = int(row["epoch"])
            elif datetime.fromisoformat(row["lease_until"]) <= current:
                epoch = int(row["epoch"]) + 1
            else:
                raise LeaseBusyError("another controller currently owns the lease")
            self.connection.execute(
                "INSERT INTO controller_lease(singleton, controller_id, epoch, lease_until) VALUES(1, ?, ?, ?) "
                "ON CONFLICT(singleton) DO UPDATE SET controller_id=excluded.controller_id, epoch=excluded.epoch, lease_until=excluded.lease_until",
                (controller_id, epoch, self._stamp(until)),
            )
            self._inject("before_controller_commit")
            self.connection.execute("COMMIT")
            return ControllerLease(controller_id, epoch, self._stamp(until))
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    @_serialized
    def renew_controller(self, controller_id: str, epoch: int, *, lease_seconds: float = 30, now: Optional[datetime] = None) -> ControllerLease:
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        current = self._now(now)
        until = current + timedelta(seconds=lease_seconds)
        self._begin()
        try:
            self._require_fence(controller_id, epoch, current)
            self.connection.execute("UPDATE controller_lease SET lease_until = ? WHERE singleton = 1", (self._stamp(until),))
            self._inject("before_controller_commit")
            self.connection.execute("COMMIT")
            return ControllerLease(controller_id, epoch, self._stamp(until))
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    @_serialized
    def acquire_workload(self, workload_id: str, node_id: str, controller_id: str, epoch: int, *, lease_seconds: float = 30, now: Optional[datetime] = None) -> WorkloadLease:
        if not workload_id.strip() or not node_id.strip() or lease_seconds <= 0:
            raise ValueError("workload_id, node_id, and positive lease_seconds are required")
        current = self._now(now)
        until = current + timedelta(seconds=lease_seconds)
        self._begin()
        try:
            self._require_fence(controller_id, epoch, current)
            existing = self.connection.execute("SELECT * FROM workload_lease WHERE workload_id = ?", (workload_id,)).fetchone()
            if existing is not None and datetime.fromisoformat(existing["lease_until"]) > current:
                same_owner = (existing["controller_id"], int(existing["epoch"])) == (controller_id, epoch)
                if not same_owner or existing["node_id"] != node_id:
                    raise LeaseBusyError("workload lease is held by another live owner or node")
            attempts = int(existing["attempts"]) + 1 if existing is not None else 1
            self.connection.execute(
                "INSERT INTO workload_lease(workload_id,node_id,controller_id,epoch,lease_until,attempts,updated_at) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(workload_id) DO UPDATE SET node_id=excluded.node_id, controller_id=excluded.controller_id, epoch=excluded.epoch, lease_until=excluded.lease_until, attempts=excluded.attempts, updated_at=excluded.updated_at",
                (workload_id, node_id, controller_id, epoch, self._stamp(until), attempts, self._stamp(current)),
            )
            self._inject("before_workload_commit")
            self.connection.execute("COMMIT")
            return WorkloadLease(workload_id, node_id, controller_id, epoch, self._stamp(until), attempts)
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    @_serialized
    def record_dispatch(self, workload_id: str, node_id: str, controller_id: str, epoch: int, *, accepted: bool, error: Optional[str] = None, now: Optional[datetime] = None) -> DurableDispatch:
        current = self._now(now)
        self._begin()
        try:
            self._require_fence(controller_id, epoch, current)
            existing = self.connection.execute("SELECT * FROM dispatch_record WHERE workload_id = ?", (workload_id,)).fetchone()
            if existing is not None and existing["status"] == "accepted":
                if existing["node_id"] != node_id:
                    raise FencingError("accepted dispatch is already committed to a different node")
                self.connection.execute("COMMIT")
                return DurableDispatch(workload_id, existing["node_id"], True, True, int(existing["attempts"]), existing["error"])
            lease = self.connection.execute("SELECT * FROM workload_lease WHERE workload_id = ?", (workload_id,)).fetchone()
            if lease is None:
                raise FencingError("dispatch requires an active workload lease")
            if (lease["node_id"], lease["controller_id"], int(lease["epoch"])) != (node_id, controller_id, epoch):
                raise FencingError("dispatch target does not match the active workload lease")
            if datetime.fromisoformat(lease["lease_until"]) <= current:
                raise FencingError("workload lease has expired")
            attempts = int(lease["attempts"])
            status = "accepted" if accepted else "rejected"
            self.connection.execute(
                "INSERT INTO dispatch_record(workload_id,node_id,controller_id,epoch,status,attempts,error,updated_at) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(workload_id) DO UPDATE SET node_id=excluded.node_id, controller_id=excluded.controller_id, epoch=excluded.epoch, status=excluded.status, attempts=excluded.attempts, error=excluded.error, updated_at=excluded.updated_at",
                (workload_id, node_id, controller_id, epoch, status, attempts, error, self._stamp(current)),
            )
            self._inject("before_dispatch_commit")
            self.connection.execute("COMMIT")
            return DurableDispatch(workload_id, node_id, accepted, False, attempts, error)
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    @_serialized
    def recover_expired_workloads(self, *, now: Optional[datetime] = None) -> tuple[str, ...]:
        current = self._now(now)
        rows = self.connection.execute("SELECT workload_id FROM workload_lease WHERE lease_until <= ? ORDER BY workload_id", (self._stamp(current),)).fetchall()
        return tuple(row["workload_id"] for row in rows)

    @_serialized
    def controller(self) -> Optional[ControllerLease]:
        row = self.connection.execute("SELECT * FROM controller_lease WHERE singleton = 1").fetchone()
        if row is None:
            return None
        return ControllerLease(row["controller_id"], int(row["epoch"]), row["lease_until"])

    @_serialized
    def workload(self, workload_id: str) -> Optional[WorkloadLease]:
        row = self.connection.execute("SELECT * FROM workload_lease WHERE workload_id = ?", (workload_id,)).fetchone()
        if row is None:
            return None
        return WorkloadLease(row["workload_id"], row["node_id"], row["controller_id"], int(row["epoch"]), row["lease_until"], int(row["attempts"]))
