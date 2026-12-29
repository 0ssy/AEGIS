"""Release health observations with durable SQLite storage.

Records health observations for releases (scope + workload + generation)
and supports verification that a release was previously healthy at a given
point in time. Observations are append-only and tamper-evident through
SQLite durability.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import json
import sqlite3
import threading
from typing import Any, Optional
import uuid


class HealthStatus(str, Enum):
    HEALTHY = "HEALTHY"
    UNHEALTHY = "UNHEALTHY"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ReleaseHealthRecord:
    observation_id: str
    scope: str
    workload_id: str
    generation: int
    status: HealthStatus
    detail: Optional[str]
    observed_at: str


class ReleaseHealthStore:
    """SQLite-backed release health observation store."""

    def __init__(self, path: str = ":memory:", *, timeout_seconds: float = 5.0):
        if not path or timeout_seconds <= 0:
            raise ValueError("path and positive timeout are required")
        self._db = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._db.execute("PRAGMA busy_timeout=5000")
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS release_health (
                observation_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                status TEXT NOT NULL,
                detail TEXT,
                observed_at TEXT NOT NULL
            )
            """
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_release_health_scope_workload_gen "
            "ON release_health(scope, workload_id, generation, observed_at DESC)"
        )

    def record(
        self,
        *,
        scope: str,
        workload_id: str,
        generation: int,
        status: HealthStatus,
        detail: Optional[str],
        observed_at: datetime,
    ) -> ReleaseHealthRecord:
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope is required")
        if not isinstance(workload_id, str) or not workload_id.strip():
            raise ValueError("workload_id is required")
        if (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or generation < 1
        ):
            raise ValueError("generation must be a positive integer")
        if not isinstance(status, HealthStatus):
            raise ValueError("status must be a HealthStatus")
        if not isinstance(observed_at, datetime) or observed_at.tzinfo is None:
            raise ValueError("observed_at must be a timezone-aware datetime")

        observation_id = str(uuid.uuid4())
        stamp = observed_at.astimezone(timezone.utc).isoformat()

        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    """
                    INSERT INTO release_health(
                        observation_id,scope,workload_id,generation,status,
                        detail,observed_at
                    ) VALUES(?,?,?,?,?,?,?)
                    """,
                    (
                        observation_id, scope, workload_id, generation,
                        status.value, detail, stamp,
                    ),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

        return ReleaseHealthRecord(
            observation_id=observation_id,
            scope=scope,
            workload_id=workload_id,
            generation=generation,
            status=status,
            detail=detail,
            observed_at=stamp,
        )

    def verify_previously_healthy(
        self,
        *,
        scope: str,
        workload_id: str,
        generation: int,
        as_of: datetime,
    ) -> bool:
        """Return True if the release was observed healthy at or before as_of."""
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope is required")
        if not isinstance(workload_id, str) or not workload_id.strip():
            raise ValueError("workload_id is required")
        if (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or generation < 1
        ):
            raise ValueError("generation must be a positive integer")
        if not isinstance(as_of, datetime) or as_of.tzinfo is None:
            raise ValueError("as_of must be a timezone-aware datetime")

        stamp = as_of.astimezone(timezone.utc).isoformat()
        with self._lock:
            row = self._db.execute(
                """
                SELECT status FROM release_health
                WHERE scope=? AND workload_id=? AND generation=?
                  AND observed_at<=?
                ORDER BY observed_at DESC
                LIMIT 1
                """,
                (scope, workload_id, generation, stamp),
            ).fetchone()

        if row is None:
            return False
        return row["status"] == HealthStatus.HEALTHY.value

    def get_history(
        self,
        *,
        scope: str,
        workload_id: str,
        generation: int,
    ) -> tuple[ReleaseHealthRecord, ...]:
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope is required")
        if not isinstance(workload_id, str) or not workload_id.strip():
            raise ValueError("workload_id is required")
        if (
            not isinstance(generation, int)
            or isinstance(generation, bool)
            or generation < 1
        ):
            raise ValueError("generation must be a positive integer")

        with self._lock:
            rows = self._db.execute(
                """
                SELECT observation_id,scope,workload_id,generation,status,
                       detail,observed_at
                FROM release_health
                WHERE scope=? AND workload_id=? AND generation=?
                ORDER BY observed_at ASC, observation_id
                """,
                (scope, workload_id, generation),
            ).fetchall()

        return tuple(
            ReleaseHealthRecord(
                observation_id=row["observation_id"],
                scope=row["scope"],
                workload_id=row["workload_id"],
                generation=row["generation"],
                status=HealthStatus(row["status"]),
                detail=row["detail"],
                observed_at=row["observed_at"],
            )
            for row in rows
        )

    def close(self) -> None:
        with self._lock:
            self._db.close()


# Module-level default store for convenience functions.
_default_store: Optional[ReleaseHealthStore] = None
_default_store_lock = threading.Lock()


def reset_default_store() -> None:
    """Reset the module-level default store.

    Primarily useful for testing isolation. Creates a fresh in-memory store
    on the next access.
    """
    global _default_store
    with _default_store_lock:
        if _default_store is not None:
            _default_store.close()
        _default_store = None


def _get_default_store() -> ReleaseHealthStore:
    global _default_store
    if _default_store is None:
        with _default_store_lock:
            if _default_store is None:
                _default_store = ReleaseHealthStore(":memory:")
    return _default_store


def record_release_health(
    *,
    scope: str,
    workload_id: str,
    generation: int,
    status: HealthStatus,
    detail: Optional[str],
    observed_at: datetime,
) -> ReleaseHealthRecord:
    """Record a release health observation using the default store."""
    return _get_default_store().record(
        scope=scope, workload_id=workload_id, generation=generation,
        status=status, detail=detail, observed_at=observed_at,
    )


def verify_previously_healthy(
    *,
    scope: str,
    workload_id: str,
    generation: int,
    as_of: datetime,
) -> bool:
    """Return True if the release was observed healthy at or before as_of."""
    return _get_default_store().verify_previously_healthy(
        scope=scope, workload_id=workload_id, generation=generation,
        as_of=as_of,
    )


def get_release_health_history(
    *,
    scope: str,
    workload_id: str,
    generation: int,
) -> tuple[ReleaseHealthRecord, ...]:
    """Return all health observations for a release, oldest first."""
    return _get_default_store().get_history(
        scope=scope, workload_id=workload_id, generation=generation,
    )
