"""Durable, health-gated rollout coordination with reversible traffic promotion.

The coordinator is provider-neutral: the deployment, readiness, traffic-routing,
and cleanup adapters are supplied by the running control plane. It deliberately
refuses stateful rollouts because volume ownership/migration is not yet a safe
cross-node operation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import json
import sqlite3
import threading
from typing import Any, Callable, Optional
import uuid


class RolloutError(RuntimeError):
    """A rollout cannot safely advance or be recovered."""


class RolloutConflictError(RolloutError):
    """A workload already has an active rollout."""


class RolloutPhase(str, Enum):
    PREPARING = "PREPARING"
    WAITING_READINESS = "WAITING_READINESS"
    PROMOTING = "PROMOTING"
    STABILIZING = "STABILIZING"
    ROLLING_BACK = "ROLLING_BACK"
    SUCCEEDED = "SUCCEEDED"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"


_TERMINAL = {RolloutPhase.SUCCEEDED, RolloutPhase.ROLLED_BACK, RolloutPhase.FAILED}
_ALLOWED = {
    RolloutPhase.PREPARING: {RolloutPhase.WAITING_READINESS, RolloutPhase.FAILED},
    RolloutPhase.WAITING_READINESS: {RolloutPhase.PROMOTING, RolloutPhase.ROLLING_BACK, RolloutPhase.FAILED},
    RolloutPhase.PROMOTING: {RolloutPhase.STABILIZING, RolloutPhase.ROLLING_BACK, RolloutPhase.FAILED},
    RolloutPhase.STABILIZING: {RolloutPhase.SUCCEEDED, RolloutPhase.ROLLING_BACK, RolloutPhase.FAILED},
    RolloutPhase.ROLLING_BACK: {RolloutPhase.ROLLED_BACK, RolloutPhase.FAILED},
    RolloutPhase.SUCCEEDED: {RolloutPhase.ROLLING_BACK},
}


@dataclass(frozen=True)
class RolloutRecord:
    rollout_id: str
    scope: str
    workload_id: str
    previous_generation: Optional[int]
    previous_node_id: Optional[str]
    previous_instance_id: Optional[str]
    target_generation: int
    target_node_id: str
    target_instance_id: str
    phase: RolloutPhase
    created_at: str
    updated_at: str
    stable_until: Optional[str]
    last_error: Optional[str]
    cleanup_error: Optional[str]
    version: int
    stateful: bool


class RolloutStore:
    """SQLite-backed rollout state and append-only transition history."""

    def __init__(self, path: str = ":memory:", *, timeout_seconds: float = 5.0):
        if not isinstance(path, str) or not path.strip():
            raise ValueError("rollout store path is required")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout = 5000")
        if path != ":memory:":
            self.connection.execute("PRAGMA journal_mode = WAL")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS rollout (
                rollout_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                previous_generation INTEGER,
                previous_node_id TEXT,
                previous_instance_id TEXT,
                target_generation INTEGER NOT NULL,
                target_node_id TEXT NOT NULL,
                target_instance_id TEXT NOT NULL,
                phase TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                stable_until TEXT,
                last_error TEXT,
                cleanup_error TEXT,
                version INTEGER NOT NULL DEFAULT 1,
                stateful INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_rollout_workload
                ON rollout(scope, workload_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS rollout_event (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                rollout_id TEXT NOT NULL,
                phase TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                detail TEXT,
                FOREIGN KEY(rollout_id) REFERENCES rollout(rollout_id)
            );
            CREATE INDEX IF NOT EXISTS idx_rollout_event
                ON rollout_event(rollout_id, event_id);
            """
        )
        columns = {row[1] for row in self.connection.execute("PRAGMA table_info(rollout)")}
        if "previous_instance_id" not in columns:
            self.connection.execute("ALTER TABLE rollout ADD COLUMN previous_instance_id TEXT")
        if "target_instance_id" not in columns:
            self.connection.execute("ALTER TABLE rollout ADD COLUMN target_instance_id TEXT")
        self.connection.execute(
            "UPDATE rollout SET target_instance_id=workload_id WHERE target_instance_id IS NULL OR target_instance_id = ''"
        )
        self.connection.execute(
            "UPDATE rollout SET previous_instance_id=workload_id "
            "WHERE previous_generation IS NOT NULL AND previous_instance_id IS NULL"
        )

    def close(self) -> None:
        with self._lock:
            self.connection.close()

    @staticmethod
    def _record(row: sqlite3.Row) -> RolloutRecord:
        return RolloutRecord(
            rollout_id=row["rollout_id"], scope=row["scope"],
            workload_id=row["workload_id"],
            previous_generation=(
                int(row["previous_generation"])
                if row["previous_generation"] is not None else None
            ),
            previous_node_id=row["previous_node_id"],
            previous_instance_id=row["previous_instance_id"] or (
                row["workload_id"] if row["previous_generation"] is not None else None
            ),
            target_generation=int(row["target_generation"]),
            target_node_id=row["target_node_id"],
            target_instance_id=row["target_instance_id"] or row["workload_id"],
            phase=RolloutPhase(row["phase"]),
            created_at=row["created_at"], updated_at=row["updated_at"],
            stable_until=row["stable_until"], last_error=row["last_error"],
            cleanup_error=row["cleanup_error"], version=int(row["version"]),
            stateful=bool(row["stateful"]),
        )

    def create(
        self, *, scope: str, workload_id: str,
        previous_generation: Optional[int], previous_node_id: Optional[str],
        target_generation: int, target_node_id: str, stateful: bool,
        now: datetime, previous_instance_id: Optional[str] = None,
        target_instance_id: Optional[str] = None,
    ) -> RolloutRecord:
        previous_instance_id = previous_instance_id or (
            workload_id if previous_generation is not None else None
        )
        target_instance_id = target_instance_id or workload_id
        if previous_generation is None and previous_instance_id is not None:
            raise ValueError("previous_instance_id requires a previous generation")
        if previous_instance_id is not None and (
            not isinstance(previous_instance_id, str) or not previous_instance_id.strip()
        ):
            raise ValueError("previous_instance_id must be a non-empty string")
        if not isinstance(target_instance_id, str) or not target_instance_id.strip():
            raise ValueError("target_instance_id must be a non-empty string")
        stamp = now.astimezone(timezone.utc).isoformat()
        rollout_id = str(uuid.uuid4())
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                active = self.connection.execute(
                    "SELECT rollout_id FROM rollout WHERE scope=? AND workload_id=? "
                    "AND phase NOT IN ('SUCCEEDED','ROLLED_BACK','FAILED') LIMIT 1",
                    (scope, workload_id),
                ).fetchone()
                if active is not None:
                    raise RolloutConflictError(
                        f"workload already has active rollout {active['rollout_id']}"
                    )
                self.connection.execute(
                    """
                    INSERT INTO rollout(
                        rollout_id,scope,workload_id,previous_generation,
                        previous_node_id,previous_instance_id,target_generation,
                        target_node_id,target_instance_id,phase,created_at,updated_at,
                        version,stateful
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?)
                    """,
                    (
                        rollout_id, scope, workload_id, previous_generation,
                        previous_node_id, previous_instance_id, target_generation,
                        target_node_id, target_instance_id, RolloutPhase.PREPARING.value,
                        stamp, stamp, int(stateful),
                    ),
                )
                self.connection.execute(
                    "INSERT INTO rollout_event(rollout_id,phase,occurred_at,detail) VALUES(?,?,?,?)",
                    (rollout_id, RolloutPhase.PREPARING.value, stamp, "rollout record created"),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
            row = self.connection.execute(
                "SELECT * FROM rollout WHERE rollout_id=?", (rollout_id,)
            ).fetchone()
            return self._record(row)

    def transition(
        self, rollout_id: str, *, expected_phase: RolloutPhase,
        phase: RolloutPhase, now: datetime, detail: Optional[str] = None,
        stable_until: Optional[datetime] = None,
        last_error: Optional[str] = None,
        cleanup_error: Optional[str] = None,
    ) -> RolloutRecord:
        if phase not in _ALLOWED.get(expected_phase, set()):
            raise RolloutError(
                f"invalid rollout transition {expected_phase.value} -> {phase.value}"
            )
        stamp = now.astimezone(timezone.utc).isoformat()
        stable_stamp = (
            stable_until.astimezone(timezone.utc).isoformat()
            if stable_until is not None else None
        )
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self.connection.execute(
                    """
                    UPDATE rollout SET phase=?, updated_at=?, stable_until=?,
                        last_error=?, cleanup_error=?, version=version+1
                    WHERE rollout_id=? AND phase=?
                    """,
                    (
                        phase.value, stamp, stable_stamp, last_error,
                        cleanup_error, rollout_id, expected_phase.value,
                    ),
                )
                if cursor.rowcount != 1:
                    raise RolloutConflictError("rollout changed concurrently or no longer exists")
                self.connection.execute(
                    "INSERT INTO rollout_event(rollout_id,phase,occurred_at,detail) VALUES(?,?,?,?)",
                    (rollout_id, phase.value, stamp, detail),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
            return self.get(rollout_id)

    def get(self, rollout_id: str) -> RolloutRecord:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM rollout WHERE rollout_id=?", (rollout_id,)
            ).fetchone()
        if row is None:
            raise KeyError(rollout_id)
        return self._record(row)

    def list(self, *, scope: Optional[str] = None, workload_id: Optional[str] = None) -> tuple[RolloutRecord, ...]:
        clauses, values = [], []
        if scope is not None:
            clauses.append("scope=?")
            values.append(scope)
        if workload_id is not None:
            clauses.append("workload_id=?")
            values.append(workload_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._lock:
            rows = self.connection.execute(
                "SELECT * FROM rollout" + where + " ORDER BY created_at DESC, rollout_id",
                values,
            ).fetchall()
        return tuple(self._record(row) for row in rows)

    def events(self, rollout_id: str) -> tuple[dict[str, Any], ...]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT phase,occurred_at,detail FROM rollout_event "
                "WHERE rollout_id=? ORDER BY event_id",
                (rollout_id,),
            ).fetchall()
        return tuple(dict(row) for row in rows)


class RolloutCoordinator:
    """Drive a deployment through readiness, traffic promotion, and safe cleanup.

    Callbacks must be idempotent by rollout_id. The previous generation is not
    stopped until the new target has remained healthy for the stabilization
    window. On any failure, traffic is returned to the previous target before
    the candidate is cleaned up.
    """

    def __init__(
        self, store: RolloutStore, *,
        readiness: Callable[[RolloutRecord], Optional[bool]],
        switch_traffic: Callable[[RolloutRecord, Optional[str], Optional[int]], None],
        restore_previous: Callable[[RolloutRecord], None],
        stop_candidate: Callable[[RolloutRecord], None],
        stop_previous: Callable[[RolloutRecord], None],
        stabilization_seconds: float = 30.0,
        readiness_timeout_seconds: float = 120.0,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        callbacks = (
            readiness, switch_traffic,
            restore_previous, stop_candidate, stop_previous, clock,
        )
        if any(not callable(callback) for callback in callbacks):
            raise ValueError("rollout callbacks and clock must be callable")
        if (
            isinstance(stabilization_seconds, bool)
            or not isinstance(stabilization_seconds, (int, float))
            or stabilization_seconds < 0
        ):
            raise ValueError("stabilization_seconds must be non-negative")
        self.store = store
        self.readiness = readiness
        self.switch_traffic = switch_traffic
        self.restore_previous = restore_previous
        self.stop_candidate = stop_candidate
        self.stop_previous = stop_previous
        if (
            isinstance(readiness_timeout_seconds, bool)
            or not isinstance(readiness_timeout_seconds, (int, float))
            or readiness_timeout_seconds <= 0
        ):
            raise ValueError("readiness_timeout_seconds must be positive")
        self.stabilization_seconds = float(stabilization_seconds)
        self.readiness_timeout_seconds = float(readiness_timeout_seconds)
        self.clock = clock
        self._lock = threading.RLock()

    def start(
        self, *, scope: str, workload_id: str,
        previous_generation: Optional[int], previous_node_id: Optional[str],
        target_generation: int, target_node_id: str,
        deploy: Callable[[], Any], stateful: bool = False,
        previous_instance_id: Optional[str] = None,
        target_instance_id: Optional[str] = None,
    ) -> RolloutRecord:
        now = self.clock()
        if now.tzinfo is None:
            raise ValueError("rollout clock must be timezone-aware")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope is required")
        if not isinstance(workload_id, str) or not workload_id.strip():
            raise ValueError("workload_id is required")
        if not isinstance(target_node_id, str) or not target_node_id.strip():
            raise ValueError("target_node_id is required")
        if (
            not isinstance(target_generation, int) or isinstance(target_generation, bool)
            or target_generation < 1
        ):
            raise ValueError("target_generation must be a positive integer")
        if previous_generation is not None and (
            not isinstance(previous_generation, int)
            or isinstance(previous_generation, bool)
            or previous_generation < 1
            or target_generation <= previous_generation
        ):
            raise ValueError("target generation must be newer than the previous generation")
        if previous_generation is None and previous_node_id is not None:
            raise ValueError("previous_node_id requires a previous generation")
        if previous_generation is not None and previous_node_id == target_node_id:
            raise RolloutError(
                "progressive rollout requires a distinct target node; same-node promotion uses the node-agent health gate"
            )
        if previous_generation is not None and (
            not isinstance(previous_node_id, str) or not previous_node_id.strip()
        ):
            raise ValueError("previous generation requires previous_node_id")
        if not callable(deploy):
            raise ValueError("deploy callback must be callable")
        if stateful:
            raise RolloutError(
                "stateful rollouts are disabled until volume handoff and single-writer fencing are implemented"
            )
        with self._lock:
            record = self.store.create(
                scope=scope, workload_id=workload_id,
                previous_generation=previous_generation,
                previous_node_id=previous_node_id,
                target_generation=target_generation,
                target_node_id=target_node_id,
                stateful=False, now=now,
                previous_instance_id=previous_instance_id,
                target_instance_id=target_instance_id,
            )
            try:
                result = deploy()
                status = getattr(getattr(result, "status", None), "value", None)
                if status not in {"DISPATCHED", "DISPATCH_PENDING"}:
                    raise RolloutError(
                        f"candidate deployment did not enter the durable command path: {status or 'unknown'}"
                    )
                return self.store.transition(
                    record.rollout_id,
                    expected_phase=RolloutPhase.PREPARING,
                    phase=RolloutPhase.WAITING_READINESS,
                    now=self.clock(),
                    detail="candidate deployment accepted by durable command path",
                )
            except Exception as exc:
                cleanup_error = None
                try:
                    self.stop_candidate(record)
                except Exception as cleanup_exc:
                    cleanup_error = str(cleanup_exc)[:1500]
                return self.store.transition(
                    record.rollout_id,
                    expected_phase=RolloutPhase.PREPARING,
                    phase=RolloutPhase.FAILED,
                    now=self.clock(),
                    detail="candidate deployment failed before readiness",
                    last_error=str(exc)[:2000],
                    cleanup_error=cleanup_error,
                )

    def advance(self, rollout_id: str) -> RolloutRecord:
        with self._lock:
            record = self.store.get(rollout_id)
            if record.phase in _TERMINAL:
                return record
            now = self.clock()
            if now.tzinfo is None:
                raise ValueError("rollout clock must be timezone-aware")
            if record.phase == RolloutPhase.WAITING_READINESS:
                try:
                    ready = self.readiness(record)
                except Exception as exc:
                    return self._rollback(record, now, "candidate readiness check failed: " + str(exc)[:1000])
                if ready is None:
                    started_at = datetime.fromisoformat(record.updated_at)
                    if now.astimezone(timezone.utc) - started_at.astimezone(timezone.utc) >= timedelta(seconds=self.readiness_timeout_seconds):
                        return self._rollback(record, now, "candidate readiness timed out")
                    return record
                if ready is not True:
                    return self._rollback(record, now, "candidate failed readiness")
                record = self.store.transition(
                    rollout_id,
                    expected_phase=RolloutPhase.WAITING_READINESS,
                    phase=RolloutPhase.PROMOTING,
                    now=now,
                    detail="candidate passed readiness; traffic promotion started",
                )
            if record.phase == RolloutPhase.PROMOTING:
                try:
                    self.switch_traffic(
                        record, record.target_node_id, record.target_generation
                    )
                except Exception as exc:
                    return self._rollback(
                        record, self.clock(),
                        "traffic promotion failed: " + str(exc)[:1500],
                    )
                now = self.clock()
                return self.store.transition(
                    rollout_id,
                    expected_phase=RolloutPhase.PROMOTING,
                    phase=RolloutPhase.STABILIZING,
                    now=now,
                    stable_until=now + timedelta(seconds=self.stabilization_seconds),
                    detail="traffic switched; previous generation retained during stabilization",
                )
            if record.phase == RolloutPhase.STABILIZING:
                try:
                    ready = self.readiness(record)
                except Exception as exc:
                    return self._rollback(record, now, "candidate stabilization health check failed: " + str(exc)[:1000])
                if record.stable_until is None:
                    raise RolloutError("stabilizing rollout has no stable_until timestamp")
                stable_until = datetime.fromisoformat(record.stable_until)
                if ready is None:
                    if stable_until <= now.astimezone(timezone.utc):
                        return self._rollback(record, now, "candidate health became unavailable during stabilization")
                    return record
                if ready is not True:
                    return self._rollback(record, now, "candidate became unhealthy during stabilization")
                if stable_until > now.astimezone(timezone.utc):
                    return record
                cleanup_error = None
                if record.previous_generation is not None:
                    try:
                        self.stop_previous(record)
                    except Exception as exc:
                        # Traffic is healthy on the new target. Retain the old
                        # generation for manual cleanup rather than risk a
                        # destructive rollback caused only by cleanup failure.
                        cleanup_error = str(exc)[:2000]
                return self.store.transition(
                    rollout_id,
                    expected_phase=RolloutPhase.STABILIZING,
                    phase=RolloutPhase.SUCCEEDED,
                    now=now,
                    detail="stabilization passed; rollout promoted",
                    cleanup_error=cleanup_error,
                )
            return record

    def rollback(self, rollout_id: str) -> RolloutRecord:
        """Roll a rollout back to its recorded previous generation.

        This is the same coordinator state machine and traffic/cleanup callbacks
        used for automatic rollback; it additionally permits an explicit rollback
        of a SUCCEEDED rollout and refuses terminal FAILED or missing predecessors.
        """
        with self._lock:
            record = self.store.get(rollout_id)
            if record.phase == RolloutPhase.ROLLED_BACK:
                return record
            if record.phase == RolloutPhase.FAILED:
                raise RolloutError("failed rollouts cannot be rolled back")
            if record.previous_generation is None:
                raise RolloutError("rollback requires a previous generation")
            if record.phase == RolloutPhase.SUCCEEDED:
                record = self.store.transition(
                    rollout_id,
                    expected_phase=RolloutPhase.SUCCEEDED,
                    phase=RolloutPhase.ROLLING_BACK,
                    now=self.clock(),
                    detail="explicit rollback requested",
                )
            elif record.phase != RolloutPhase.ROLLING_BACK:
                if record.phase not in {
                    RolloutPhase.WAITING_READINESS,
                    RolloutPhase.PROMOTING,
                    RolloutPhase.STABILIZING,
                }:
                    raise RolloutError(
                        f"rollout phase {record.phase.value} cannot be rolled back"
                    )
                record = self.store.transition(
                    rollout_id,
                    expected_phase=record.phase,
                    phase=RolloutPhase.ROLLING_BACK,
                    now=self.clock(),
                    detail="rollback started",
                )
            return self._rollback(record, self.clock(), "explicit rollback")

    def run_once(self) -> tuple[RolloutRecord, ...]:
        results = []
        for record in self.store.list():
            if record.phase not in _TERMINAL:
                results.append(self.advance(record.rollout_id))
        return tuple(results)

    def run_forever(
        self, stop_event: threading.Event, *, interval_seconds: float = 1.0,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)) or interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        while not stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                if on_error is not None:
                    try:
                        on_error(exc)
                    except Exception:
                        pass
            stop_event.wait(float(interval_seconds))

    def _rollback(self, record: RolloutRecord, now: datetime, reason: str) -> RolloutRecord:
        if record.phase != RolloutPhase.ROLLING_BACK:
            record = self.store.transition(
                record.rollout_id,
                expected_phase=record.phase,
                phase=RolloutPhase.ROLLING_BACK,
                now=now,
                detail=reason,
                last_error=reason,
            )
        try:
            self.switch_traffic(
                record, record.previous_node_id, record.previous_generation
            )
            self.restore_previous(record)
            self.stop_candidate(record)
        except Exception as exc:
            return self.store.transition(
                record.rollout_id,
                expected_phase=RolloutPhase.ROLLING_BACK,
                phase=RolloutPhase.FAILED,
                now=self.clock(),
                detail="rollback could not be completed safely",
                last_error=(reason + "; rollback failure: " + str(exc))[:2000],
            )
        return self.store.transition(
            record.rollout_id,
            expected_phase=RolloutPhase.ROLLING_BACK,
            phase=RolloutPhase.ROLLED_BACK,
            now=self.clock(),
            detail="traffic restored and candidate cleaned up",
            last_error=reason,
        )
