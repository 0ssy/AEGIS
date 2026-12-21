"""Transactional SQLite persistence for desired and observed resource state."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import sqlite3
import threading
from typing import Any, Mapping, Optional

from .contracts import CONTRACT_VERSION, Ownership, ResourceRef
from .reconciler import reconcile
from .state import ActualState, DesiredState, Drift, ResourceState


class StateRevisionConflict(RuntimeError):
    """Optimistic concurrency check failed for a scope."""


@dataclass(frozen=True)
class StateRevision:
    scope: str
    desired_revision: int
    actual_revision: int
    desired_observed_at: Optional[str]
    actual_observed_at: Optional[str]


@dataclass(frozen=True)
class PersistedStateSnapshot:
    desired: DesiredState
    actual: ActualState
    revision: StateRevision


class SQLiteStateRepository:
    """Persist complete desired/actual snapshots with atomic scope revisions.

    replace_desired() and record_actual() replace one complete scope snapshot.
    expected_revision provides optimistic concurrency control. An unchanged
    snapshot is idempotent and does not increment its revision.
    """

    def __init__(self, path: str = ":memory:", *, timeout_seconds: float = 5.0):
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            str(path), timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        if str(path) != ":memory:":
            self._db.execute("PRAGMA journal_mode = WAL")
            self._db.execute("PRAGMA synchronous = FULL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS aegis_state_scope (
                scope TEXT PRIMARY KEY,
                desired_revision INTEGER NOT NULL DEFAULT 0,
                actual_revision INTEGER NOT NULL DEFAULT 0,
                desired_observed_at TEXT,
                actual_observed_at TEXT
            );
            CREATE TABLE IF NOT EXISTS aegis_resource_state (
                scope TEXT NOT NULL,
                provider TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                ownership TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                desired_spec_json TEXT,
                actual_spec_json TEXT,
                PRIMARY KEY(scope, provider, resource_type, resource_id),
                FOREIGN KEY(scope) REFERENCES aegis_state_scope(scope) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_aegis_state_desired
                ON aegis_resource_state(scope, desired_spec_json);
            CREATE INDEX IF NOT EXISTS idx_aegis_state_actual
                ON aegis_resource_state(scope, actual_spec_json);
            """
        )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def revisions(self, scope: str) -> StateRevision:
        self._validate_scope(scope)
        with self._lock:
            self._ensure_scope(scope)
            return self._revision(scope)

    def replace_desired(
        self, state: DesiredState, *, expected_revision: Optional[int] = None
    ) -> int:
        if state.contract_version != CONTRACT_VERSION:
            raise ValueError("unsupported desired-state contract version")
        self._validate_envelope(state.scope, state.resources)
        encoded = self._encode_resources(state.resources)
        observed_at = self._timestamp(state.observed_at, "observed_at")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._ensure_scope(state.scope)
                current = self._revision(state.scope)
                if expected_revision is not None and current.desired_revision != expected_revision:
                    raise StateRevisionConflict(
                        f"desired revision changed: expected {expected_revision}, found {current.desired_revision}"
                    )
                existing = self._read_encoded(state.scope, "desired_spec_json")
                if existing == encoded:
                    self._db.execute("COMMIT")
                    return current.desired_revision
                self._db.execute(
                    "UPDATE aegis_resource_state SET desired_spec_json = NULL WHERE scope = ?",
                    (state.scope,),
                )
                self._db.execute(
                    "DELETE FROM aegis_resource_state WHERE scope = ? AND desired_spec_json IS NULL AND actual_spec_json IS NULL",
                    (state.scope,),
                )
                for identity, item in encoded.items():
                    provider, resource_type, resource_id = identity
                    self._upsert_resource(state.scope, provider, resource_type, resource_id, item, "desired")
                revision = current.desired_revision + 1
                self._db.execute(
                    "UPDATE aegis_state_scope SET desired_revision = ?, desired_observed_at = ? WHERE scope = ?",
                    (revision, observed_at, state.scope),
                )
                self._db.execute("COMMIT")
                return revision
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def record_actual(
        self, state: ActualState, *, expected_revision: Optional[int] = None
    ) -> int:
        if state.contract_version != CONTRACT_VERSION:
            raise ValueError("unsupported actual-state contract version")
        self._validate_envelope(state.scope, state.resources)
        encoded = self._encode_resources(state.resources)
        observed_at = self._timestamp(state.observed_at, "observed_at")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._ensure_scope(state.scope)
                current = self._revision(state.scope)
                if expected_revision is not None and current.actual_revision != expected_revision:
                    raise StateRevisionConflict(
                        f"actual revision changed: expected {expected_revision}, found {current.actual_revision}"
                    )
                existing = self._read_encoded(state.scope, "actual_spec_json")
                if existing == encoded:
                    self._db.execute("COMMIT")
                    return current.actual_revision
                self._db.execute(
                    "UPDATE aegis_resource_state SET actual_spec_json = NULL WHERE scope = ?",
                    (state.scope,),
                )
                self._db.execute(
                    "DELETE FROM aegis_resource_state WHERE scope = ? AND desired_spec_json IS NULL AND actual_spec_json IS NULL",
                    (state.scope,),
                )
                for identity, item in encoded.items():
                    provider, resource_type, resource_id = identity
                    self._upsert_resource(state.scope, provider, resource_type, resource_id, item, "actual")
                revision = current.actual_revision + 1
                self._db.execute(
                    "UPDATE aegis_state_scope SET actual_revision = ?, actual_observed_at = ? WHERE scope = ?",
                    (revision, observed_at, state.scope),
                )
                self._db.execute("COMMIT")
                return revision
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def load_snapshot(self, scope: str) -> PersistedStateSnapshot:
        self._validate_scope(scope)
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._ensure_scope(scope)
                revision = self._revision(scope)
                desired = DesiredState(
                    resources=self._load_resources(scope, "desired_spec_json"),
                    scope=scope,
                    contract_version=CONTRACT_VERSION,
                    observed_at=revision.desired_observed_at or datetime.now(timezone.utc).isoformat(),
                )
                actual = ActualState(
                    resources=self._load_resources(scope, "actual_spec_json"),
                    scope=scope,
                    contract_version=CONTRACT_VERSION,
                    observed_at=revision.actual_observed_at or datetime.now(timezone.utc).isoformat(),
                )
                self._db.execute("COMMIT")
                return PersistedStateSnapshot(desired, actual, revision)
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def reconcile(self, scope: str) -> tuple[Drift, ...]:
        snapshot = self.load_snapshot(scope)
        return reconcile(snapshot.desired, snapshot.actual)

    def _ensure_scope(self, scope: str) -> None:
        self._db.execute(
            "INSERT OR IGNORE INTO aegis_state_scope(scope) VALUES(?)", (scope,)
        )

    def _revision(self, scope: str) -> StateRevision:
        row = self._db.execute(
            "SELECT * FROM aegis_state_scope WHERE scope = ?", (scope,)
        ).fetchone()
        return StateRevision(
            scope=scope,
            desired_revision=int(row["desired_revision"]),
            actual_revision=int(row["actual_revision"]),
            desired_observed_at=row["desired_observed_at"],
            actual_observed_at=row["actual_observed_at"],
        )

    def _read_encoded(self, scope: str, column: str) -> dict[tuple[str, str, str], dict[str, Any]]:
        if column not in {"desired_spec_json", "actual_spec_json"}:
            raise ValueError("invalid state column")
        rows = self._db.execute(
            f"SELECT provider,resource_type,resource_id,ownership,metadata_json,{column} AS spec_json "
            "FROM aegis_resource_state WHERE scope = ? AND " + column + " IS NOT NULL",
            (scope,),
        ).fetchall()
        return {
            (row["provider"], row["resource_type"], row["resource_id"]): {
                "ownership": row["ownership"],
                "metadata": json.loads(row["metadata_json"]),
                "spec": json.loads(row["spec_json"]),
            }
            for row in rows
        }

    def _upsert_resource(
        self, scope: str, provider: str, resource_type: str,
        resource_id: str, item: Mapping[str, Any], kind: str
    ) -> None:
        metadata_json = json.dumps(item["metadata"], sort_keys=True, separators=(",", ":"))
        spec_json = json.dumps(item["spec"], sort_keys=True, separators=(",", ":"))
        ownership = item["ownership"]
        self._db.execute(
            """
            INSERT INTO aegis_resource_state(
                scope,provider,resource_type,resource_id,ownership,metadata_json,
                desired_spec_json,actual_spec_json
            ) VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(scope,provider,resource_type,resource_id) DO UPDATE SET
                ownership=excluded.ownership, metadata_json=excluded.metadata_json
            """,
            (scope, provider, resource_type, resource_id, ownership, metadata_json,
             spec_json if kind == "desired" else None,
             spec_json if kind == "actual" else None),
        )
        column = "desired_spec_json" if kind == "desired" else "actual_spec_json"
        self._db.execute(
            f"UPDATE aegis_resource_state SET {column} = ? WHERE scope=? AND provider=? AND resource_type=? AND resource_id=?",
            (spec_json, scope, provider, resource_type, resource_id),
        )

    def _load_resources(self, scope: str, column: str) -> tuple[ResourceState, ...]:
        rows = self._db.execute(
            f"SELECT * FROM aegis_resource_state WHERE scope=? AND {column} IS NOT NULL "
            "ORDER BY provider,resource_type,resource_id",
            (scope,),
        ).fetchall()
        return tuple(
            ResourceState(
                resource=ResourceRef(
                    resource_id=row["resource_id"],
                    resource_type=row["resource_type"],
                    provider=row["provider"],
                    ownership=Ownership(row["ownership"]),
                    metadata=json.loads(row["metadata_json"]),
                ),
                spec=json.loads(row[column]),
            )
            for row in rows
        )

    @classmethod
    def _encode_resources(cls, resources: tuple[ResourceState, ...]) -> dict[tuple[str, str, str], dict[str, Any]]:
        encoded = {}
        for item in resources:
            identity = cls._identity(item.resource)
            if identity in encoded:
                raise ValueError(f"duplicate resource identity: {identity}")
            encoded[identity] = {
                "ownership": item.resource.ownership.value,
                "metadata": dict(item.resource.metadata),
                "spec": dict(item.spec),
            }
        return encoded

    @staticmethod
    def _identity(resource: ResourceRef) -> tuple[str, str, str]:
        values = (resource.provider, resource.resource_type, resource.resource_id)
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError("resource provider, type, and ID must be non-empty strings")
        return values

    @classmethod
    def _validate_envelope(cls, scope: str, resources: tuple[ResourceState, ...]) -> None:
        cls._validate_scope(scope)
        if not isinstance(resources, tuple):
            raise ValueError("resources must be a tuple")
        for item in resources:
            if not isinstance(item, ResourceState):
                raise ValueError("state resources must be ResourceState instances")
            if not isinstance(item.resource, ResourceRef):
                raise ValueError("resource must be a ResourceRef")
            cls._identity(item.resource)
            if not isinstance(item.resource.ownership, Ownership):
                raise ValueError("resource ownership must be an Ownership value")
            if not isinstance(item.resource.metadata, Mapping):
                raise ValueError("resource metadata must be an object")
            if not isinstance(item.spec, Mapping):
                raise ValueError("resource spec must be an object")
            json.dumps(dict(item.spec), sort_keys=True)
            json.dumps(dict(item.resource.metadata), sort_keys=True)

    @staticmethod
    def _validate_scope(scope: str) -> None:
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope must be a non-empty string")

    @staticmethod
    def _timestamp(value: str, field_name: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field_name} must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"{field_name} must include a timezone")
        return parsed.astimezone(timezone.utc).isoformat()
