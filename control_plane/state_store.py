"""Transactional SQLite persistence for desired and observed resource state."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import sqlite3
import threading
from typing import Any, Mapping, Optional

from .agent_commands import (
    AcknowledgementStatus, AgentCommand, AgentCommandAcknowledgement, AgentOperation,
    COMMAND_SCHEMA_VERSION,
)
from .contracts import CONTRACT_VERSION, Ownership, ResourceRef
from .reconciler import reconcile
from .state import ActualState, DesiredState, Drift, ResourceState


@dataclass(frozen=True)
class OutboxLease:
    command: AgentCommand
    worker_id: str
    lease_until: str
    attempts: int


class OutboxLeaseError(RuntimeError):
    """A worker no longer owns the command outbox lease."""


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
            CREATE TABLE IF NOT EXISTS aegis_command_outbox (
                command_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                desired_revision INTEGER NOT NULL,
                actual_revision INTEGER NOT NULL,
                target_node_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                command_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0,
                lease_owner TEXT,
                lease_until TEXT,
                available_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                delivered_at TEXT,
                last_error TEXT,
                UNIQUE(target_node_id, idempotency_key)
            );
            CREATE INDEX IF NOT EXISTS idx_aegis_outbox_ready
                ON aegis_command_outbox(status, available_at, lease_until);
            CREATE TABLE IF NOT EXISTS agent_acknowledgement (
                command_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                workload_generation INTEGER NOT NULL,
                controller_epoch INTEGER NOT NULL,
                status TEXT NOT NULL,
                acknowledged_at TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                detail TEXT,
                fingerprint TEXT NOT NULL,
                received_at TEXT NOT NULL,
                FOREIGN KEY(command_id) REFERENCES aegis_command_outbox(command_id)
            );
            CREATE INDEX IF NOT EXISTS idx_agent_ack_node_time
                ON agent_acknowledgement(node_id, acknowledged_at);
            CREATE TABLE IF NOT EXISTS node_heartbeat (
                node_id TEXT PRIMARY KEY,
                sequence INTEGER NOT NULL,
                sent_at TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                health_json TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                received_at TEXT NOT NULL
            );
            """
        )

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def list_scopes(self) -> tuple[str, ...]:
        """Return scopes with persisted desired or actual state."""
        with self._lock:
            rows = self._db.execute(
                "SELECT scope FROM aegis_state_scope ORDER BY scope"
            ).fetchall()
            return tuple(row["scope"] for row in rows)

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

    def merge_actual_for_node(
        self,
        scope: str,
        node_id: str,
        resources: tuple[ResourceState, ...],
        *,
        observed_at: str,
        max_retries: int = 3,
    ) -> int:
        """Replace one node's actual resources while preserving every other node."""
        self._validate_scope(scope)
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("node_id is required")
        if not isinstance(max_retries, int) or isinstance(max_retries, bool) or max_retries < 1:
            raise ValueError("max_retries must be a positive integer")
        if not isinstance(resources, tuple):
            raise ValueError("resources must be a tuple")
        for item in resources:
            if item.resource.metadata.get("node_id") != node_id:
                raise ValueError("reported actual resource must identify its reporting node")
            if item.resource.resource_type != "workload" or item.resource.ownership not in {
                Ownership.AEGIS, Ownership.ADOPTED
            }:
                raise ValueError("node actual-state merge accepts only AEGIS-managed or adopted workloads")
        for attempt in range(max_retries):
            snapshot = self.load_snapshot(scope)
            preserved = tuple(
                item for item in snapshot.actual.resources
                if item.resource.metadata.get("node_id") != node_id
            )
            combined = preserved + resources
            try:
                return self.record_actual(
                    ActualState(combined, scope=scope, observed_at=observed_at),
                    expected_revision=snapshot.revision.actual_revision,
                )
            except StateRevisionConflict:
                if attempt + 1 >= max_retries:
                    raise
        raise StateRevisionConflict("actual-state merge retries exhausted")

    def record_node_heartbeat(
        self,
        node_id: str,
        *,
        sequence: int,
        sent_at: str,
        capabilities: tuple[str, ...] = (),
        health: Optional[Mapping[str, Any]] = None,
        now: Optional[datetime] = None,
    ) -> bool:
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("node_id is required")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ValueError("heartbeat sequence must be a positive integer")
        sent = self._timestamp(sent_at, "sent_at")
        if not isinstance(capabilities, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in capabilities
        ):
            raise ValueError("capabilities must be a tuple of non-empty strings")
        health_value = dict(health or {})
        encoded_capabilities = json.dumps(capabilities, separators=(",", ":"))
        encoded_health = json.dumps(health_value, sort_keys=True, separators=(",", ":"))
        fingerprint = hashlib.sha256(
            json.dumps({
                "node_id": node_id, "sequence": sequence, "sent_at": sent,
                "capabilities": encoded_capabilities, "health": encoded_health,
            }, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        received = self._aware_now(now).isoformat()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                existing = self._db.execute(
                    "SELECT sequence,fingerprint FROM node_heartbeat WHERE node_id=?",
                    (node_id,),
                ).fetchone()
                if existing is not None:
                    previous_sequence = int(existing["sequence"])
                    previous_sent_at = self._timestamp(
                        self._db.execute(
                            "SELECT sent_at FROM node_heartbeat WHERE node_id=?", (node_id,)
                        ).fetchone()["sent_at"], "sent_at"
                    )
                    if sequence < previous_sequence:
                        raise ValueError("stale heartbeat sequence")
                    if sent < previous_sent_at and sequence > previous_sequence:
                        raise ValueError("heartbeat timestamp did not advance with sequence")
                    if sequence == previous_sequence:
                        if existing["fingerprint"] != fingerprint:
                            raise ValueError("heartbeat sequence reused with different content")
                        self._db.execute("COMMIT")
                        return False
                self._db.execute(
                    """
                    INSERT INTO node_heartbeat(
                        node_id,sequence,sent_at,capabilities_json,health_json,
                        fingerprint,received_at
                    ) VALUES(?,?,?,?,?,?,?)
                    ON CONFLICT(node_id) DO UPDATE SET
                        sequence=excluded.sequence,sent_at=excluded.sent_at,
                        capabilities_json=excluded.capabilities_json,
                        health_json=excluded.health_json,
                        fingerprint=excluded.fingerprint,received_at=excluded.received_at
                    """,
                    (
                        node_id, sequence, sent, encoded_capabilities,
                        encoded_health, fingerprint, received,
                    ),
                )
                self._db.execute("COMMIT")
                return True
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def node_heartbeats(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM node_heartbeat ORDER BY node_id"
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["capabilities"] = json.loads(item.pop("capabilities_json"))
                item["health"] = json.loads(item.pop("health_json"))
                result.append(item)
            return tuple(result)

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

    def enqueue_commands(
        self,
        scope: str,
        *,
        expected_desired_revision: int,
        expected_actual_revision: int,
        commands: tuple[AgentCommand, ...],
        now: Optional[datetime] = None,
    ) -> tuple[str, ...]:
        """Atomically stage commands only if the source state revisions still match."""
        self._validate_scope(scope)
        current_time = self._aware_now(now)
        if not isinstance(commands, tuple):
            raise ValueError("commands must be a tuple")
        created = current_time.isoformat()
        command_ids = []
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._ensure_scope(scope)
                revision = self._revision(scope)
                if (
                    revision.desired_revision != expected_desired_revision
                    or revision.actual_revision != expected_actual_revision
                ):
                    raise StateRevisionConflict("state revisions changed before outbox staging")
                for command in commands:
                    if not isinstance(command, AgentCommand):
                        raise ValueError("outbox entries must be AgentCommand instances")
                    body = self._command_body(command)
                    fingerprint = self._command_fingerprint(command)
                    existing = self._db.execute(
                        "SELECT command_id,fingerprint FROM aegis_command_outbox "
                        "WHERE command_id = ? OR (target_node_id = ? AND idempotency_key = ?)",
                        (command.command_id, command.target_node_id, command.idempotency_key),
                    ).fetchone()
                    if existing is not None:
                        if existing["fingerprint"] != fingerprint:
                            raise ValueError("outbox idempotency identity conflicts with existing command")
                        command_ids.append(existing["command_id"])
                        continue
                    self._db.execute(
                        """
                        INSERT INTO aegis_command_outbox(
                            command_id,scope,desired_revision,actual_revision,target_node_id,
                            idempotency_key,fingerprint,command_json,status,attempts,
                            available_at,created_at
                        ) VALUES(?,?,?,?,?,?,?,?, 'PENDING',0,?,?)
                        """,
                        (
                            command.command_id, scope, expected_desired_revision,
                            expected_actual_revision, command.target_node_id,
                            command.idempotency_key, fingerprint, body, created, created,
                        ),
                    )
                    command_ids.append(command.command_id)
                self._db.execute("COMMIT")
                return tuple(command_ids)
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def claim_outbox(
        self,
        worker_id: str,
        *,
        limit: int = 32,
        lease_seconds: int = 30,
        command_ids: Optional[tuple[str, ...]] = None,
        now: Optional[datetime] = None,
    ) -> tuple[OutboxLease, ...]:
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id is required")
        if limit < 1 or lease_seconds < 1:
            raise ValueError("limit and lease_seconds must be positive")
        current = self._aware_now(now)
        lease_until = (current + timedelta(seconds=lease_seconds)).isoformat()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                sql = """
                    SELECT command_id FROM aegis_command_outbox
                    WHERE ((status = 'PENDING' AND available_at <= ?)
                       OR (status = 'CLAIMED' AND lease_until <= ?))
                """
                params: list[Any] = [current.isoformat(), current.isoformat()]
                if command_ids is not None:
                    if not command_ids:
                        self._db.execute("COMMIT")
                        return ()
                    placeholders = ",".join("?" for _ in command_ids)
                    sql += f" AND command_id IN ({placeholders})"
                    params.extend(command_ids)
                sql += " ORDER BY created_at, command_id LIMIT ?"
                params.append(limit)
                rows = self._db.execute(sql, tuple(params)).fetchall()
                leases = []
                for row in rows:
                    self._db.execute(
                        """
                        UPDATE aegis_command_outbox
                        SET status='CLAIMED', lease_owner=?, lease_until=?, attempts=attempts+1
                        WHERE command_id=?
                        """,
                        (worker_id, lease_until, row["command_id"]),
                    )
                    item = self._db.execute(
                        "SELECT command_json,attempts FROM aegis_command_outbox WHERE command_id=?",
                        (row["command_id"],),
                    ).fetchone()
                    leases.append(
                        OutboxLease(
                            command=self._command_from_json(item["command_json"]),
                            worker_id=worker_id,
                            lease_until=lease_until,
                            attempts=int(item["attempts"]),
                        )
                    )
                self._db.execute("COMMIT")
                return tuple(leases)
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def acknowledge_outbox(
        self, command_id: str, worker_id: str, *, now: Optional[datetime] = None
    ) -> None:
        current = self._aware_now(now).isoformat()
        with self._lock:
            cursor = self._db.execute(
                """
                UPDATE aegis_command_outbox
                SET status='DELIVERED', delivered_at=?, lease_owner=NULL, lease_until=NULL, last_error=NULL
                WHERE command_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until > ?
                """,
                (current, command_id, worker_id, current),
            )
            if cursor.rowcount != 1:
                raise OutboxLeaseError("worker does not hold a live outbox lease")

    def release_outbox(
        self,
        command_id: str,
        worker_id: str,
        error: str,
        *,
        max_attempts: int = 8,
        now: Optional[datetime] = None,
    ) -> str:
        current = self._aware_now(now)
        with self._lock:
            row = self._db.execute(
                "SELECT attempts FROM aegis_command_outbox WHERE command_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until > ?",
                (command_id, worker_id, current.isoformat()),
            ).fetchone()
            if row is None:
                raise OutboxLeaseError("worker does not own this outbox command")
            attempts = int(row["attempts"])
            if attempts >= max_attempts:
                status, available = "DEAD_LETTER", current.isoformat()
            else:
                status = "PENDING"
                delay = min(2 ** max(attempts - 1, 0), 300)
                available = (current + timedelta(seconds=delay)).isoformat()
            self._db.execute(
                """
                UPDATE aegis_command_outbox
                SET status=?, available_at=?, lease_owner=NULL, lease_until=NULL, last_error=?
                WHERE command_id=? AND lease_owner=?
                """,
                (status, available, str(error)[:2000], command_id, worker_id),
            )
            return status

    def dead_letter_outbox(
        self, command_id: str, worker_id: str, error: str,
        *, now: Optional[datetime] = None,
    ) -> None:
        current = self._aware_now(now).isoformat()
        with self._lock:
            cursor = self._db.execute(
                """
                UPDATE aegis_command_outbox
                SET status='DEAD_LETTER', lease_owner=NULL, lease_until=NULL, last_error=?
                WHERE command_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until > ?
                """,
                (str(error)[:2000], command_id, worker_id, current),
            )
            if cursor.rowcount != 1:
                raise OutboxLeaseError("worker does not own this outbox command")

    def outbox_records(self, scope: Optional[str] = None) -> tuple[dict[str, Any], ...]:
        with self._lock:
            if scope is None:
                rows = self._db.execute(
                    "SELECT * FROM aegis_command_outbox ORDER BY created_at,command_id"
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM aegis_command_outbox WHERE scope=? ORDER BY created_at,command_id",
                    (scope,),
                ).fetchall()
            return tuple(dict(row) for row in rows)

    def record_agent_acknowledgement(
        self,
        acknowledgement: AgentCommandAcknowledgement,
        *,
        now: Optional[datetime] = None,
    ) -> bool:
        """Persist execution evidence only when it matches a staged command."""
        if acknowledgement.schema_version != COMMAND_SCHEMA_VERSION:
            raise ValueError("unsupported acknowledgement contract version")
        if acknowledgement.status == AcknowledgementStatus.ACCEPTED:
            raise ValueError("only terminal execution acknowledgements are persisted")
        if not isinstance(acknowledgement.status, AcknowledgementStatus):
            raise ValueError("acknowledgement status is not allow-listed")
        if (
            not acknowledgement.command_id.strip()
            or not acknowledgement.node_id.strip()
            or not acknowledgement.workload_id.strip()
            or not isinstance(acknowledgement.workload_generation, int)
            or isinstance(acknowledgement.workload_generation, bool)
            or acknowledgement.workload_generation < 1
            or not isinstance(acknowledgement.controller_epoch, int)
            or isinstance(acknowledgement.controller_epoch, bool)
            or acknowledgement.controller_epoch < 1
        ):
            raise ValueError("acknowledgement identity fields are invalid")
        acknowledged_at = self._timestamp(
            acknowledgement.acknowledged_at, "acknowledged_at"
        )
        received_at = self._aware_now(now).isoformat()
        body = {
            "command_id": acknowledgement.command_id,
            "node_id": acknowledgement.node_id,
            "workload_id": acknowledgement.workload_id,
            "workload_generation": acknowledgement.workload_generation,
            "controller_epoch": acknowledgement.controller_epoch,
            "status": acknowledgement.status.value,
            "acknowledged_at": acknowledged_at,
            "correlation_id": acknowledgement.correlation_id,
            "detail": acknowledgement.detail,
        }
        fingerprint = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                command_row = self._db.execute(
                    "SELECT command_json FROM aegis_command_outbox WHERE command_id=?",
                    (acknowledgement.command_id,),
                ).fetchone()
                if command_row is None:
                    raise KeyError("acknowledgement references an unknown outbox command")
                command = self._command_from_json(command_row["command_json"])
                expected = (
                    command.target_node_id, command.workload_id,
                    command.workload_generation, command.controller_epoch,
                    command.correlation_id,
                )
                received = (
                    acknowledgement.node_id, acknowledgement.workload_id,
                    acknowledgement.workload_generation, acknowledgement.controller_epoch,
                    acknowledgement.correlation_id,
                )
                if expected != received:
                    raise PermissionError("acknowledgement does not match staged command identity")
                existing = self._db.execute(
                    "SELECT fingerprint FROM agent_acknowledgement WHERE command_id=?",
                    (acknowledgement.command_id,),
                ).fetchone()
                if existing is not None:
                    if existing["fingerprint"] != fingerprint:
                        raise ValueError("command already has a conflicting terminal acknowledgement")
                    self._db.execute("COMMIT")
                    return False
                self._db.execute(
                    """
                    INSERT INTO agent_acknowledgement(
                        command_id,node_id,workload_id,workload_generation,
                        controller_epoch,status,acknowledged_at,correlation_id,
                        detail,fingerprint,received_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        acknowledgement.command_id, acknowledgement.node_id,
                        acknowledgement.workload_id, acknowledgement.workload_generation,
                        acknowledgement.controller_epoch, acknowledgement.status.value,
                        acknowledged_at, acknowledgement.correlation_id,
                        acknowledgement.detail, fingerprint, received_at,
                    ),
                )
                self._db.execute("COMMIT")
                return True
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def agent_acknowledgements(
        self, scope: Optional[str] = None
    ) -> tuple[dict[str, Any], ...]:
        with self._lock:
            if scope is None:
                rows = self._db.execute(
                    """
                    SELECT a.*,o.scope FROM agent_acknowledgement a
                    JOIN aegis_command_outbox o USING(command_id)
                    ORDER BY a.received_at,a.command_id
                    """
                ).fetchall()
            else:
                rows = self._db.execute(
                    """
                    SELECT a.*,o.scope FROM agent_acknowledgement a
                    JOIN aegis_command_outbox o USING(command_id)
                    WHERE o.scope=? ORDER BY a.received_at,a.command_id
                    """,
                    (scope,),
                ).fetchall()
            return tuple(dict(row) for row in rows)

    @staticmethod
    def _aware_now(value: Optional[datetime]) -> datetime:
        current = value or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return current.astimezone(timezone.utc)

    @staticmethod
    def _command_body(command: AgentCommand) -> str:
        return json.dumps(
            {
                "target_node_id": command.target_node_id,
                "workload_id": command.workload_id,
                "workload_generation": command.workload_generation,
                "operation": command.operation.value,
                "controller_id": command.controller_id,
                "controller_epoch": command.controller_epoch,
                "idempotency_key": command.idempotency_key,
                "correlation_id": command.correlation_id,
                "issued_at": command.issued_at,
                "deadline": command.deadline,
                "payload": dict(command.payload),
                "command_id": command.command_id,
                "schema_version": command.schema_version,
            },
            sort_keys=True, separators=(",", ":"),
        )

    @staticmethod
    def _command_fingerprint(command: AgentCommand) -> str:
        body = {
            "target_node_id": command.target_node_id,
            "workload_id": command.workload_id,
            "workload_generation": command.workload_generation,
            "operation": command.operation.value,
            "controller_id": command.controller_id,
            "controller_epoch": command.controller_epoch,
            "idempotency_key": command.idempotency_key,
            "payload": dict(command.payload),
            "command_id": command.command_id,
            "schema_version": command.schema_version,
        }
        return hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    @staticmethod
    def _command_from_json(value: str) -> AgentCommand:
        body = json.loads(value)
        return AgentCommand(
            target_node_id=body["target_node_id"],
            workload_id=body["workload_id"],
            workload_generation=int(body["workload_generation"]),
            operation=AgentOperation(body["operation"]),
            controller_id=body["controller_id"],
            controller_epoch=int(body["controller_epoch"]),
            idempotency_key=body["idempotency_key"],
            correlation_id=body["correlation_id"],
            issued_at=body["issued_at"],
            deadline=body["deadline"],
            payload=body["payload"],
            command_id=body["command_id"],
            schema_version=body["schema_version"],
        )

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
