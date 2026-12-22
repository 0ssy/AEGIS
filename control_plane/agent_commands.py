"""Versioned, durable command acceptance for AEGIS node agents.

This module defines a narrow control-plane-to-agent contract and a durable
acceptance inbox. It deliberately does not execute workloads, invoke shells,
or interpret arbitrary command strings. Execution is a separate capability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
import hashlib
import json
import re
import sqlite3
import threading
from functools import wraps
from typing import Any, Mapping, Optional
import uuid


def _serialized(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


COMMAND_SCHEMA_VERSION = "1.0"


class AgentOperation(str, Enum):
    START_WORKLOAD = "START_WORKLOAD"
    STOP_WORKLOAD = "STOP_WORKLOAD"
    RESTART_WORKLOAD = "RESTART_WORKLOAD"
    INSPECT_WORKLOAD = "INSPECT_WORKLOAD"
    MANAGE_STORAGE = "MANAGE_STORAGE"


class AcknowledgementStatus(str, Enum):
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class AgentCommand:
    """Declarative instruction addressed to exactly one registered node."""

    target_node_id: str
    workload_id: str
    workload_generation: int
    operation: AgentOperation
    controller_id: str
    controller_epoch: int
    idempotency_key: str
    correlation_id: str
    issued_at: str
    deadline: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    command_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = COMMAND_SCHEMA_VERSION


@dataclass(frozen=True)
class AgentCommandAcknowledgement:
    """Agent evidence for command acceptance or a later execution outcome."""

    command_id: str
    node_id: str
    workload_id: str
    workload_generation: int
    controller_epoch: int
    status: AcknowledgementStatus
    acknowledged_at: str
    correlation_id: str
    detail: Optional[str] = None
    schema_version: str = COMMAND_SCHEMA_VERSION


@dataclass(frozen=True)
class CommandAcceptance:
    command_id: str
    accepted: bool
    duplicate: bool
    accepted_at: str
    acknowledgement: AgentCommandAcknowledgement


class CommandInboxFullError(RuntimeError):
    """Raised when the bounded inbox is full; commands are never silently lost."""


class IdempotencyConflictError(ValueError):
    """Raised when an existing idempotency identity is reused for new content."""


class AgentCommandInbox:
    """SQLite-backed, bounded inbox that validates before durable acceptance.

    The caller must supply the current controller identity and epoch from its
    trusted control-plane lease store. The inbox does not establish leadership
    itself. A successful result means *accepted for later processing*, not
    executed or successfully deployed.
    """

    def __init__(
        self,
        path: str = ":memory:",
        *,
        local_node_id: str,
        max_pending: int = 10000,
        max_clock_skew_seconds: int = 30,
        timeout_seconds: float = 5.0,
    ) -> None:
        if not local_node_id.strip():
            raise ValueError("local_node_id is required")
        if max_pending < 1 or max_clock_skew_seconds < 0 or timeout_seconds <= 0:
            raise ValueError("invalid inbox limits")
        self.local_node_id = local_node_id
        self._lock = threading.RLock()
        self.max_pending = max_pending
        self.max_clock_skew_seconds = max_clock_skew_seconds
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
            CREATE TABLE IF NOT EXISTS agent_command (
                command_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                workload_generation INTEGER NOT NULL,
                controller_id TEXT NOT NULL,
                controller_epoch INTEGER NOT NULL,
                operation TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                schema_version TEXT NOT NULL DEFAULT '1.0',
                issued_at TEXT NOT NULL DEFAULT '',
                deadline TEXT NOT NULL DEFAULT '',
                accepted_at TEXT NOT NULL,
                correlation_id TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'ACCEPTED',
                acknowledged_at TEXT,
                ack_detail TEXT,
                claimed_by TEXT,
                claim_until TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                reported_at TEXT,
                ack_delivery_attempts INTEGER NOT NULL DEFAULT 0,
                ack_next_attempt_at TEXT,
                ack_last_error TEXT,
                UNIQUE(node_id, idempotency_key)
            );
            CREATE INDEX IF NOT EXISTS idx_agent_command_node
                ON agent_command(node_id, accepted_at);
            CREATE TABLE IF NOT EXISTS agent_workload_generation (
                scope TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                generation INTEGER NOT NULL CHECK(generation > 0),
                updated_at TEXT NOT NULL,
                PRIMARY KEY(scope, workload_id)
            );
            """
        )
        # Additive migration keeps inbox files created by an earlier 1.0
        # development build readable without discarding accepted commands.
        columns = {
            row["name"] for row in self.connection.execute(
                "PRAGMA table_info(agent_command)"
            ).fetchall()
        }
        for name, declaration in (
            ("schema_version", "TEXT NOT NULL DEFAULT '1.0'"),
            ("issued_at", "TEXT NOT NULL DEFAULT ''"),
            ("deadline", "TEXT NOT NULL DEFAULT ''"),
            ("correlation_id", "TEXT NOT NULL DEFAULT ''"),
            ("status", "TEXT NOT NULL DEFAULT 'ACCEPTED'"),
            ("acknowledged_at", "TEXT"),
            ("ack_detail", "TEXT"),
            ("claimed_by", "TEXT"),
            ("claim_until", "TEXT"),
            ("attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("reported_at", "TEXT"),
            ("ack_delivery_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("ack_next_attempt_at", "TEXT"),
            ("ack_last_error", "TEXT"),
        ):
            if name not in columns:
                self.connection.execute(
                    f"ALTER TABLE agent_command ADD COLUMN {name} {declaration}"
                )

    @_serialized
    def close(self) -> None:
        self.connection.close()

    @_serialized
    def accept(
        self,
        command: AgentCommand,
        *,
        current_controller_id: str,
        current_controller_epoch: int,
        now: Optional[datetime] = None,
    ) -> CommandAcceptance:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        self._validate(command, current)
        if command.target_node_id != self.local_node_id:
            raise PermissionError("command is addressed to a different node")
        if (
            command.controller_id != current_controller_id
            or command.controller_epoch != current_controller_epoch
        ):
            raise PermissionError("command controller fence is stale or invalid")

        fingerprint = self._fingerprint(command)
        accepted_at = current.isoformat()
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            by_id = self.connection.execute(
                "SELECT * FROM agent_command WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            by_key = self.connection.execute(
                "SELECT * FROM agent_command WHERE node_id = ? AND idempotency_key = ?",
                (command.target_node_id, command.idempotency_key),
            ).fetchone()
            existing = by_id or by_key
            if existing is not None:
                if existing["fingerprint"] != fingerprint:
                    raise IdempotencyConflictError(
                        "command identity was already used for different content"
                    )
                self._record_workload_generation(command, reject_stale=False)
                self.connection.execute("COMMIT")
                return self._result(
                    command, existing["accepted_at"], duplicate=True,
                    status=(
                        AcknowledgementStatus.ACCEPTED
                        if existing["status"] == "PROCESSING"
                        else AcknowledgementStatus(existing["status"])
                    ),
                    acknowledged_at=existing["acknowledged_at"] or existing["accepted_at"],
                    detail=(
                        "command is already claimed for execution"
                        if existing["status"] == "PROCESSING"
                        else existing["ack_detail"]
                    ),
                    correlation_id=existing["correlation_id"],
                )

            deadline = self._timestamp(command.deadline, "deadline")
            issued = self._timestamp(command.issued_at, "issued_at")
            if deadline <= current:
                raise ValueError("command deadline has expired")
            if deadline <= issued:
                raise ValueError("command deadline must follow issued_at")

            pending = self.connection.execute(
                "SELECT COUNT(*) FROM agent_command WHERE node_id = ? AND status IN ('ACCEPTED','PROCESSING')",
                (self.local_node_id,),
            ).fetchone()[0]
            if int(pending) >= self.max_pending:
                raise CommandInboxFullError("agent command inbox is full")

            self._record_workload_generation(command, reject_stale=True)
            self.connection.execute(
                """
                INSERT INTO agent_command(
                    command_id,node_id,idempotency_key,fingerprint,workload_id,
                    workload_generation,controller_id,controller_epoch,operation,
                    payload_json,schema_version,issued_at,deadline,accepted_at,correlation_id
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    command.command_id, command.target_node_id,
                    command.idempotency_key, fingerprint, command.workload_id,
                    command.workload_generation, command.controller_id,
                    command.controller_epoch, command.operation.value,
                    json.dumps(dict(command.payload), sort_keys=True, separators=(",", ":")),
                    command.schema_version, command.issued_at, command.deadline,
                    accepted_at, command.correlation_id,
                ),
            )
            self.connection.execute("COMMIT")
            return self._result(command, accepted_at, duplicate=False)
        except Exception:
            self.connection.execute("ROLLBACK")
            raise


    @_serialized
    def desired_generation_for_scope(self, workload_id: str, scope: str) -> Optional[int]:
        """Return the highest durably accepted generation for one scoped workload."""
        if not isinstance(workload_id, str) or not workload_id.strip():
            raise ValueError("workload_id is required")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("scope is required")
        row = self.connection.execute(
            "SELECT generation FROM agent_workload_generation WHERE scope=? AND workload_id=?",
            (scope, workload_id),
        ).fetchone()
        return int(row["generation"]) if row is not None else None

    def _record_workload_generation(
        self, command: AgentCommand, *, reject_stale: bool,
    ) -> None:
        if command.operation == AgentOperation.MANAGE_STORAGE:
            return
        scope = command.payload.get("scope", "default")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("command scope must be a non-empty string")
        row = self.connection.execute(
            "SELECT generation FROM agent_workload_generation WHERE scope=? AND workload_id=?",
            (scope, command.workload_id),
        ).fetchone()
        if row is not None and command.workload_generation < int(row["generation"]):
            if reject_stale:
                raise PermissionError("command workload generation is stale")
            return
        self.connection.execute(
            """INSERT INTO agent_workload_generation(scope,workload_id,generation,updated_at)
               VALUES(?,?,?,?) ON CONFLICT(scope,workload_id) DO UPDATE SET
               generation=MAX(agent_workload_generation.generation,excluded.generation),
               updated_at=excluded.updated_at""",
            (scope, command.workload_id, command.workload_generation,
             datetime.now(timezone.utc).isoformat()),
        )

    @_serialized
    def get(self, command_id: str) -> Optional[dict[str, Any]]:
        row = self.connection.execute(
            "SELECT * FROM agent_command WHERE command_id = ?", (command_id,)
        ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["payload"] = json.loads(result.pop("payload_json"))
        return result

    @_serialized
    def acknowledge(
        self,
        acknowledgement: AgentCommandAcknowledgement,
        *,
        worker_id: Optional[str] = None,
    ) -> bool:
        """Persist a terminal outcome, requiring the live claim owner when claimed."""
        if acknowledgement.schema_version != COMMAND_SCHEMA_VERSION:
            raise ValueError("unsupported acknowledgement schema version")
        if acknowledgement.status == AcknowledgementStatus.ACCEPTED:
            raise ValueError("acceptance is recorded by accept(), not acknowledge()")
        if not isinstance(acknowledgement.status, AcknowledgementStatus):
            raise ValueError("acknowledgement status is not allow-listed")
        if acknowledgement.node_id != self.local_node_id:
            raise PermissionError("acknowledgement is addressed to a different node")
        if not acknowledgement.command_id.strip():
            raise ValueError("command_id is required")
        stamp = self._timestamp(acknowledgement.acknowledged_at, "acknowledged_at")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute(
                "SELECT * FROM agent_command WHERE command_id = ?",
                (acknowledgement.command_id,),
            ).fetchone()
            if row is None:
                raise KeyError("acknowledgement references an unknown command")
            expected = (
                row["node_id"], row["workload_id"], int(row["workload_generation"]),
                int(row["controller_epoch"]), row["correlation_id"],
            )
            received = (
                acknowledgement.node_id, acknowledgement.workload_id,
                acknowledgement.workload_generation, acknowledgement.controller_epoch,
                acknowledgement.correlation_id,
            )
            if expected != received:
                raise PermissionError("acknowledgement identity does not match the accepted command")
            if row["status"] in {
                AcknowledgementStatus.SUCCEEDED.value,
                AcknowledgementStatus.FAILED.value,
                AcknowledgementStatus.REJECTED.value,
            }:
                same = (
                    row["status"] == acknowledgement.status.value
                    and row["acknowledged_at"] == stamp.isoformat()
                    and row["ack_detail"] == acknowledgement.detail
                )
                if same:
                    self.connection.execute("COMMIT")
                    return False
                raise ValueError("command already has a different terminal acknowledgement")
            if worker_id is None:
                if row["status"] != "ACCEPTED":
                    raise PermissionError("a live processing claim is required for this acknowledgement")
            else:
                if (
                    row["status"] != "PROCESSING"
                    or row["claimed_by"] != worker_id
                    or row["claim_until"] is None
                    or row["claim_until"] <= stamp.isoformat()
                ):
                    raise PermissionError("worker does not hold a live command claim")
            self.connection.execute(
                """
                UPDATE agent_command
                SET status=?, acknowledged_at=?, ack_detail=?,
                    claimed_by=NULL, claim_until=NULL
                WHERE command_id=?
                """,
                (acknowledgement.status.value, stamp.isoformat(),
                 acknowledgement.detail, acknowledgement.command_id),
            )
            self.connection.execute("COMMIT")
            return True
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    @_serialized
    def claim_pending(
        self,
        worker_id: str,
        *,
        limit: int = 32,
        lease_seconds: int = 300,
        now: Optional[datetime] = None,
    ) -> tuple[dict[str, Any], ...]:
        """Atomically claim accepted or expired in-flight commands for one worker."""
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id is required")
        if limit < 1 or lease_seconds < 1:
            raise ValueError("limit and lease_seconds must be positive")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        current = current.astimezone(timezone.utc)
        current_text = current.isoformat()
        lease_until = (current + timedelta(seconds=lease_seconds)).isoformat()
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            rows = self.connection.execute(
                """
                SELECT command_id FROM agent_command
                WHERE node_id = ? AND (
                    status = 'ACCEPTED'
                    OR (status = 'PROCESSING' AND claim_until <= ?)
                )
                ORDER BY accepted_at, command_id LIMIT ?
                """,
                (self.local_node_id, current_text, limit),
            ).fetchall()
            claimed = []
            for row in rows:
                self.connection.execute(
                    """
                    UPDATE agent_command
                    SET status='PROCESSING', claimed_by=?, claim_until=?, attempts=attempts+1
                    WHERE command_id=?
                    """,
                    (worker_id, lease_until, row["command_id"]),
                )
                item = self.get(row["command_id"])
                if item is not None:
                    item["claimed_by"] = worker_id
                    item["claim_until"] = lease_until
                    claimed.append(item)
            self.connection.execute("COMMIT")
            return tuple(claimed)
        except Exception:
            self.connection.execute("ROLLBACK")
            raise

    @_serialized
    def unreported_acknowledgements(
        self, *, limit: int = 32, now: Optional[datetime] = None
    ) -> tuple[AgentCommandAcknowledgement, ...]:
        if limit < 1:
            raise ValueError("limit must be positive")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        current_text = current.astimezone(timezone.utc).isoformat()
        rows = self.connection.execute(
            """
            SELECT * FROM agent_command
            WHERE node_id = ?
              AND status IN ('SUCCEEDED','FAILED','REJECTED')
              AND reported_at IS NULL
              AND (ack_next_attempt_at IS NULL OR ack_next_attempt_at <= ?)
            ORDER BY acknowledged_at, command_id LIMIT ?
            """,
            (self.local_node_id, current_text, limit),
        ).fetchall()
        return tuple(
            AgentCommandAcknowledgement(
                command_id=row["command_id"],
                node_id=row["node_id"],
                workload_id=row["workload_id"],
                workload_generation=int(row["workload_generation"]),
                controller_epoch=int(row["controller_epoch"]),
                status=AcknowledgementStatus(row["status"]),
                acknowledged_at=row["acknowledged_at"],
                correlation_id=row["correlation_id"],
                detail=row["ack_detail"],
                schema_version=COMMAND_SCHEMA_VERSION,
            )
            for row in rows
        )

    @_serialized
    def mark_acknowledgement_reported(
        self, command_id: str, *, now: Optional[datetime] = None
    ) -> None:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        cursor = self.connection.execute(
            """
            UPDATE agent_command
            SET reported_at=?, ack_last_error=NULL, ack_next_attempt_at=NULL
            WHERE command_id=? AND node_id=?
              AND status IN ('SUCCEEDED','FAILED','REJECTED')
            """,
            (current.astimezone(timezone.utc).isoformat(), command_id, self.local_node_id),
        )
        if cursor.rowcount != 1:
            raise KeyError("terminal acknowledgement not found")

    @_serialized
    def record_acknowledgement_delivery_failure(
        self, command_id: str, error: str, *, now: Optional[datetime] = None
    ) -> int:
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        row = self.connection.execute(
            """
            SELECT ack_delivery_attempts FROM agent_command
            WHERE command_id=? AND node_id=? AND reported_at IS NULL
              AND status IN ('SUCCEEDED','FAILED','REJECTED')
            """,
            (command_id, self.local_node_id),
        ).fetchone()
        if row is None:
            existing = self.connection.execute(
                "SELECT ack_delivery_attempts,reported_at FROM agent_command "
                "WHERE command_id=? AND node_id=? AND status IN ('SUCCEEDED','FAILED','REJECTED')",
                (command_id, self.local_node_id),
            ).fetchone()
            if existing is not None and existing["reported_at"] is not None:
                return int(existing["ack_delivery_attempts"])
            raise KeyError("unreported terminal acknowledgement not found")
        attempts = int(row["ack_delivery_attempts"]) + 1
        delay = min(2 ** max(attempts - 1, 0), 300)
        next_attempt = (
            current.astimezone(timezone.utc) + timedelta(seconds=delay)
        ).isoformat()
        self.connection.execute(
            """
            UPDATE agent_command
            SET ack_delivery_attempts=?, ack_next_attempt_at=?, ack_last_error=?
            WHERE command_id=? AND node_id=?
            """,
            (attempts, next_attempt, str(error)[:2000], command_id, self.local_node_id),
        )
        return attempts

    @_serialized
    def pending(self) -> tuple[dict[str, Any], ...]:
        rows = self.connection.execute(
            "SELECT command_id FROM agent_command WHERE node_id = ? AND status IN ('ACCEPTED','PROCESSING') ORDER BY accepted_at, command_id",
            (self.local_node_id,),
        ).fetchall()
        return tuple(item for row in rows if (item := self.get(row["command_id"])) is not None)

    def _result(
        self, command: AgentCommand, accepted_at: str, *, duplicate: bool,
        status: AcknowledgementStatus = AcknowledgementStatus.ACCEPTED,
        acknowledged_at: Optional[str] = None,
        detail: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> CommandAcceptance:
        acknowledgement = AgentCommandAcknowledgement(
            command_id=command.command_id,
            node_id=self.local_node_id,
            workload_id=command.workload_id,
            workload_generation=command.workload_generation,
            controller_epoch=command.controller_epoch,
            status=status,
            acknowledged_at=acknowledged_at or accepted_at,
            correlation_id=correlation_id or command.correlation_id,
            detail=detail or (
                "durably accepted; execution has not started"
                if status == AcknowledgementStatus.ACCEPTED else None
            ),
        )
        return CommandAcceptance(
            command_id=command.command_id,
            accepted=True,
            duplicate=duplicate,
            accepted_at=accepted_at,
            acknowledgement=acknowledgement,
        )

    def _validate(self, command: AgentCommand, now: datetime) -> None:
        if command.schema_version != COMMAND_SCHEMA_VERSION:
            raise ValueError("unsupported agent command schema version")
        required = (
            "command_id", "target_node_id", "workload_id", "controller_id",
            "idempotency_key", "correlation_id",
        )
        for name in required:
            value = getattr(command, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(command.operation, AgentOperation):
            raise ValueError("operation is not allow-listed")
        if (
            not isinstance(command.workload_generation, int)
            or isinstance(command.workload_generation, bool)
            or command.workload_generation < 1
            or not isinstance(command.controller_epoch, int)
            or isinstance(command.controller_epoch, bool)
            or command.controller_epoch < 1
        ):
            raise ValueError("workload_generation and controller_epoch must be positive integers")
        issued = self._timestamp(command.issued_at, "issued_at")
        deadline = self._timestamp(command.deadline, "deadline")
        if issued > now + timedelta(seconds=self.max_clock_skew_seconds):
            raise ValueError("command issue time is too far in the future")
        if not isinstance(command.payload, Mapping):
            raise ValueError("command payload must be an object")
        self._validate_payload(command.operation, command.payload)

    @staticmethod
    def _timestamp(value: str, field_name: str) -> datetime:
        try:
            parsed = datetime.fromisoformat(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field_name} must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"{field_name} must include a timezone")
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _validate_payload(operation: AgentOperation, payload: Mapping[str, Any]) -> None:
        if operation == AgentOperation.MANAGE_STORAGE:
            action = payload.get("action")
            if not isinstance(action, str) or action not in {
                "provision", "inspect", "delete", "snapshot", "restore_snapshot",
                "backup", "list_volumes", "list_snapshots", "list_backups",
                "delete_snapshot", "delete_backup",
            }:
                raise ValueError("storage action is not allow-listed")
            schemas = {
                "provision": ({"action", "scope", "volume_id", "capacity_bytes", "inode_limit"}, {"action", "scope", "volume_id", "capacity_bytes"}),
                "inspect": ({"action", "scope", "volume_id"}, {"action", "scope", "volume_id"}),
                "delete": ({"action", "scope", "volume_id"}, {"action", "scope", "volume_id"}),
                "snapshot": ({"action", "scope", "volume_id", "snapshot_id"}, {"action", "scope", "volume_id"}),
                "restore_snapshot": ({"action", "scope", "snapshot_id", "new_volume_id", "capacity_bytes"}, {"action", "scope", "snapshot_id", "new_volume_id"}),
                "backup": ({"action", "scope", "snapshot_id", "backup_id"}, {"action", "scope", "snapshot_id"}),
                "list_volumes": ({"action", "scope"}, {"action", "scope"}),
                "list_snapshots": ({"action", "scope", "volume_id"}, {"action", "scope"}),
                "list_backups": ({"action", "scope", "volume_id"}, {"action", "scope"}),
                "delete_snapshot": ({"action", "scope", "snapshot_id"}, {"action", "scope", "snapshot_id"}),
                "delete_backup": ({"action", "scope", "backup_id"}, {"action", "scope", "backup_id"}),
            }
            allowed, required = schemas[action]
            if not required.issubset(payload) or not set(payload).issubset(allowed):
                raise ValueError(f"{action} has missing or unsupported fields")
            for field_name in ("scope", "volume_id", "snapshot_id", "new_volume_id", "backup_id"):
                if field_name in payload and (
                    not isinstance(payload[field_name], str) or not payload[field_name].strip()
                    or len(payload[field_name]) > 256
                ):
                    raise ValueError(f"{field_name} must be a bounded non-empty string")
            for field_name in ("capacity_bytes", "inode_limit"):
                if field_name in payload and (
                    not isinstance(payload[field_name], int) or isinstance(payload[field_name], bool)
                    or payload[field_name] < 1
                ):
                    raise ValueError(f"{field_name} must be a positive integer")
        elif operation == AgentOperation.START_WORKLOAD:
            allowed = {
                "artifact_id", "runtime", "config", "scope", "readiness_probe",
                "resource_contract_version",
            }
            required = {"artifact_id", "runtime"}
            if not required.issubset(payload) or not set(payload).issubset(allowed):
                raise ValueError(
                    "START_WORKLOAD requires artifact_id and runtime; only config is optional, with version metadata allow-listed"
                )
            resource_contract_version = payload.get("resource_contract_version", "1.0")
            if resource_contract_version != "1.0":
                raise ValueError("resource_contract_version must be supported version 1.0")
            if not isinstance(payload["artifact_id"], str) or not re.fullmatch(
                r"sha256:[0-9a-f]{64}", payload["artifact_id"]
            ):
                raise ValueError("artifact_id must be a sha256 OCI image ID")
            if payload["runtime"] not in {"oci"}:
                raise ValueError("runtime is not allow-listed")
            if "scope" in payload and (
                not isinstance(payload["scope"], str) or not payload["scope"].strip()
            ):
                raise ValueError("scope must be a non-empty string")
            if "readiness_probe" in payload and payload["readiness_probe"] != "oci_healthcheck":
                raise ValueError("readiness_probe must be the allow-listed oci_healthcheck type")
            if "config" in payload:
                config = payload["config"]
                if not isinstance(config, Mapping):
                    raise ValueError("config must be an object")
                allowed_config = {
                    "env", "cpu_millis", "memory_mb",
                    "restart_policy", "working_directory", "network_mode", "ports",
                    "secret_refs", "ephemeral_storage_mb", "volumes",
                }
                if not set(config).issubset(allowed_config):
                    raise ValueError("config contains unsupported or executable fields")
                if "env" in config:
                    env = config["env"]
                    if not isinstance(env, Mapping) or any(
                        not isinstance(key, str) or not isinstance(value, str)
                        for key, value in env.items()
                    ):
                        raise ValueError("config.env must map strings to strings")
                secret_refs = config.get("secret_refs", {})
                if not isinstance(secret_refs, Mapping):
                    raise ValueError("config.secret_refs must be an object")
                for env_name, reference in secret_refs.items():
                    if not isinstance(env_name, str) or not re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]*", env_name
                    ):
                        raise ValueError("config.secret_refs contains an invalid environment name")
                    if env_name in config.get("env", {}):
                        raise ValueError("environment variable cannot have both plaintext and secret values")
                    if (
                        not isinstance(reference, Mapping)
                        or set(reference) != {"secret_id", "version"}
                        or not isinstance(reference.get("secret_id"), str)
                        or not reference["secret_id"].strip()
                        or len(reference["secret_id"]) > 128
                        or not isinstance(reference.get("version"), int)
                        or isinstance(reference.get("version"), bool)
                        or reference["version"] < 1
                    ):
                        raise ValueError("secret reference requires secret_id and positive version")
                for field_name in ("cpu_millis", "memory_mb"):
                    if field_name in config and (
                        not isinstance(config[field_name], int)
                        or isinstance(config[field_name], bool)
                        or config[field_name] < 1
                    ):
                        raise ValueError(f"config.{field_name} must be a positive integer")
                if "restart_policy" in config and config["restart_policy"] not in {
                    "never", "on-failure", "always"
                }:
                    raise ValueError("config.restart_policy is not allow-listed")
                if "ephemeral_storage_mb" in config and (
                    not isinstance(config["ephemeral_storage_mb"], int)
                    or isinstance(config["ephemeral_storage_mb"], bool)
                    or config["ephemeral_storage_mb"] < 0
                ):
                    raise ValueError("config.ephemeral_storage_mb must be a non-negative integer")
                if "working_directory" in config and (
                    not isinstance(config["working_directory"], str)
                    or not config["working_directory"].startswith("/")
                    or ".." in config["working_directory"].split("/")
                ):
                    raise ValueError("config.working_directory must be an absolute normalized path")
                network_mode = config.get("network_mode", "isolated")
                if not isinstance(network_mode, str) or network_mode not in {"isolated", "project", "overlay"}:
                    raise ValueError("config.network_mode must be isolated, project, or overlay")
                ports = config.get("ports", [])
                if not isinstance(ports, list) or len(ports) > 32:
                    raise ValueError("config.ports must be a list of at most 32 port mappings")
                used_host_ports = set()
                for item in ports:
                    if not isinstance(item, Mapping) or not set(item).issubset(
                        {"container_port", "host_port", "protocol", "host_ip"}
                    ) or not {"container_port", "host_port"}.issubset(item):
                        raise ValueError("each config.ports item requires container_port and host_port")
                    for field_name in ("container_port", "host_port"):
                        value = item[field_name]
                        if (
                            not isinstance(value, int) or isinstance(value, bool)
                            or not 1 <= value <= 65535
                        ):
                            raise ValueError(f"config.ports {field_name} must be between 1 and 65535")
                    protocol = item.get("protocol", "tcp")
                    if not isinstance(protocol, str) or protocol not in {"tcp", "udp"}:
                        raise ValueError("config.ports protocol must be tcp or udp")
                    host_ip = item.get("host_ip", "127.0.0.1")
                    if host_ip not in {"127.0.0.1", "0.0.0.0"}:
                        raise ValueError("config.ports host_ip must be 127.0.0.1 or 0.0.0.0")
                    host_identity = (item["host_port"], protocol)
                    if host_identity in used_host_ports:
                        raise ValueError("config.ports contains a duplicate host port/protocol mapping")
                    used_host_ports.add(host_identity)
                if ports and network_mode not in {"project", "overlay"}:
                    raise ValueError("config.ports requires project or overlay networking")
                volume_mounts = config.get("volumes", [])
                if not isinstance(volume_mounts, list) or len(volume_mounts) > 16:
                    raise ValueError("config.volumes must be a list of at most 16 volume mounts")
                mount_paths = []
                volume_ids = set()
                for mount in volume_mounts:
                    if (
                        not isinstance(mount, Mapping)
                        or not {"volume_id", "mount_path"}.issubset(mount)
                        or not set(mount).issubset({"volume_id", "mount_path", "read_only"})
                    ):
                        raise ValueError("each config.volumes item requires volume_id and mount_path")
                    volume_id = mount["volume_id"]
                    mount_path = mount["mount_path"]
                    read_only = mount.get("read_only", False)
                    if (
                        not isinstance(volume_id, str)
                        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", volume_id)
                    ):
                        raise ValueError("config.volumes contains an invalid volume_id")
                    if volume_id in volume_ids:
                        raise ValueError("config.volumes volume IDs must be unique")
                    volume_ids.add(volume_id)
                    if (
                        not isinstance(mount_path, str) or not mount_path.startswith("/")
                        or mount_path == "/" or mount_path.endswith("/") or "//" in mount_path
                        or "\\" in mount_path or "," in mount_path
                        or any(part in {".", ".."} for part in mount_path.split("/"))
                        or any(
                            mount_path == root or mount_path.startswith(root + "/")
                            for root in ("/proc", "/sys", "/dev", "/run", "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot", "/root")
                        )
                    ):
                        raise ValueError("config.volumes contains an invalid mount_path")
                    if not isinstance(read_only, bool):
                        raise ValueError("config.volumes read_only must be a boolean")
                    if any(
                        mount_path == previous
                        or mount_path.startswith(previous + "/")
                        or previous.startswith(mount_path + "/")
                        for previous in mount_paths
                    ):
                        raise ValueError("config.volumes mount paths must not overlap")
                    mount_paths.append(mount_path)
                if len(json.dumps(config)) > 16384:
                    raise ValueError("config exceeds the 16 KiB contract limit")
        elif payload:
            if set(payload) != {"scope"} or (
                not isinstance(payload.get("scope"), str) or not payload["scope"].strip()
            ):
                raise ValueError(
                    f"{operation.value} accepts only an optional non-empty scope field"
                )

    @staticmethod
    def _fingerprint(command: AgentCommand) -> str:
        body = {
            "schema_version": command.schema_version,
            "command_id": command.command_id,
            "target_node_id": command.target_node_id,
            "workload_id": command.workload_id,
            "workload_generation": command.workload_generation,
            "operation": command.operation.value,
            "controller_id": command.controller_id,
            "controller_epoch": command.controller_epoch,
            "idempotency_key": command.idempotency_key,
            "payload": dict(command.payload),
        }
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
