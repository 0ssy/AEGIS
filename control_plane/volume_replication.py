"""Durable checkpoint replication and fencing-gated volume failover orchestration.

The coordinator composes existing snapshot/backup and signed mTLS replication
providers. It never assumes that an archive copy is a live replica, and it
refuses promotion without a verifiable source-fencing proof.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import sqlite3
import threading
from typing import Any, Callable, Mapping, Optional
import uuid


class VolumeReplicationError(RuntimeError):
    """Replication or promotion cannot safely proceed."""


class VolumeReplicationConflict(VolumeReplicationError):
    """A replication policy changed concurrently."""


@dataclass(frozen=True)
class VolumeReplicationPolicy:
    replication_id: str
    scope: str
    volume_id: str
    source_node_id: str
    destination_node_id: str
    interval_seconds: int
    max_checkpoint_age_seconds: int
    unreachable_grace_seconds: int
    status: str
    active_node_id: str
    last_checkpoint_id: Optional[str]
    last_checkpoint_sha256: Optional[str]
    last_checkpoint_at: Optional[str]
    consecutive_failures: int
    source_offline_since: Optional[str]
    fencing_epoch: int
    last_error: Optional[str]
    updated_at: str
    version: int


@dataclass(frozen=True)
class VolumeCheckpoint:
    checkpoint_id: str
    replication_id: str
    sequence: int
    backup_id: str
    sha256: str
    size_bytes: int
    source_node_id: str
    destination_node_id: str
    created_at: str
    verified_at: str
    remote_reference: Optional[str]


@dataclass(frozen=True)
class FencingProof:
    volume_id: str
    source_node_id: str
    fencing_epoch: int
    issued_at: str
    expires_at: str
    authority: str
    signature: str


class VolumeReplicationStore:
    """SQLite policy/checkpoint journal with transactional failover transitions."""

    def __init__(self, path: str = ":memory:", *, timeout_seconds: float = 5.0):
        if not isinstance(path, str) or not path.strip() or timeout_seconds <= 0:
            raise ValueError("replication store path and positive timeout are required")
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout=5000")
        if path != ":memory:":
            self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS volume_replication (
                replication_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                volume_id TEXT NOT NULL,
                source_node_id TEXT NOT NULL,
                destination_node_id TEXT NOT NULL,
                interval_seconds INTEGER NOT NULL,
                max_checkpoint_age_seconds INTEGER NOT NULL,
                unreachable_grace_seconds INTEGER NOT NULL,
                status TEXT NOT NULL,
                active_node_id TEXT NOT NULL,
                last_checkpoint_id TEXT,
                last_checkpoint_sha256 TEXT,
                last_checkpoint_at TEXT,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                source_offline_since TEXT,
                fencing_epoch INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                updated_at TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                UNIQUE(scope,volume_id)
            );
            CREATE TABLE IF NOT EXISTS volume_checkpoint (
                checkpoint_id TEXT PRIMARY KEY,
                replication_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                backup_id TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                source_node_id TEXT NOT NULL,
                destination_node_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                verified_at TEXT NOT NULL,
                remote_reference TEXT,
                UNIQUE(replication_id,sequence),
                FOREIGN KEY(replication_id) REFERENCES volume_replication(replication_id)
            );
            CREATE TABLE IF NOT EXISTS volume_replication_event (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                replication_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )

    def close(self):
        with self._lock:
            self.connection.close()

    @staticmethod
    def _policy(row: sqlite3.Row) -> VolumeReplicationPolicy:
        return VolumeReplicationPolicy(
            replication_id=row["replication_id"], scope=row["scope"],
            volume_id=row["volume_id"], source_node_id=row["source_node_id"],
            destination_node_id=row["destination_node_id"],
            interval_seconds=int(row["interval_seconds"]),
            max_checkpoint_age_seconds=int(row["max_checkpoint_age_seconds"]),
            unreachable_grace_seconds=int(row["unreachable_grace_seconds"]),
            status=row["status"], active_node_id=row["active_node_id"],
            last_checkpoint_id=row["last_checkpoint_id"],
            last_checkpoint_sha256=row["last_checkpoint_sha256"],
            last_checkpoint_at=row["last_checkpoint_at"],
            consecutive_failures=int(row["consecutive_failures"]),
            source_offline_since=row["source_offline_since"],
            fencing_epoch=int(row["fencing_epoch"]),
            last_error=row["last_error"], updated_at=row["updated_at"],
            version=int(row["version"]),
        )

    @staticmethod
    def _checkpoint(row: sqlite3.Row) -> VolumeCheckpoint:
        return VolumeCheckpoint(
            checkpoint_id=row["checkpoint_id"], replication_id=row["replication_id"],
            sequence=int(row["sequence"]), backup_id=row["backup_id"],
            sha256=row["sha256"], size_bytes=int(row["size_bytes"]),
            source_node_id=row["source_node_id"],
            destination_node_id=row["destination_node_id"],
            created_at=row["created_at"], verified_at=row["verified_at"],
            remote_reference=row["remote_reference"],
        )

    def create_policy(
        self, *, scope: str, volume_id: str, source_node_id: str,
        destination_node_id: str, interval_seconds: int = 300,
        max_checkpoint_age_seconds: int = 900,
        unreachable_grace_seconds: int = 60,
        now: datetime,
    ) -> VolumeReplicationPolicy:
        for name, value in (
            ("interval_seconds", interval_seconds),
            ("max_checkpoint_age_seconds", max_checkpoint_age_seconds),
            ("unreachable_grace_seconds", unreachable_grace_seconds),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if max_checkpoint_age_seconds < interval_seconds:
            raise ValueError("max checkpoint age must be at least the replication interval")
        if now.tzinfo is None:
            raise ValueError("replication policy clock must be timezone-aware")
        for name, value in (
            ("scope", scope), ("volume_id", volume_id),
            ("source_node_id", source_node_id),
            ("destination_node_id", destination_node_id),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError(f"{name} is required and must be bounded")
        if source_node_id == destination_node_id:
            raise ValueError("replication source and destination must be different nodes")
        replication_id = str(uuid.uuid4())
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            try:
                self.connection.execute(
                    """INSERT INTO volume_replication(
                       replication_id,scope,volume_id,source_node_id,destination_node_id,
                       interval_seconds,max_checkpoint_age_seconds,unreachable_grace_seconds,
                       status,active_node_id,updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        replication_id, scope, volume_id, source_node_id,
                        destination_node_id, interval_seconds,
                        max_checkpoint_age_seconds, unreachable_grace_seconds,
                        "ACTIVE", source_node_id, stamp,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise VolumeReplicationConflict(
                    "a replication policy already exists for this project volume"
                ) from exc
            self._event(replication_id, now, "POLICY_CREATED", "checkpoint replication configured")
            return self.get(replication_id)

    def _event(self, replication_id: str, now: datetime, event_type: str, detail: str):
        self.connection.execute(
            "INSERT INTO volume_replication_event(replication_id,occurred_at,event_type,detail) VALUES(?,?,?,?)",
            (replication_id, now.astimezone(timezone.utc).isoformat(), event_type, detail[:2000]),
        )

    def get(self, replication_id: str) -> VolumeReplicationPolicy:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM volume_replication WHERE replication_id=?",
                (replication_id,),
            ).fetchone()
        if row is None:
            raise KeyError(replication_id)
        return self._policy(row)

    def list(self, *, scope: Optional[str] = None) -> tuple[VolumeReplicationPolicy, ...]:
        query = "SELECT * FROM volume_replication"
        values = []
        if scope is not None:
            query += " WHERE scope=?"
            values.append(scope)
        query += " ORDER BY scope,volume_id"
        with self._lock:
            rows = self.connection.execute(query, values).fetchall()
        return tuple(self._policy(row) for row in rows)

    def checkpoints(self, replication_id: str) -> tuple[VolumeCheckpoint, ...]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT * FROM volume_checkpoint WHERE replication_id=? ORDER BY sequence",
                (replication_id,),
            ).fetchall()
        return tuple(self._checkpoint(row) for row in rows)

    def get_by_volume(self, scope: str, volume_id: str) -> VolumeReplicationPolicy:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM volume_replication WHERE scope=? AND volume_id=?",
                (scope, volume_id),
            ).fetchone()
        if row is None:
            raise KeyError((scope, volume_id))
        return self._policy(row)

    def record_checkpoint(
        self, replication_id: str, *, backup_id: str, sha256: str,
        size_bytes: int, source_node_id: str, destination_node_id: str,
        created_at: datetime, verified_at: datetime,
        remote_reference: Optional[str],
    ) -> VolumeCheckpoint:
        if not isinstance(backup_id, str) or not backup_id.strip():
            raise ValueError("backup_id is required")
        if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("checkpoint sha256 must be lowercase hexadecimal")
        if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 1:
            raise ValueError("checkpoint size_bytes must be positive")
        if created_at.tzinfo is None or verified_at.tzinfo is None:
            raise ValueError("checkpoint timestamps must be timezone-aware")
        if created_at > verified_at:
            raise ValueError("checkpoint cannot be verified before it was created")
        stamp = verified_at.astimezone(timezone.utc).isoformat()
        created_stamp = created_at.astimezone(timezone.utc).isoformat()
        checkpoint_id = str(uuid.uuid4())
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                policy = self.connection.execute(
                    "SELECT * FROM volume_replication WHERE replication_id=?",
                    (replication_id,),
                ).fetchone()
                if policy is None:
                    raise KeyError(replication_id)
                if policy["status"] not in {"ACTIVE", "DEGRADED"}:
                    raise VolumeReplicationError("replication policy is not active")
                if (
                    source_node_id != policy["source_node_id"]
                    or destination_node_id != policy["destination_node_id"]
                ):
                    raise VolumeReplicationError("checkpoint node identities do not match replication policy")
                sequence = self.connection.execute(
                    "SELECT COALESCE(MAX(sequence),0)+1 FROM volume_checkpoint WHERE replication_id=?",
                    (replication_id,),
                ).fetchone()[0]
                self.connection.execute(
                    """INSERT INTO volume_checkpoint VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        checkpoint_id, replication_id, sequence, backup_id, sha256,
                        size_bytes, source_node_id, destination_node_id,
                        created_stamp, stamp, remote_reference,
                    ),
                )
                self.connection.execute(
                    """UPDATE volume_replication SET status='ACTIVE',
                       last_checkpoint_id=?,last_checkpoint_sha256=?,last_checkpoint_at=?,
                       consecutive_failures=0,last_error=NULL,source_offline_since=NULL,
                       updated_at=?,version=version+1 WHERE replication_id=?""",
                    (checkpoint_id, sha256, stamp, stamp, replication_id),
                )
                self._event(replication_id, verified_at, "CHECKPOINT_VERIFIED", f"sequence={sequence}; sha256={sha256}")
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
            row = self.connection.execute(
                "SELECT * FROM volume_checkpoint WHERE checkpoint_id=?", (checkpoint_id,)
            ).fetchone()
            return self._checkpoint(row)

    def latest_checkpoint(self, replication_id: str) -> Optional[VolumeCheckpoint]:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM volume_checkpoint WHERE replication_id=? ORDER BY sequence DESC LIMIT 1",
                (replication_id,),
            ).fetchone()
        return self._checkpoint(row) if row is not None else None

    def record_failure(self, replication_id: str, *, now: datetime, error: str):
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self.connection.execute(
                    """UPDATE volume_replication SET status='DEGRADED',
                       consecutive_failures=consecutive_failures+1,last_error=?,
                       updated_at=?,version=version+1 WHERE replication_id=?
                       AND status IN ('ACTIVE','DEGRADED')""",
                    (str(error)[:2000], stamp, replication_id),
                )
                if cursor.rowcount != 1:
                    raise VolumeReplicationError("replication policy cannot record failure in its current state")
                self._event(replication_id, now, "CHECKPOINT_FAILED", str(error))
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
        return self.get(replication_id)

    def record_warning(self, replication_id: str, *, now: datetime, warning: str):
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = self.connection.execute(
                    "UPDATE volume_replication SET last_error=?,updated_at=?,version=version+1 "
                    "WHERE replication_id=? AND status IN ('ACTIVE','DEGRADED')",
                    (str(warning)[:2000], stamp, replication_id),
                )
                if cursor.rowcount != 1:
                    raise VolumeReplicationError("replication policy cannot record maintenance warning")
                self._event(replication_id, now, "MAINTENANCE_WARNING", str(warning))
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
        return self.get(replication_id)

    def record_source_health(self, replication_id: str, *, online: bool, now: datetime):
        if not isinstance(online, bool):
            raise ValueError("online must be a boolean")
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                row = self.connection.execute(
                    "SELECT source_offline_since FROM volume_replication WHERE replication_id=?",
                    (replication_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(replication_id)
                offline_since = None if online else (row["source_offline_since"] or stamp)
                self.connection.execute(
                    "UPDATE volume_replication SET source_offline_since=?,updated_at=?,version=version+1 WHERE replication_id=?",
                    (offline_since, stamp, replication_id),
                )
                self._event(
                    replication_id, now, "SOURCE_ONLINE" if online else "SOURCE_OFFLINE",
                    "source health observation",
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
        return self.get(replication_id)

    def begin_failover(self, replication_id: str, *, fencing_epoch: int, now: datetime):
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                row = self.connection.execute(
                    "SELECT status,fencing_epoch FROM volume_replication WHERE replication_id=?",
                    (replication_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(replication_id)
                if row["status"] not in {"ACTIVE", "DEGRADED"}:
                    raise VolumeReplicationError("replication policy is not eligible for failover")
                if fencing_epoch <= int(row["fencing_epoch"]):
                    raise VolumeReplicationError("fencing epoch must strictly increase")
                self.connection.execute(
                    "UPDATE volume_replication SET status='PROMOTING',fencing_epoch=?,updated_at=?,version=version+1 WHERE replication_id=?",
                    (fencing_epoch, stamp, replication_id),
                )
                self._event(replication_id, now, "FAILOVER_STARTED", f"fencing_epoch={fencing_epoch}")
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
        return self.get(replication_id)

    def complete_failover(self, replication_id: str, *, now: datetime):
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                row = self.connection.execute(
                    "SELECT status,destination_node_id FROM volume_replication WHERE replication_id=?",
                    (replication_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(replication_id)
                if row["status"] != "PROMOTING":
                    raise VolumeReplicationError("replication policy is not promoting")
                self.connection.execute(
                    """UPDATE volume_replication SET status='PROMOTED',
                       active_node_id=destination_node_id,updated_at=?,version=version+1
                       WHERE replication_id=?""",
                    (stamp, replication_id),
                )
                self._event(replication_id, now, "FAILOVER_COMPLETED", f"active_node={row['destination_node_id']}")
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
        return self.get(replication_id)

    def fail_failover(self, replication_id: str, *, now: datetime, error: str):
        stamp = now.astimezone(timezone.utc).isoformat()
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                self.connection.execute(
                    "UPDATE volume_replication SET status='FAILED',last_error=?,updated_at=?,version=version+1 WHERE replication_id=? AND status='PROMOTING'",
                    (str(error)[:2000], stamp, replication_id),
                )
                self._event(replication_id, now, "FAILOVER_FAILED", str(error))
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                raise
        return self.get(replication_id)

    def events(self, replication_id: str) -> tuple[dict, ...]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT occurred_at,event_type,detail FROM volume_replication_event "
                "WHERE replication_id=? ORDER BY event_id",
                (replication_id,),
            ).fetchall()
        return tuple(dict(row) for row in rows)


class LocalFilesystemCheckpointProvider:
    """Create encrypted checkpoints from a detached local volume provider."""

    def __init__(
        self, storage_provider, *, source_node_id: str,
        snapshot_retention: int = 10, backup_retention: int = 10,
    ):
        if not callable(getattr(storage_provider, "create_snapshot", None)):
            raise ValueError("storage_provider must expose create_snapshot")
        if not callable(getattr(storage_provider, "create_backup", None)):
            raise ValueError("storage_provider must expose create_backup")
        if not callable(getattr(storage_provider, "delete_snapshot", None)):
            raise ValueError("storage_provider must expose delete_snapshot")
        if not callable(getattr(storage_provider, "delete_backup", None)):
            raise ValueError("storage_provider must expose delete_backup")
        if (
            not isinstance(source_node_id, str) or not source_node_id.strip()
            or not isinstance(snapshot_retention, int) or isinstance(snapshot_retention, bool)
            or snapshot_retention < 1
            or not isinstance(backup_retention, int) or isinstance(backup_retention, bool)
            or backup_retention < 1
        ):
            raise ValueError("source_node_id and positive retention counts are required")
        self.storage_provider = storage_provider
        self.source_node_id = source_node_id
        self.snapshot_retention = snapshot_retention
        self.backup_retention = backup_retention

    def __call__(self, policy: VolumeReplicationPolicy) -> Mapping[str, Any]:
        if policy.source_node_id != self.source_node_id:
            raise VolumeReplicationError("local checkpoint provider is not on the configured source node")
        suffix = uuid.uuid4().hex
        snapshot_id = f"replica-snapshot-{suffix}"
        backup_id = f"replica-backup-{suffix}"
        snapshot = self.storage_provider.create_snapshot(
            policy.scope, policy.volume_id, snapshot_id=snapshot_id
        )
        try:
            backup = self.storage_provider.create_backup(
                snapshot.snapshot_id, backup_id=backup_id
            )
            if (
                backup.source_node_id != self.source_node_id
                or backup.scope != policy.scope
                or backup.volume_id != policy.volume_id
            ):
                self.storage_provider.delete_backup(backup.backup_id)
                raise VolumeReplicationError("backup identity does not match the configured source volume")
            if not backup.encryption_key_id:
                self.storage_provider.delete_backup(backup.backup_id)
                raise VolumeReplicationError(
                    "volume replication requires an encrypted backup archive"
                )
            return {
                "backup_id": backup.backup_id,
                "sha256": backup.sha256,
                "size_bytes": backup.size_bytes,
                "source_node_id": backup.source_node_id,
                "created_at": backup.created_at,
                "snapshot_id": snapshot.snapshot_id,
                "encryption_key_id": backup.encryption_key_id,
            }
        except Exception:
            try:
                self.storage_provider.delete_snapshot(snapshot.snapshot_id)
            except Exception:
                pass
            raise

    def prune(self, policy: VolumeReplicationPolicy) -> tuple[int, int]:
        if policy.source_node_id != self.source_node_id:
            raise VolumeReplicationError("local checkpoint provider is not on the configured source node")
        backups = self.storage_provider.prune_backups(
            policy.scope, policy.volume_id, keep_last=self.backup_retention
        )
        snapshots = self.storage_provider.prune_snapshots(
            policy.scope, policy.volume_id, keep_last=self.snapshot_retention
        )
        return backups, snapshots


class RemoteGatewayBackupReplicator:
    """Adapt RemoteGateway's authenticated encrypted backup copy to this coordinator."""

    def __init__(self, remote_gateway):
        if not callable(getattr(remote_gateway, "replicate_remote_backup", None)):
            raise ValueError("remote_gateway must expose replicate_remote_backup")
        self.remote_gateway = remote_gateway

    def replicate(
        self, policy: VolumeReplicationPolicy, checkpoint: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        receipt = self.remote_gateway.replicate_remote_backup(
            policy.source_node_id,
            policy.destination_node_id,
            checkpoint["backup_id"],
            policy.scope,
        )
        return {
            "destination_node_id": receipt.node_id,
            "backup_id": receipt.backup_id,
            "scope": receipt.scope,
            "sha256": receipt.archive_sha256,
            "size_bytes": receipt.size_bytes,
            "encryption_key_id": receipt.encryption_key_id,
            "remote_reference": receipt.backup_id,
        }

    @staticmethod
    def verify(
        policy: VolumeReplicationPolicy,
        checkpoint: Mapping[str, Any],
        receipt: Mapping[str, Any],
    ) -> bool:
        return (
            receipt.get("destination_node_id") == policy.destination_node_id
            and receipt.get("backup_id") == checkpoint.get("backup_id")
            and receipt.get("scope") == policy.scope
            and receipt.get("sha256") == checkpoint.get("sha256")
            and receipt.get("size_bytes") == checkpoint.get("size_bytes")
            and bool(receipt.get("encryption_key_id"))
        )


class VolumeReplicationCoordinator:
    """Schedule verified checkpoints and fail over only after source fencing."""

    def __init__(
        self, store: VolumeReplicationStore, *,
        create_checkpoint: Callable[[VolumeReplicationPolicy], Mapping[str, Any]],
        replicate_checkpoint: Callable[[VolumeReplicationPolicy, Mapping[str, Any]], Mapping[str, Any]],
        verify_checkpoint: Callable[[VolumeReplicationPolicy, Mapping[str, Any], Mapping[str, Any]], bool],
        source_online: Callable[[VolumeReplicationPolicy], bool],
        prune_checkpoints: Optional[Callable[[VolumeReplicationPolicy], Any]] = None,
        fence_source: Optional[Callable[[VolumeReplicationPolicy], FencingProof]] = None,
        verify_fence: Optional[Callable[[FencingProof], bool]] = None,
        promote_replica: Optional[Callable[[VolumeReplicationPolicy, VolumeCheckpoint, FencingProof], Any]] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        callbacks = (create_checkpoint, replicate_checkpoint, verify_checkpoint, source_online, clock)
        if any(not callable(item) for item in callbacks):
            raise ValueError("replication callbacks and clock must be callable")
        if fence_source is not None and not callable(fence_source):
            raise ValueError("fence_source must be callable")
        if verify_fence is not None and not callable(verify_fence):
            raise ValueError("verify_fence must be callable")
        if promote_replica is not None and not callable(promote_replica):
            raise ValueError("promote_replica must be callable")
        if prune_checkpoints is not None and not callable(prune_checkpoints):
            raise ValueError("prune_checkpoints must be callable")
        self.store = store
        self.create_checkpoint = create_checkpoint
        self.replicate_checkpoint = replicate_checkpoint
        self.verify_checkpoint = verify_checkpoint
        self.source_online = source_online
        self.prune_checkpoints = prune_checkpoints
        self.fence_source = fence_source
        self.verify_fence = verify_fence
        self.promote_replica = promote_replica
        self.clock = clock
        self._lock = threading.RLock()

    def replicate_once(self, replication_id: str) -> VolumeCheckpoint:
        with self._lock:
            policy = self.store.get(replication_id)
            if policy.status not in {"ACTIVE", "DEGRADED"}:
                raise VolumeReplicationError("replication policy is not active")
            now = self.clock()
            try:
                checkpoint = self.create_checkpoint(policy)
                if not isinstance(checkpoint, Mapping):
                    raise VolumeReplicationError("checkpoint provider returned an invalid record")
                if checkpoint.get("source_node_id") != policy.source_node_id:
                    raise VolumeReplicationError("checkpoint source node does not match policy")
                receipt = self.replicate_checkpoint(policy, checkpoint)
                if not isinstance(receipt, Mapping):
                    raise VolumeReplicationError("replication provider returned an invalid receipt")
                if (
                    receipt.get("destination_node_id") != policy.destination_node_id
                    or receipt.get("sha256") != checkpoint.get("sha256")
                ):
                    raise VolumeReplicationError("destination receipt does not match checkpoint identity or digest")
                if self.verify_checkpoint(policy, checkpoint, receipt) is not True:
                    raise VolumeReplicationError("destination checkpoint verification failed")
                created_at = datetime.fromisoformat(str(checkpoint["created_at"]))
                verified_at = self.clock()
                recorded = self.store.record_checkpoint(
                    replication_id,
                    backup_id=checkpoint["backup_id"],
                    sha256=str(checkpoint["sha256"]),
                    size_bytes=checkpoint["size_bytes"],
                    source_node_id=policy.source_node_id,
                    destination_node_id=policy.destination_node_id,
                    created_at=created_at,
                    verified_at=verified_at,
                    remote_reference=receipt.get("remote_reference"),
                )
                if self.prune_checkpoints is not None:
                    try:
                        self.prune_checkpoints(policy)
                    except Exception as exc:
                        self.store.record_warning(
                            replication_id, now=self.clock(),
                            warning="verified checkpoint committed but retention cleanup failed: " + str(exc),
                        )
                return recorded
            except Exception as exc:
                try:
                    self.store.record_failure(replication_id, now=self.clock(), error=str(exc))
                except Exception:
                    pass
                if isinstance(exc, VolumeReplicationError):
                    raise
                raise VolumeReplicationError("volume checkpoint replication failed") from exc

    def evaluate_failover(self, replication_id: str) -> Optional[VolumeReplicationPolicy]:
        with self._lock:
            policy = self.store.get(replication_id)
            if policy.status not in {"ACTIVE", "DEGRADED"}:
                return policy
            now = self.clock()
            if now.tzinfo is None:
                raise ValueError("failover clock must be timezone-aware")
            online = self.source_online(policy)
            policy = self.store.record_source_health(
                replication_id, online=online, now=now
            )
            if online:
                return policy
            if policy.source_offline_since is None:
                return policy
            offline_since = datetime.fromisoformat(policy.source_offline_since)
            if now - offline_since < timedelta(seconds=policy.unreachable_grace_seconds):
                return policy
            checkpoint = self.store.latest_checkpoint(replication_id)
            if checkpoint is None:
                raise VolumeReplicationError("automatic failover requires a verified destination checkpoint")
            age = now - datetime.fromisoformat(checkpoint.verified_at)
            if age < timedelta(0) or age > timedelta(seconds=policy.max_checkpoint_age_seconds):
                raise VolumeReplicationError("latest verified checkpoint exceeds the configured recovery-point age")
            if self.fence_source is None or self.verify_fence is None or self.promote_replica is None:
                raise VolumeReplicationError(
                    "automatic failover is disabled without a source fencing provider, proof verifier, and promotion adapter"
                )
            proof = self.fence_source(policy)
            if not isinstance(proof, FencingProof):
                raise VolumeReplicationError("source fencing provider did not return a FencingProof")
            issued = datetime.fromisoformat(proof.issued_at)
            expires = datetime.fromisoformat(proof.expires_at)
            if (
                proof.volume_id != policy.volume_id
                or proof.source_node_id != policy.source_node_id
                or proof.fencing_epoch <= policy.fencing_epoch
                or issued.tzinfo is None or expires.tzinfo is None
                or issued > now or expires <= now
                or not isinstance(proof.authority, str) or not proof.authority.strip()
                or not isinstance(proof.signature, str) or not proof.signature.strip()
                or self.verify_fence(proof) is not True
            ):
                raise VolumeReplicationError("source fencing proof is invalid or expired")
            self.store.begin_failover(
                replication_id, fencing_epoch=proof.fencing_epoch, now=now
            )
            try:
                promotion_receipt = self.promote_replica(policy, checkpoint, proof)
                if (
                    not isinstance(promotion_receipt, Mapping)
                    or promotion_receipt.get("active_node_id") != policy.destination_node_id
                    or promotion_receipt.get("volume_id") != policy.volume_id
                    or promotion_receipt.get("fencing_epoch") != proof.fencing_epoch
                ):
                    raise VolumeReplicationError(
                        "destination promotion receipt does not prove the requested fenced volume activation"
                    )
            except Exception as exc:
                self.store.fail_failover(
                    replication_id, now=self.clock(), error=str(exc)
                )
                raise VolumeReplicationError("destination promotion failed after source fencing") from exc
            return self.store.complete_failover(replication_id, now=self.clock())

    def run_forever(
        self, replication_id: str, stop_event: threading.Event, *,
        on_error: Optional[Callable[[Exception], None]] = None,
    ):
        while not stop_event.is_set():
            policy = self.store.get(replication_id)
            if policy.status not in {"ACTIVE", "DEGRADED"}:
                return
            try:
                self.replicate_once(replication_id)
            except Exception as exc:
                if on_error is not None:
                    try:
                        on_error(exc)
                    except Exception:
                        pass
            try:
                self.evaluate_failover(replication_id)
            except Exception as exc:
                if on_error is not None:
                    try:
                        on_error(exc)
                    except Exception:
                        pass
            stop_event.wait(policy.interval_seconds)


class QuiescedCheckpointProvider:
    """Wrap a checkpoint callback in an application quiesce/resume window.

    The quiesce callback must stop or flush application writes and return an
    opaque token. The resume callback must release exactly that token. The
    wrapped checkpoint provider must use a storage-native online snapshot
    primitive; this adapter does not make detached-only filesystems online.
    A checkpoint is returned to the replication coordinator only after resume
    succeeds, so a failed resume can never be recorded as a verified recovery
    point.
    """

    def __init__(self, create_checkpoint, *, quiesce, resume):
        if any(not callable(item) for item in (create_checkpoint, quiesce, resume)):
            raise ValueError("checkpoint, quiesce, and resume callbacks are required")
        self.create_checkpoint = create_checkpoint
        self.quiesce = quiesce
        self.resume = resume

    def __call__(self, policy: VolumeReplicationPolicy) -> Mapping[str, Any]:
        token = self.quiesce(policy)
        if token is None:
            raise VolumeReplicationError("application quiesce did not return a release token")
        checkpoint_error = None
        result = None
        try:
            result = self.create_checkpoint(policy)
            if not isinstance(result, Mapping):
                raise VolumeReplicationError("checkpoint provider returned an invalid record")
        except BaseException as exc:
            checkpoint_error = exc
        try:
            self.resume(policy, token)
        except BaseException as resume_error:
            if checkpoint_error is not None:
                raise VolumeReplicationError(
                    f"checkpoint failed ({checkpoint_error}); application resume also failed ({resume_error})"
                ) from resume_error
            raise VolumeReplicationError(
                f"application resume failed; checkpoint was not published: {resume_error}"
            ) from resume_error
        if checkpoint_error is not None:
            raise checkpoint_error
        return result
