"""Node-affine persistent volumes with safe snapshots and portable backups.

The filesystem provider reserves capacity for admission, but does not pretend
that a plain directory is a hard filesystem quota. Snapshots require a detached
volume so their contents are crash-consistent and stable during archive creation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import threading
import uuid
from typing import Any, Mapping, Optional

from .backup_crypto import (
    BackupEncryptionError, decrypt_file, encrypt_file, encrypted_backup_key_id,
    is_encrypted_backup, validate_keyring,
)
from .volume_encryption import VolumeEncryptionError
from .file_security import secure_private_path


class StorageError(RuntimeError):
    """Base class for storage-provider failures."""


def _windows_user_sid() -> str:
    """Return the current Windows account SID using the native system tool."""
    if os.name != "nt":
        raise OSError("Windows SID lookup is only available on Windows")

    system_root = os.environ.get("WINDIR", r"C:\\Windows")
    whoami = Path(system_root) / "System32" / "whoami.exe"
    if not whoami.is_file():
        raise StorageError("Windows whoami.exe is unavailable")

    result = subprocess.run(
        [str(whoami), "/user", "/fo", "list"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise StorageError("Unable to determine the current Windows account SID")

    for line in result.stdout.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip().lower() == "sid":
            sid = value.strip()
            if re.fullmatch(r"S-1-[0-9-]+", sid):
                return sid

    raise StorageError("Windows account SID was not present in whoami output")


def _secure_storage_path(path: Path, *, directory: bool) -> None:
    """Apply private owner-only permissions to a storage path."""
    try:
        secure_private_path(path, directory=directory)
    except Exception as exc:
        raise StorageError(f"Unable to secure storage permissions for {path}") from exc


class VolumeNotFoundError(StorageError):
    pass


class VolumeConflictError(StorageError):
    pass


class StorageCapacityError(StorageError):
    pass


class SnapshotIntegrityError(StorageError):
    pass


@dataclass(frozen=True)
class VolumeRecord:
    scope: str
    volume_id: str
    node_id: str
    path: str
    capacity_bytes: int
    created_at: str
    attached_to: Optional[str]
    attached_generation: Optional[int]
    used_bytes: int
    quota_enforced: bool = False
    at_rest_encryption_enforced: bool = False
    inode_limit: Optional[int] = None
    inode_quota_enforced: bool = False


@dataclass(frozen=True)
class SnapshotRecord:
    snapshot_id: str
    scope: str
    volume_id: str
    source_node_id: str
    archive_path: str
    size_bytes: int
    sha256: str
    created_at: str
    encryption_key_id: Optional[str] = None


@dataclass(frozen=True)
class BackupRecord:
    backup_id: str
    scope: str
    volume_id: str
    source_node_id: str
    archive_path: str
    size_bytes: int
    sha256: str
    created_at: str
    encryption_key_id: Optional[str] = None


class LocalFilesystemVolumeProvider:
    """A node-local, single-writer volume provider with portable tar backups."""

    FORMAT_VERSION = 1
    MANIFEST_NAME = "AEGIS-MANIFEST.json"
    MAX_MANIFEST_BYTES = 64 * 1024
    MAX_ARCHIVE_ENTRIES = 100_000
    MAX_ARCHIVE_BYTES = 1 * 1024 * 1024 * 1024 * 1024
    COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

    def __init__(
        self,
        *,
        root_dir: str,
        node_id: str,
        database_path: Optional[str] = None,
        max_snapshots_per_volume: int = 20,
        max_backups_per_volume: int = 100,
        clock=lambda: datetime.now(timezone.utc),
        quota_backend: Any = None,
        backup_keyring: Optional[Mapping[str, bytes]] = None,
        active_backup_key_id: Optional[str] = None,
        require_encrypted_storage: bool = False,
        encryption_verifier: Any = None,
    ):
        if not isinstance(root_dir, str) or not root_dir.strip():
            raise ValueError("root_dir is required")
        if not isinstance(node_id, str) or not node_id.strip() or len(node_id) > 128:
            raise ValueError("node_id is required and must be bounded")
        if (
            not isinstance(max_snapshots_per_volume, int)
            or isinstance(max_snapshots_per_volume, bool)
            or max_snapshots_per_volume < 1
        ):
            raise ValueError("max_snapshots_per_volume must be a positive integer")
        if (
            not isinstance(max_backups_per_volume, int)
            or isinstance(max_backups_per_volume, bool)
            or max_backups_per_volume < 1
        ):
            raise ValueError("max_backups_per_volume must be a positive integer")
        if not callable(clock):
            raise ValueError("clock must be callable")
        requested_root = Path(root_dir).expanduser().absolute()
        if requested_root.exists() and requested_root.is_symlink():
            raise ValueError("storage root must not be a symlink")
        requested_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        _secure_storage_path(requested_root, directory=True)
        self.root = requested_root.resolve(strict=True)
        if not isinstance(require_encrypted_storage, bool):
            raise ValueError("require_encrypted_storage must be a boolean")
        if encryption_verifier is not None and not callable(
            getattr(encryption_verifier, "verify", None)
        ):
            raise ValueError("encryption_verifier must implement verify(path)")
        if require_encrypted_storage and encryption_verifier is None:
            raise ValueError("require_encrypted_storage requires an encryption_verifier")
        self.require_encrypted_storage = require_encrypted_storage
        self.encryption_verifier = encryption_verifier
        self.at_rest_encryption_enforced = False
        if encryption_verifier is not None:
            self.at_rest_encryption_enforced = bool(
                encryption_verifier.verify(str(self.root))
            )
        if backup_keyring is None:
            if active_backup_key_id is not None:
                raise ValueError("active_backup_key_id requires a backup_keyring")
            self.backup_keyring = None
            self.active_backup_key_id = None
        else:
            self.backup_keyring = validate_keyring(backup_keyring)
            if active_backup_key_id not in self.backup_keyring:
                raise ValueError("active_backup_key_id must identify a key in backup_keyring")
            self.active_backup_key_id = active_backup_key_id
        self.quota_backend = quota_backend
        if quota_backend is not None:
            required = ("preflight", "apply", "verify", "remove")
            if any(not callable(getattr(quota_backend, name, None)) for name in required):
                raise ValueError("quota_backend must implement preflight, apply, verify, and remove")
            quota_backend.preflight(str(self.root))
        self.node_id = node_id
        self.volumes_dir = self.root / "volumes"
        self.snapshots_dir = self.root / "snapshots"
        self.backups_dir = self.root / "backups"
        self.imports_dir = self.root / "imports"
        for directory in (
            self.volumes_dir, self.snapshots_dir, self.backups_dir, self.imports_dir
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if directory.is_symlink():
                raise ValueError("storage directories must not be symlinks")
            _secure_storage_path(directory, directory=True)
        if encryption_verifier is not None:
            volume_root_encrypted = bool(
                encryption_verifier.verify(str(self.volumes_dir))
            )
            self.at_rest_encryption_enforced = (
                self.at_rest_encryption_enforced and volume_root_encrypted
            )
        if require_encrypted_storage and not self.at_rest_encryption_enforced:
            raise VolumeEncryptionError(
                "storage root and volumes directory must both be on verified encrypted filesystems"
            )
        db_path = Path(database_path).expanduser().absolute() if database_path else self.root / "storage.sqlite"
        if db_path.exists() and db_path.is_symlink():
            raise ValueError("storage database must not be a symlink")
        db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.database_path = str(db_path)
        self.max_snapshots_per_volume = max_snapshots_per_volume
        self.max_backups_per_volume = max_backups_per_volume
        self.clock = clock
        self._lock = threading.RLock()
        self._closed = False
        self.connection = sqlite3.connect(
            self.database_path, timeout=30, isolation_level=None, check_same_thread=False
        )
        self.connection.row_factory = sqlite3.Row
        _secure_storage_path(Path(self.database_path), directory=False)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS volumes(
                scope TEXT NOT NULL,
                volume_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                path TEXT NOT NULL,
                capacity_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(scope, volume_id)
            );
            CREATE TABLE IF NOT EXISTS attachments(
                scope TEXT NOT NULL,
                volume_id TEXT NOT NULL,
                workload_id TEXT NOT NULL,
                generation INTEGER,
                attached_at TEXT NOT NULL,
                PRIMARY KEY(scope, volume_id),
                FOREIGN KEY(scope, volume_id) REFERENCES volumes(scope, volume_id)
                    ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS snapshots(
                snapshot_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                volume_id TEXT NOT NULL,
                source_node_id TEXT NOT NULL,
                archive_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                encryption_key_id TEXT
            );
            CREATE INDEX IF NOT EXISTS snapshots_volume_idx
                ON snapshots(scope, volume_id, created_at);
            CREATE TABLE IF NOT EXISTS backups(
                backup_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                volume_id TEXT NOT NULL,
                source_node_id TEXT NOT NULL,
                archive_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                encryption_key_id TEXT
            );
            """
        )
        volume_columns = {
            row["name"] for row in self.connection.execute("PRAGMA table_info(volumes)")
        }
        if "project_id" not in volume_columns:
            self.connection.execute("ALTER TABLE volumes ADD COLUMN project_id INTEGER")
        if "inode_limit" not in volume_columns:
            self.connection.execute("ALTER TABLE volumes ADD COLUMN inode_limit INTEGER")
        if "at_rest_encryption_enforced" not in volume_columns:
            self.connection.execute(
                "ALTER TABLE volumes ADD COLUMN at_rest_encryption_enforced "
                "INTEGER NOT NULL DEFAULT 0"
            )
        if self.at_rest_encryption_enforced:
            self.connection.execute(
                "UPDATE volumes SET at_rest_encryption_enforced=1"
            )
        elif not self.at_rest_encryption_enforced:
            encrypted_rows = self.connection.execute(
                "SELECT 1 FROM volumes WHERE at_rest_encryption_enforced=1 LIMIT 1"
            ).fetchone()
            if encrypted_rows is not None:
                self.connection.close()
                self._closed = True
                raise VolumeEncryptionError(
                    "this storage database requires an encryption verifier for its existing volumes"
                )
        self.connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS volumes_project_id_idx "
            "ON volumes(project_id) WHERE project_id IS NOT NULL"
        )
        snapshot_columns = {
            row["name"] for row in self.connection.execute("PRAGMA table_info(snapshots)")
        }
        if "encryption_key_id" not in snapshot_columns:
            self.connection.execute("ALTER TABLE snapshots ADD COLUMN encryption_key_id TEXT")
        backup_columns = {
            row["name"] for row in self.connection.execute("PRAGMA table_info(backups)")
        }
        if "encryption_key_id" not in backup_columns:
            self.connection.execute("ALTER TABLE backups ADD COLUMN encryption_key_id TEXT")
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS backup_rotation_journal(
                backup_id TEXT PRIMARY KEY,
                temporary_path TEXT NOT NULL,
                new_key_id TEXT NOT NULL,
                new_size_bytes INTEGER NOT NULL,
                new_sha256 TEXT NOT NULL
            )
            """
        )
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshot_rotation_journal(
                snapshot_id TEXT PRIMARY KEY,
                temporary_path TEXT NOT NULL,
                new_key_id TEXT NOT NULL,
                new_size_bytes INTEGER NOT NULL,
                new_sha256 TEXT NOT NULL
            )
            """
        )
        self._recover_backup_rotations()
        self._recover_snapshot_rotations()

    @staticmethod
    def _component(value: str, label: str) -> str:
        if (
            not isinstance(value, str) or not value
            or value in {".", ".."} or not LocalFilesystemVolumeProvider.COMPONENT.fullmatch(value)
        ):
            raise ValueError(f"{label} must be a safe 1-128 character identifier")
        return value

    @staticmethod
    def _scope(value: str) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise ValueError("scope must be a bounded non-empty string")
        if any(char in value for char in ("\x00", "\r", "\n")):
            raise ValueError("scope contains invalid characters")
        return value

    def _now(self) -> str:
        value = self.clock()
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise ValueError("storage clock must return a timezone-aware datetime")
        return value.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        if os.name == "nt":
            return
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(path, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _digest_file(path: Path) -> tuple[int, str]:
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                size += len(chunk)
                digest.update(chunk)
        return size, digest.hexdigest()

    def _volume_path(self, scope: str, volume_id: str) -> Path:
        scope_key = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:32]
        volume_key = hashlib.sha256(volume_id.encode("utf-8")).hexdigest()[:32]
        return self.volumes_dir / scope_key / volume_key

    def _assert_within(self, path: Path, parent: Path) -> Path:
        resolved_parent = parent.resolve(strict=True)
        resolved = path.resolve(strict=False)
        try:
            resolved.relative_to(resolved_parent)
        except ValueError as exc:
            raise StorageError("storage path escaped its configured root") from exc
        return resolved

    @staticmethod
    def _directory_size(path: Path) -> int:
        total = 0
        for root, directories, files in os.walk(path, topdown=True, followlinks=False):
            root_path = Path(root)
            for name in list(directories):
                child = root_path / name
                info = child.lstat()
                if not stat.S_ISDIR(info.st_mode):
                    raise StorageError("volume contains a symlink or unsupported directory entry")
            for name in files:
                child = root_path / name
                info = child.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise StorageError("volume contains a symlink or unsupported file entry")
                total += info.st_size
        return total

    def provision(
        self, scope: str, volume_id: str, capacity_bytes: int,
        *, inode_limit: Optional[int] = None,
    ) -> VolumeRecord:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        if (
            not isinstance(capacity_bytes, int) or isinstance(capacity_bytes, bool)
            or capacity_bytes < 1 or capacity_bytes > self.MAX_ARCHIVE_BYTES
        ):
            raise ValueError("capacity_bytes must be between 1 byte and 1 TiB")
        if self.quota_backend is not None and capacity_bytes < 1024:
            raise ValueError("hard XFS quotas require capacity_bytes of at least 1024")
        if inode_limit is not None:
            if (
                not isinstance(inode_limit, int) or isinstance(inode_limit, bool)
                or not 1 <= inode_limit <= 2_147_483_647
            ):
                raise ValueError("inode_limit must be a positive 31-bit integer")
            if self.quota_backend is None:
                raise ValueError("inode_limit requires a kernel-enforcing quota backend")
        with self._lock:
            self._ensure_open()
            path = self._volume_path(scope, volume_id)
            project_id = None
            quota_applied = False
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                existing = self.connection.execute(
                    "SELECT 1 FROM volumes WHERE scope=? AND volume_id=?",
                    (scope, volume_id),
                ).fetchone()
                if existing is not None:
                    raise VolumeConflictError("volume already exists")
                reserved = self.connection.execute(
                    "SELECT COALESCE(SUM(capacity_bytes),0) AS total FROM volumes"
                ).fetchone()["total"]
                free = shutil.disk_usage(self.root).free
                if capacity_bytes > max(0, free - int(reserved)):
                    raise StorageCapacityError("insufficient unreserved filesystem capacity")
                if self.quota_backend is not None:
                    current_id = self.connection.execute(
                        "SELECT COALESCE(MAX(project_id),9999)+1 AS next_id FROM volumes"
                    ).fetchone()["next_id"]
                    if current_id > 2_147_483_647:
                        raise StorageCapacityError("XFS project ID space is exhausted")
                    project_id = int(current_id)
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                if path.parent.is_symlink() or path.exists() or path.is_symlink():
                    raise VolumeConflictError("volume path already exists or is unsafe")
                path.mkdir(mode=0o700)
                _secure_storage_path(path, directory=True)
                self._fsync_directory(path.parent)
                if self.quota_backend is not None:
                    if inode_limit is None:
                        self.quota_backend.apply(path, project_id, capacity_bytes)
                        verified = self.quota_backend.verify(
                            path, project_id, capacity_bytes
                        )
                    else:
                        self.quota_backend.apply(
                            path, project_id, capacity_bytes, inode_limit=inode_limit
                        )
                        verified = self.quota_backend.verify(
                            path, project_id, capacity_bytes, inode_limit=inode_limit
                        )
                    quota_applied = True
                    if not verified:
                        raise StorageError("hard filesystem quota could not be verified")
                self.connection.execute(
                    """
                    INSERT INTO volumes(
                        scope,volume_id,node_id,path,capacity_bytes,created_at,project_id,
                        at_rest_encryption_enforced,inode_limit
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        scope, volume_id, self.node_id, str(path),
                        capacity_bytes, self._now(), project_id,
                        int(self.at_rest_encryption_enforced), inode_limit,
                    ),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                if path.exists() and quota_applied and self.quota_backend is not None and project_id is not None:
                    try:
                        self.quota_backend.remove(path, project_id)
                    except Exception as cleanup_error:
                        raise StorageError(
                            "volume provisioning failed and project-quota cleanup also failed"
                        ) from cleanup_error
                if path.exists():
                    shutil.rmtree(path, ignore_errors=True)
                raise
            return self.get_volume(scope, volume_id)

    def _volume_row(self, scope: str, volume_id: str):
        row = self.connection.execute(
            "SELECT * FROM volumes WHERE scope=? AND volume_id=?",
            (scope, volume_id),
        ).fetchone()
        if row is None:
            raise VolumeNotFoundError("volume does not exist in this project scope")
        if row["node_id"] != self.node_id:
            raise StorageError("volume belongs to a different node")
        path = Path(row["path"])
        expected_path = self._volume_path(scope, volume_id)
        if (
            path.is_symlink() or not path.is_dir()
            or path.resolve(strict=True) != expected_path.resolve(strict=False)
        ):
            raise StorageError("volume directory is missing or unsafe")
        self._assert_within(path, self.volumes_dir)
        if self.quota_backend is not None:
            project_id = row["project_id"]
            if project_id is None:
                raise StorageError("volume has no kernel-enforced quota; refusing access")
            inode_limit = row["inode_limit"]
            if inode_limit is None:
                verified = self.quota_backend.verify(
                    path, int(project_id), int(row["capacity_bytes"])
                )
            else:
                verified = self.quota_backend.verify(
                    path, int(project_id), int(row["capacity_bytes"]),
                    inode_limit=int(inode_limit),
                )
            if not verified:
                raise StorageError("kernel-enforced volume quota is missing or incorrect")
        return row

    def get_volume(self, scope: str, volume_id: str) -> VolumeRecord:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        with self._lock:
            self._ensure_open()
            row = self._volume_row(scope, volume_id)
            attachment = self.connection.execute(
                "SELECT workload_id,generation FROM attachments WHERE scope=? AND volume_id=?",
                (scope, volume_id),
            ).fetchone()
            used = self._directory_size(Path(row["path"]))
            return VolumeRecord(
                row["scope"], row["volume_id"], row["node_id"], row["path"],
                int(row["capacity_bytes"]), row["created_at"],
                attachment["workload_id"] if attachment else None,
                int(attachment["generation"]) if attachment and attachment["generation"] is not None else None,
                used, row["project_id"] is not None,
                bool(row["at_rest_encryption_enforced"]),
                int(row["inode_limit"]) if row["inode_limit"] is not None else None,
                row["project_id"] is not None and row["inode_limit"] is not None,
            )

    def list_volumes(self, scope: str) -> tuple[VolumeRecord, ...]:
        scope = self._scope(scope)
        with self._lock:
            rows = self.connection.execute(
                "SELECT volume_id FROM volumes WHERE scope=? ORDER BY volume_id",
                (scope,),
            ).fetchall()
            return tuple(self.get_volume(scope, row["volume_id"]) for row in rows)

    def attach(
        self, scope: str, volume_id: str, workload_id: str,
        *, generation: Optional[int] = None,
    ) -> str:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        workload_id = self._component(workload_id, "workload_id")
        if generation is not None and (
            not isinstance(generation, int) or isinstance(generation, bool) or generation < 1
        ):
            raise ValueError("generation must be a positive integer")
        with self._lock:
            self._ensure_open()
            row = self._volume_row(scope, volume_id)
            if self._directory_size(Path(row["path"])) > int(row["capacity_bytes"]):
                raise StorageCapacityError("volume data exceeds its reserved capacity")
            current = self.connection.execute(
                "SELECT workload_id,generation FROM attachments WHERE scope=? AND volume_id=?",
                (scope, volume_id),
            ).fetchone()
            if current is not None and (
                current["workload_id"] != workload_id
                or current["generation"] != generation
            ):
                raise VolumeConflictError("single-writer volume is already attached to another workload generation")
            self.connection.execute(
                """
                INSERT OR IGNORE INTO attachments(
                    scope,volume_id,workload_id,generation,attached_at
                ) VALUES(?,?,?,?,?)
                """,
                (scope, volume_id, workload_id, generation, self._now()),
            )
            return row["path"]

    def detach(
        self, scope: str, volume_id: str, workload_id: str,
        *, generation: Optional[int] = None,
    ) -> bool:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        workload_id = self._component(workload_id, "workload_id")
        with self._lock:
            self._ensure_open()
            cursor = self.connection.execute(
                "DELETE FROM attachments WHERE scope=? AND volume_id=? AND workload_id=? AND generation IS ?",
                (scope, volume_id, workload_id, generation),
            )
            return cursor.rowcount > 0

    def detach_workload(
        self, scope: str, workload_id: str, *, generation: Optional[int] = None
    ) -> int:
        scope = self._scope(scope)
        workload_id = self._component(workload_id, "workload_id")
        with self._lock:
            self._ensure_open()
            if generation is None:
                cursor = self.connection.execute(
                    "DELETE FROM attachments WHERE scope=? AND workload_id=?",
                    (scope, workload_id),
                )
            else:
                cursor = self.connection.execute(
                    "DELETE FROM attachments WHERE scope=? AND workload_id=? AND generation=?",
                    (scope, workload_id, generation),
                )
            return cursor.rowcount

    def delete(self, scope: str, volume_id: str) -> bool:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        with self._lock:
            self._ensure_open()
            row = self._volume_row(scope, volume_id)
            attached = self.connection.execute(
                "SELECT workload_id FROM attachments WHERE scope=? AND volume_id=?",
                (scope, volume_id),
            ).fetchone()
            if attached is not None:
                raise VolumeConflictError("attached volume cannot be deleted")
            path = Path(row["path"])
            project_id = row["project_id"]
            if self.quota_backend is not None and project_id is not None:
                self.quota_backend.remove(path, int(project_id))
            shutil.rmtree(path)
            self.connection.execute(
                "DELETE FROM volumes WHERE scope=? AND volume_id=?",
                (scope, volume_id),
            )
            return True

    def _snapshot_row(self, snapshot_id: str):
        snapshot_id = self._component(snapshot_id, "snapshot_id")
        row = self.connection.execute(
            "SELECT * FROM snapshots WHERE snapshot_id=?", (snapshot_id,)
        ).fetchone()
        if row is None:
            raise StorageError("snapshot does not exist")
        path = Path(row["archive_path"])
        if path.is_symlink() or not path.is_file():
            raise SnapshotIntegrityError("snapshot archive is missing or unsafe")
        self._assert_within(path, self.snapshots_dir)
        return row

    def _verify_snapshot_archive(self, snapshot: SnapshotRecord) -> Path:
        path = Path(snapshot.archive_path)
        if path.is_symlink() or not path.is_file():
            raise SnapshotIntegrityError("snapshot archive is missing or unsafe")
        self._assert_within(path, self.snapshots_dir)
        size, digest = self._digest_file(path)
        if size != snapshot.size_bytes or digest != snapshot.sha256:
            raise SnapshotIntegrityError("snapshot archive checksum does not match metadata")
        return path

    def create_snapshot(self, scope: str, volume_id: str, snapshot_id: Optional[str] = None) -> SnapshotRecord:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        snapshot_id = self._component(snapshot_id or uuid.uuid4().hex, "snapshot_id")
        with self._lock:
            self._ensure_open()
            volume = self._volume_row(scope, volume_id)
            attached = self.connection.execute(
                "SELECT workload_id FROM attachments WHERE scope=? AND volume_id=?",
                (scope, volume_id),
            ).fetchone()
            if attached is not None:
                raise VolumeConflictError("volume must be detached before snapshot creation")
            volume_path = Path(volume["path"])
            used_bytes = self._directory_size(volume_path)
            if used_bytes > int(volume["capacity_bytes"]):
                raise StorageCapacityError("volume data exceeds its reserved capacity")
            created_at = self._now()
            manifest = {
                "format_version": self.FORMAT_VERSION,
                "scope": scope,
                "volume_id": volume_id,
                "source_node_id": self.node_id,
                "capacity_bytes": int(volume["capacity_bytes"]),
                "used_bytes": used_bytes,
                "created_at": created_at,
            }
            fd, temporary = tempfile.mkstemp(
                prefix=".snapshot-", suffix=".tmp", dir=self.snapshots_dir
            )
            os.close(fd)
            plaintext_path = Path(temporary)
            encrypted_fd, encrypted_name = tempfile.mkstemp(
                prefix=".snapshot-encrypted-", suffix=".tmp", dir=self.snapshots_dir
            )
            os.close(encrypted_fd)
            encrypted_temporary = Path(encrypted_name)
            encrypted_temporary.unlink()
            final_path = self.snapshots_dir / f"{snapshot_id}.tar"
            encryption_key_id = self.active_backup_key_id if self.backup_keyring is not None else None
            if final_path.exists() or final_path.is_symlink():
                plaintext_path.unlink(missing_ok=True)
                raise VolumeConflictError("snapshot ID already exists")
            try:
                with tarfile.open(plaintext_path, "w", format=tarfile.PAX_FORMAT) as archive:
                    raw_manifest = json.dumps(
                        manifest, sort_keys=True, separators=(",", ":")
                    ).encode("utf-8")
                    info = tarfile.TarInfo(self.MANIFEST_NAME)
                    info.size = len(raw_manifest)
                    info.mode = 0o600
                    archive.addfile(info, io.BytesIO(raw_manifest))
                    for root, directories, files in os.walk(
                        volume_path, topdown=True, followlinks=False
                    ):
                        root_path = Path(root)
                        for name in sorted(directories):
                            item = root_path / name
                            if not stat.S_ISDIR(item.lstat().st_mode):
                                raise StorageError("snapshot refuses symlink or special directory entries")
                            relative_name = item.relative_to(volume_path).as_posix()
                            if "\\" in relative_name or ":" in relative_name:
                                raise StorageError("snapshot refuses platform-ambiguous path names")
                            archive.add(item, arcname=relative_name, recursive=False)
                        for name in sorted(files):
                            item = root_path / name
                            if not stat.S_ISREG(item.lstat().st_mode):
                                raise StorageError("snapshot refuses symlink or special file entries")
                            relative_name = item.relative_to(volume_path).as_posix()
                            if "\\" in relative_name or ":" in relative_name:
                                raise StorageError("snapshot refuses platform-ambiguous path names")
                            archive.add(item, arcname=relative_name, recursive=False)
                with plaintext_path.open("r+b") as handle:
                    handle.flush()
                    os.fsync(handle.fileno())
                source_path = plaintext_path
                if encryption_key_id is not None:
                    encrypt_file(
                        plaintext_path, encrypted_temporary,
                        key_id=encryption_key_id,
                        key=self.backup_keyring[encryption_key_id],
                    )
                    source_path = encrypted_temporary
                os.replace(source_path, final_path)
                self._fsync_directory(self.snapshots_dir)
                size_bytes, digest = self._digest_file(final_path)
                self.connection.execute(
                    """
                    INSERT INTO snapshots(
                        snapshot_id,scope,volume_id,source_node_id,archive_path,
                        size_bytes,sha256,created_at,encryption_key_id
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        snapshot_id, scope, volume_id, self.node_id, str(final_path),
                        size_bytes, digest, created_at, encryption_key_id,
                    ),
                )
            except Exception:
                plaintext_path.unlink(missing_ok=True)
                encrypted_temporary.unlink(missing_ok=True)
                final_path.unlink(missing_ok=True)
                raise
            finally:
                plaintext_path.unlink(missing_ok=True)
                encrypted_temporary.unlink(missing_ok=True)
            self.prune_snapshots(scope, volume_id, keep_last=self.max_snapshots_per_volume)
            return self.get_snapshot(snapshot_id)

    def get_snapshot(self, snapshot_id: str) -> SnapshotRecord:
        with self._lock:
            self._ensure_open()
            row = self._snapshot_row(snapshot_id)
            return SnapshotRecord(
                row["snapshot_id"], row["scope"], row["volume_id"],
                row["source_node_id"], row["archive_path"], int(row["size_bytes"]),
                row["sha256"], row["created_at"], row["encryption_key_id"],
            )

    def list_snapshots(self, scope: str, volume_id: Optional[str] = None) -> tuple[SnapshotRecord, ...]:
        scope = self._scope(scope)
        with self._lock:
            self._ensure_open()
            if volume_id is None:
                rows = self.connection.execute(
                    "SELECT snapshot_id FROM snapshots WHERE scope=? ORDER BY created_at DESC",
                    (scope,),
                ).fetchall()
            else:
                volume_id = self._component(volume_id, "volume_id")
                rows = self.connection.execute(
                    """
                    SELECT snapshot_id FROM snapshots
                    WHERE scope=? AND volume_id=? ORDER BY created_at DESC
                    """,
                    (scope, volume_id),
                ).fetchall()
            return tuple(self.get_snapshot(row["snapshot_id"]) for row in rows)

    def prune_snapshots(self, scope: str, volume_id: str, *, keep_last: int) -> int:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        if not isinstance(keep_last, int) or isinstance(keep_last, bool) or keep_last < 1:
            raise ValueError("keep_last must be a positive integer")
        with self._lock:
            rows = self.connection.execute(
                """
                SELECT snapshot_id,archive_path FROM snapshots
                WHERE scope=? AND volume_id=? ORDER BY created_at DESC,snapshot_id DESC
                """,
                (scope, volume_id),
            ).fetchall()
            removed = 0
            for row in rows[keep_last:]:
                path = Path(row["archive_path"])
                if path.is_symlink():
                    raise SnapshotIntegrityError("refusing to prune a symlinked snapshot")
                self._assert_within(path, self.snapshots_dir)
                path.unlink(missing_ok=True)
                self.connection.execute(
                    "DELETE FROM snapshots WHERE snapshot_id=?", (row["snapshot_id"],)
                )
                removed += 1
            return removed

    def delete_snapshot(self, snapshot_id: str) -> bool:
        snapshot_id = self._component(snapshot_id, "snapshot_id")
        with self._lock:
            self._ensure_open()
            row = self.connection.execute(
                "SELECT archive_path FROM snapshots WHERE snapshot_id=?",
                (snapshot_id,),
            ).fetchone()
            if row is None:
                return False
            path = Path(row["archive_path"])
            if path.is_symlink():
                raise SnapshotIntegrityError("refusing to delete a symlinked snapshot")
            self._assert_within(path, self.snapshots_dir)
            path.unlink(missing_ok=True)
            self.connection.execute(
                "DELETE FROM snapshots WHERE snapshot_id=?", (snapshot_id,)
            )
            return True

    def _manifest(self, archive_path: Path) -> dict[str, Any]:
        try:
            with tarfile.open(archive_path, "r:") as archive:
                members = archive.getmembers()
                if not members or members[0].name != self.MANIFEST_NAME:
                    raise SnapshotIntegrityError("archive manifest is missing or misplaced")
                manifest_member = members[0]
                if not manifest_member.isfile() or manifest_member.size > self.MAX_MANIFEST_BYTES:
                    raise SnapshotIntegrityError("archive manifest is invalid")
                handle = archive.extractfile(manifest_member)
                if handle is None:
                    raise SnapshotIntegrityError("archive manifest cannot be read")
                manifest = json.loads(handle.read(self.MAX_MANIFEST_BYTES + 1))
        except (tarfile.TarError, OSError, json.JSONDecodeError) as exc:
            raise SnapshotIntegrityError("snapshot archive is unreadable") from exc
        required = {
            "format_version", "scope", "volume_id", "source_node_id",
            "capacity_bytes", "used_bytes", "created_at",
        }
        if (
            not isinstance(manifest, dict) or set(manifest) != required
            or not isinstance(manifest.get("format_version"), int)
            or isinstance(manifest.get("format_version"), bool)
            or manifest.get("format_version") != self.FORMAT_VERSION
            or not isinstance(manifest.get("scope"), str)
            or not isinstance(manifest.get("volume_id"), str)
            or not isinstance(manifest.get("source_node_id"), str)
            or not isinstance(manifest.get("capacity_bytes"), int)
            or isinstance(manifest.get("capacity_bytes"), bool)
            or not isinstance(manifest.get("used_bytes"), int)
            or isinstance(manifest.get("used_bytes"), bool)
            or manifest["capacity_bytes"] < 1
            or manifest["capacity_bytes"] > self.MAX_ARCHIVE_BYTES
            or manifest["used_bytes"] < 0
            or manifest["used_bytes"] > manifest["capacity_bytes"]
        ):
            raise SnapshotIntegrityError("snapshot manifest fields are invalid")
        return manifest

    def _restore_archive(
        self,
        archive_path: Path,
        expected_sha256: str,
        scope: str,
        new_volume_id: str,
        capacity_bytes: Optional[int] = None,
    ) -> VolumeRecord:
        scope = self._scope(scope)
        new_volume_id = self._component(new_volume_id, "volume_id")
        if archive_path.is_symlink() or not archive_path.is_file():
            raise SnapshotIntegrityError("backup archive is missing or unsafe")
        self._assert_within(archive_path, self.root)
        size, digest = self._digest_file(archive_path)
        if digest != expected_sha256:
            raise SnapshotIntegrityError("backup SHA-256 integrity check failed")
        manifest = self._manifest(archive_path)
        if manifest["scope"] != scope:
            raise SnapshotIntegrityError("backup belongs to a different project scope")
        target_capacity = (
            manifest["capacity_bytes"] if capacity_bytes is None else capacity_bytes
        )
        if (
            not isinstance(target_capacity, int) or isinstance(target_capacity, bool)
            or target_capacity < manifest["capacity_bytes"]
            or target_capacity > self.MAX_ARCHIVE_BYTES
        ):
            raise StorageCapacityError("restore capacity must be at least the source volume capacity")
        if self.quota_backend is not None and target_capacity < 1024:
            raise ValueError("hard XFS quotas require restore capacity of at least 1024")
        with self._lock:
            self._ensure_open()
            self.connection.execute("BEGIN IMMEDIATE")
            if self.connection.execute(
                "SELECT 1 FROM volumes WHERE scope=? AND volume_id=?",
                (scope, new_volume_id),
            ).fetchone():
                self.connection.execute("ROLLBACK")
                raise VolumeConflictError("restore target volume already exists")
            reserved = self.connection.execute(
                "SELECT COALESCE(SUM(capacity_bytes),0) AS total FROM volumes"
            ).fetchone()["total"]
            free = shutil.disk_usage(self.root).free
            if target_capacity > max(0, free - int(reserved)):
                raise StorageCapacityError("insufficient unreserved filesystem capacity for restore")
            target = self._volume_path(scope, new_volume_id)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if target.parent.is_symlink():
                raise StorageError("restore target parent is unsafe")
            self._assert_within(target.parent, self.volumes_dir)
            if target.exists() or target.is_symlink():
                raise VolumeConflictError("restore target path already exists")
            stage = Path(tempfile.mkdtemp(prefix=".restore-", dir=target.parent))
            published = False
            quota_applied = False
            project_id = None
            if self.quota_backend is not None:
                current_id = self.connection.execute(
                    "SELECT COALESCE(MAX(project_id),9999)+1 AS next_id FROM volumes"
                ).fetchone()["next_id"]
                if current_id > 2_147_483_647:
                    self.connection.execute("ROLLBACK")
                    shutil.rmtree(stage, ignore_errors=True)
                    raise StorageCapacityError("XFS project ID space is exhausted")
                project_id = int(current_id)
            try:
                seen = set()
                total = 0
                with tarfile.open(archive_path, "r:") as archive:
                    members = archive.getmembers()
                    if len(members) > self.MAX_ARCHIVE_ENTRIES:
                        raise SnapshotIntegrityError("backup contains too many entries")
                    for member in members[1:]:
                        name = member.name
                        rel = PurePosixPath(name)
                        if (
                            not name or "\\" in name or ":" in name or "\x00" in name
                            or rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts)
                            or name == self.MANIFEST_NAME or name in seen
                        ):
                            raise SnapshotIntegrityError("backup contains an unsafe or duplicate path")
                        seen.add(name)
                        destination = stage.joinpath(*rel.parts)
                        self._assert_within(destination, stage)
                        if member.isdir():
                            destination.mkdir(parents=True, exist_ok=True, mode=0o700)
                            continue
                        if not member.isfile() or member.size < 0:
                            raise SnapshotIntegrityError("backup contains a symlink or unsupported file type")
                        total += member.size
                        if total > target_capacity or total > self.MAX_ARCHIVE_BYTES:
                            raise StorageCapacityError("backup contents exceed restore capacity")
                        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                        source = archive.extractfile(member)
                        if source is None:
                            raise SnapshotIntegrityError("backup file content is unavailable")
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                        if hasattr(os, "O_NOFOLLOW"):
                            flags |= os.O_NOFOLLOW
                        descriptor = os.open(destination, flags, 0o600)
                        try:
                            with os.fdopen(descriptor, "wb") as output:
                                remaining = member.size
                                while remaining:
                                    chunk = source.read(min(1024 * 1024, remaining))
                                    if not chunk:
                                        raise SnapshotIntegrityError("backup file is truncated")
                                    output.write(chunk)
                                    remaining -= len(chunk)
                                output.flush()
                                os.fsync(output.fileno())
                        except Exception:
                            try:
                                os.close(descriptor)
                            except OSError:
                                pass
                            raise
                        safe_mode = 0o600 | (member.mode & 0o111)
                        os.chmod(destination, safe_mode)
                if total != manifest["used_bytes"]:
                    raise SnapshotIntegrityError("backup contents do not match manifest size")
                for directory_root, _, _ in os.walk(stage, topdown=False):
                    self._fsync_directory(Path(directory_root))
                if self.quota_backend is not None:
                    self.quota_backend.apply(stage, project_id, target_capacity)
                    quota_applied = True
                    if not self.quota_backend.verify(stage, project_id, target_capacity):
                        raise StorageError("restored volume hard quota could not be verified")
                os.replace(stage, target)
                published = True
                self._fsync_directory(target.parent)
                self.connection.execute(
                    """
                    INSERT INTO volumes(
                        scope,volume_id,node_id,path,capacity_bytes,created_at,project_id
                    ) VALUES(?,?,?,?,?,?,?)
                    """,
                    (
                        scope, new_volume_id, self.node_id, str(target),
                        target_capacity, self._now(), project_id,
                    ),
                )
                self.connection.execute("COMMIT")
            except Exception:
                self.connection.execute("ROLLBACK")
                if quota_applied and self.quota_backend is not None and project_id is not None:
                    quota_path = target if published else stage
                    if quota_path.exists():
                        self.quota_backend.remove(quota_path, project_id)
                if published:
                    shutil.rmtree(target, ignore_errors=True)
                else:
                    shutil.rmtree(stage, ignore_errors=True)
                raise
            return self.get_volume(scope, new_volume_id)

    def restore_snapshot(
        self, snapshot_id: str, new_volume_id: str, *, capacity_bytes: Optional[int] = None
    ) -> VolumeRecord:
        record = self.get_snapshot(snapshot_id)
        archive = self._verify_snapshot_archive(record)
        if record.encryption_key_id is None:
            if self.backup_keyring is not None:
                raise BackupEncryptionError(
                    "plaintext snapshots are rejected when storage encryption is enabled"
                )
            return self._restore_archive(
                archive, record.sha256, record.scope, new_volume_id, capacity_bytes,
            )
        if self.backup_keyring is None:
            raise BackupEncryptionError("snapshot decryption keyring is not configured")
        fd, temporary = tempfile.mkstemp(
            prefix=".snapshot-restore-", suffix=".tar", dir=self.imports_dir
        )
        os.close(fd)
        Path(temporary).unlink()
        try:
            key_id = decrypt_file(
                archive, Path(temporary), keyring=self.backup_keyring,
                max_plaintext_bytes=self.MAX_ARCHIVE_BYTES,
            )
            if key_id != record.encryption_key_id:
                raise SnapshotIntegrityError("snapshot encryption key metadata mismatch")
            _, plaintext_digest = self._digest_file(Path(temporary))
            return self._restore_archive(
                Path(temporary), plaintext_digest, record.scope,
                new_volume_id, capacity_bytes,
            )
        finally:
            Path(temporary).unlink(missing_ok=True)

    def create_backup(self, snapshot_id: str, backup_id: Optional[str] = None) -> BackupRecord:
        backup_id = self._component(backup_id or uuid.uuid4().hex, "backup_id")
        snapshot = self.get_snapshot(snapshot_id)
        source = self._verify_snapshot_archive(snapshot)
        plaintext_snapshot = None
        if snapshot.encryption_key_id is not None:
            if self.backup_keyring is None:
                raise BackupEncryptionError("snapshot decryption keyring is not configured")
            fd, plaintext_name = tempfile.mkstemp(
                prefix=".snapshot-backup-plain-", suffix=".tar", dir=self.imports_dir
            )
            os.close(fd)
            plaintext_snapshot = Path(plaintext_name)
            plaintext_snapshot.unlink()
            try:
                key_id = decrypt_file(
                    source, plaintext_snapshot, keyring=self.backup_keyring,
                    max_plaintext_bytes=self.MAX_ARCHIVE_BYTES,
                )
                if key_id != snapshot.encryption_key_id:
                    raise SnapshotIntegrityError("snapshot encryption key metadata mismatch")
                source = plaintext_snapshot
            except Exception:
                plaintext_snapshot.unlink(missing_ok=True)
                raise
        try:
            with self._lock:
                self._ensure_open()
                if self.connection.execute(
                    "SELECT 1 FROM backups WHERE backup_id=?", (backup_id,)
                ).fetchone():
                    raise VolumeConflictError("backup ID already exists")
                if snapshot.encryption_key_id is None:
                    source_size, source_digest = self._digest_file(source)
                    if source_digest != snapshot.sha256 or source_size != snapshot.size_bytes:
                        raise SnapshotIntegrityError("snapshot changed while creating backup")
                else:
                    # The encrypted source archive was authenticated during decryption.
                    source_size, source_digest = self._digest_file(Path(snapshot.archive_path))
                    if source_digest != snapshot.sha256 or source_size != snapshot.size_bytes:
                        raise SnapshotIntegrityError("snapshot changed while creating backup")
                fd, temporary = tempfile.mkstemp(
                    prefix=".backup-", suffix=".tmp", dir=self.backups_dir
                )
                os.close(fd)
                final_path = self.backups_dir / f"{backup_id}.tar"
                encryption_key_id = None
                try:
                    if self.backup_keyring is not None:
                        Path(temporary).unlink()
                        encryption_key_id = self.active_backup_key_id
                        encrypt_file(
                            source, Path(temporary), key_id=encryption_key_id,
                            key=self.backup_keyring[encryption_key_id],
                        )
                    else:
                        shutil.copyfile(source, temporary)
                        with open(temporary, "r+b") as handle:
                            handle.flush()
                            os.fsync(handle.fileno())
                    size, digest = self._digest_file(Path(temporary))
                    os.replace(temporary, final_path)
                    self._fsync_directory(self.backups_dir)
                    created_at = self._now()
                    self.connection.execute(
                        """
                        INSERT INTO backups(
                            backup_id,scope,volume_id,source_node_id,archive_path,
                            size_bytes,sha256,created_at,encryption_key_id
                        ) VALUES(?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            backup_id, snapshot.scope, snapshot.volume_id,
                            snapshot.source_node_id, str(final_path), size, digest,
                            created_at, encryption_key_id,
                        ),
                    )
                except Exception:
                    Path(temporary).unlink(missing_ok=True)
                    final_path.unlink(missing_ok=True)
                    raise
                self.prune_backups(
                    snapshot.scope, snapshot.volume_id,
                    keep_last=self.max_backups_per_volume,
                )
                return self.get_backup(backup_id)
        finally:
            if plaintext_snapshot is not None:
                plaintext_snapshot.unlink(missing_ok=True)

    def get_backup(self, backup_id: str) -> BackupRecord:
        backup_id = self._component(backup_id, "backup_id")
        with self._lock:
            self._ensure_open()
            row = self.connection.execute(
                "SELECT * FROM backups WHERE backup_id=?", (backup_id,)
            ).fetchone()
            if row is None:
                raise StorageError("backup does not exist")
            path = Path(row["archive_path"])
            if path.is_symlink() or not path.is_file():
                raise SnapshotIntegrityError("backup archive is missing or unsafe")
            self._assert_within(path, self.backups_dir)
            actual_size, actual_digest = self._digest_file(path)
            if actual_size != int(row["size_bytes"]) or actual_digest != row["sha256"]:
                raise SnapshotIntegrityError("backup archive checksum does not match its metadata")
            stored_key_id = row["encryption_key_id"]
            try:
                actual_key_id = encrypted_backup_key_id(path) if is_encrypted_backup(path) else None
            except BackupEncryptionError as exc:
                raise SnapshotIntegrityError("backup encryption metadata is malformed") from exc
            if actual_key_id != stored_key_id:
                raise SnapshotIntegrityError("backup encryption metadata does not match the archive")
            return BackupRecord(
                row["backup_id"], row["scope"], row["volume_id"],
                row["source_node_id"], row["archive_path"], int(row["size_bytes"]),
                row["sha256"], row["created_at"], row["encryption_key_id"],
            )

    def list_backups(
        self, scope: str, volume_id: Optional[str] = None
    ) -> tuple[BackupRecord, ...]:
        scope = self._scope(scope)
        with self._lock:
            self._ensure_open()
            if volume_id is None:
                rows = self.connection.execute(
                    "SELECT backup_id FROM backups WHERE scope=? ORDER BY created_at DESC",
                    (scope,),
                ).fetchall()
            else:
                volume_id = self._component(volume_id, "volume_id")
                rows = self.connection.execute(
                    """
                    SELECT backup_id FROM backups
                    WHERE scope=? AND volume_id=? ORDER BY created_at DESC
                    """,
                    (scope, volume_id),
                ).fetchall()
            return tuple(self.get_backup(row["backup_id"]) for row in rows)

    def import_backup(
        self,
        source_path: str,
        backup_id: str,
        *,
        expected_sha256: str,
        scope: str,
    ) -> BackupRecord:
        backup_id = self._component(backup_id, "backup_id")
        scope = self._scope(scope)
        if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
            raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
        source = Path(source_path).expanduser().absolute()
        if source.is_symlink() or not source.is_file():
            raise SnapshotIntegrityError("import source must be a regular non-symlink file")
        # AES-GCM adds a bounded header and tag around the plaintext tar.
        if source.stat().st_size > self.MAX_ARCHIVE_BYTES + 128:
            raise SnapshotIntegrityError("imported backup exceeds the maximum archive size")
        size, digest = self._digest_file(source)
        if digest != expected_sha256:
            raise SnapshotIntegrityError("imported backup SHA-256 integrity check failed")
        encrypted = is_encrypted_backup(source)
        encryption_key_id = None
        plaintext_temporary = None
        manifest_source = source
        try:
            if encrypted:
                if self.backup_keyring is None:
                    raise BackupEncryptionError(
                        "encrypted backup cannot be imported without its keyring"
                    )
                fd, plaintext_temporary = tempfile.mkstemp(
                    prefix=".backup-decrypt-", suffix=".tar", dir=self.imports_dir
                )
                os.close(fd)
                Path(plaintext_temporary).unlink()
                encryption_key_id = decrypt_file(
                    source,
                    Path(plaintext_temporary),
                    keyring=self.backup_keyring,
                    max_plaintext_bytes=self.MAX_ARCHIVE_BYTES,
                )
                manifest_source = Path(plaintext_temporary)
            elif self.backup_keyring is not None:
                raise BackupEncryptionError(
                    "plaintext backups are rejected when backup encryption is enabled"
                )
            manifest = self._manifest(manifest_source)
            if manifest["scope"] != scope:
                raise SnapshotIntegrityError("backup belongs to a different project scope")
            with self._lock:
                self._ensure_open()
                if self.connection.execute(
                    "SELECT 1 FROM backups WHERE backup_id=?", (backup_id,)
                ).fetchone():
                    raise VolumeConflictError("backup ID already exists")
                final_path = self.backups_dir / f"{backup_id}.tar"
                fd, temporary = tempfile.mkstemp(prefix=".import-", suffix=".tmp", dir=self.backups_dir)
                os.close(fd)
                try:
                    shutil.copyfile(source, temporary)
                    with open(temporary, "r+b") as handle:
                        handle.flush()
                        os.fsync(handle.fileno())
                    copied_size, copied_digest = self._digest_file(Path(temporary))
                    if copied_size != size or copied_digest != digest:
                        raise SnapshotIntegrityError("backup changed during import")
                    os.replace(temporary, final_path)
                    self._fsync_directory(self.backups_dir)
                    created_at = self._now()
                    self.connection.execute(
                        """
                        INSERT INTO backups(
                            backup_id,scope,volume_id,source_node_id,archive_path,
                            size_bytes,sha256,created_at,encryption_key_id
                        ) VALUES(?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            backup_id, scope, manifest["volume_id"], manifest["source_node_id"],
                            str(final_path), size, digest, created_at, encryption_key_id,
                        ),
                    )
                except Exception:
                    Path(temporary).unlink(missing_ok=True)
                    final_path.unlink(missing_ok=True)
                    raise
                self.prune_backups(scope, manifest["volume_id"], keep_last=self.max_backups_per_volume)
                return self.get_backup(backup_id)
        finally:
            if plaintext_temporary is not None:
                Path(plaintext_temporary).unlink(missing_ok=True)

    def import_backup_file(
        self,
        filename: str,
        backup_id: str,
        *,
        expected_sha256: str,
        scope: str,
    ) -> BackupRecord:
        filename = self._component(filename, "filename")
        source = self.imports_dir / filename
        if source.suffix != ".tar":
            raise ValueError("backup import filename must end in .tar")
        self._assert_within(source, self.imports_dir)
        return self.import_backup(
            str(source), backup_id, expected_sha256=expected_sha256, scope=scope
        )

    def restore_backup(
        self, backup_id: str, new_volume_id: str, *, capacity_bytes: Optional[int] = None
    ) -> VolumeRecord:
        backup = self.get_backup(backup_id)
        archive = Path(backup.archive_path)
        if backup.encryption_key_id is None:
            if self.backup_keyring is not None:
                raise BackupEncryptionError(
                    "plaintext backups are rejected when backup encryption is enabled"
                )
            return self._restore_archive(
                archive, backup.sha256, backup.scope, new_volume_id, capacity_bytes,
            )
        if self.backup_keyring is None:
            raise BackupEncryptionError("backup decryption keyring is not configured")
        fd, temporary = tempfile.mkstemp(
            prefix=".backup-restore-", suffix=".tar", dir=self.imports_dir
        )
        os.close(fd)
        Path(temporary).unlink()
        try:
            key_id = decrypt_file(
                archive, Path(temporary), keyring=self.backup_keyring,
                max_plaintext_bytes=self.MAX_ARCHIVE_BYTES,
            )
            if key_id != backup.encryption_key_id:
                raise SnapshotIntegrityError("backup encryption key metadata mismatch")
            _, plaintext_digest = self._digest_file(Path(temporary))
            return self._restore_archive(
                Path(temporary), plaintext_digest, backup.scope,
                new_volume_id, capacity_bytes,
            )
        finally:
            Path(temporary).unlink(missing_ok=True)

    def _recover_backup_rotations(self) -> None:
        """Finish interrupted per-file rotations before serving backup records."""
        rows = self.connection.execute(
            "SELECT * FROM backup_rotation_journal ORDER BY backup_id"
        ).fetchall()
        for row in rows:
            backup = self.connection.execute(
                "SELECT archive_path FROM backups WHERE backup_id=?", (row["backup_id"],)
            ).fetchone()
            temporary = Path(row["temporary_path"])
            if backup is None:
                temporary.unlink(missing_ok=True)
                self.connection.execute(
                    "DELETE FROM backup_rotation_journal WHERE backup_id=?",
                    (row["backup_id"],),
                )
                continue
            final_path = Path(backup["archive_path"])
            self._assert_within(final_path, self.backups_dir)
            self._assert_within(temporary, self.backups_dir)
            candidate = temporary if temporary.exists() else final_path
            if not candidate.is_file() or candidate.is_symlink():
                raise BackupEncryptionError(
                    f"cannot recover interrupted backup key rotation: {row['backup_id']}"
                )
            size, digest = self._digest_file(candidate)
            if size != row["new_size_bytes"] or digest != row["new_sha256"]:
                raise BackupEncryptionError(
                    f"rotated backup checksum mismatch during recovery: {row['backup_id']}"
                )
            if candidate == temporary:
                os.replace(temporary, final_path)
                self._fsync_directory(self.backups_dir)
            self.connection.execute(
                "UPDATE backups SET size_bytes=?,sha256=?,encryption_key_id=? WHERE backup_id=?",
                (size, digest, row["new_key_id"], row["backup_id"]),
            )
            self.connection.execute(
                "DELETE FROM backup_rotation_journal WHERE backup_id=?",
                (row["backup_id"],),
            )
        # Remove only unjournaled regular temporary files left by a crash
        # before the journal transaction committed. Never follow symlinks.
        journaled = {
            str(row["temporary_path"])
            for row in self.connection.execute(
                "SELECT temporary_path FROM backup_rotation_journal"
            ).fetchall()
        }
        for orphan in self.backups_dir.glob(".rotate-*.tmp"):
            if str(orphan) in journaled:
                continue
            if orphan.is_symlink():
                raise BackupEncryptionError(
                    "refusing to clean a symlinked backup rotation temporary file"
                )
            if orphan.is_file():
                orphan.unlink()

    def _recover_snapshot_rotations(self) -> None:
        """Finish interrupted snapshot-key rotations before serving snapshot records."""
        rows = self.connection.execute(
            "SELECT * FROM snapshot_rotation_journal ORDER BY snapshot_id"
        ).fetchall()
        for row in rows:
            snapshot = self.connection.execute(
                "SELECT archive_path FROM snapshots WHERE snapshot_id=?",
                (row["snapshot_id"],),
            ).fetchone()
            temporary = Path(row["temporary_path"])
            if snapshot is None:
                temporary.unlink(missing_ok=True)
                self.connection.execute(
                    "DELETE FROM snapshot_rotation_journal WHERE snapshot_id=?",
                    (row["snapshot_id"],),
                )
                continue
            final_path = Path(snapshot["archive_path"])
            self._assert_within(final_path, self.snapshots_dir)
            self._assert_within(temporary, self.snapshots_dir)
            candidate = temporary if temporary.exists() else final_path
            if not candidate.is_file() or candidate.is_symlink():
                raise BackupEncryptionError(
                    f"cannot recover interrupted snapshot key rotation: {row['snapshot_id']}"
                )
            size, digest = self._digest_file(candidate)
            if size != row["new_size_bytes"] or digest != row["new_sha256"]:
                raise BackupEncryptionError(
                    f"rotated snapshot checksum mismatch during recovery: {row['snapshot_id']}"
                )
            if candidate == temporary:
                os.replace(temporary, final_path)
                self._fsync_directory(self.snapshots_dir)
            self.connection.execute(
                "UPDATE snapshots SET size_bytes=?,sha256=?,encryption_key_id=? "
                "WHERE snapshot_id=?",
                (size, digest, row["new_key_id"], row["snapshot_id"]),
            )
            self.connection.execute(
                "DELETE FROM snapshot_rotation_journal WHERE snapshot_id=?",
                (row["snapshot_id"],),
            )
        journaled = {
            str(row["temporary_path"])
            for row in self.connection.execute(
                "SELECT temporary_path FROM snapshot_rotation_journal"
            ).fetchall()
        }
        for orphan in self.snapshots_dir.glob(".rotate-snapshot-*.tmp"):
            if str(orphan) in journaled:
                continue
            if orphan.is_symlink():
                raise BackupEncryptionError(
                    "refusing to clean a symlinked snapshot rotation temporary file"
                )
            if orphan.is_file():
                orphan.unlink()

    def rotate_snapshot_encryption_key(self, new_key_id: str, new_key: bytes) -> int:
        """Encrypt or re-encrypt every retained snapshot with a new key."""
        if self.backup_keyring is None:
            raise BackupEncryptionError("storage encryption must be enabled before snapshot key rotation")
        updated = validate_keyring({new_key_id: new_key})
        with self._lock:
            self._ensure_open()
            existing_key = self.backup_keyring.get(new_key_id)
            if existing_key is not None and not hmac.compare_digest(existing_key, new_key):
                raise BackupEncryptionError(
                    "snapshot rotation cannot reuse a key ID with different key material"
                )
            self.backup_keyring.update(updated)
            rows = self.connection.execute(
                "SELECT snapshot_id,archive_path,encryption_key_id,size_bytes,sha256 "
                "FROM snapshots ORDER BY created_at,snapshot_id"
            ).fetchall()
            rotated = 0
            for row in rows:
                snapshot_id = row["snapshot_id"]
                source = Path(row["archive_path"])
                if source.is_symlink() or not source.is_file():
                    raise BackupEncryptionError(
                        f"snapshot file is missing or unsafe: {snapshot_id}"
                    )
                self._assert_within(source, self.snapshots_dir)
                source_size, source_digest = self._digest_file(source)
                if (
                    source_size != int(row["size_bytes"])
                    or source_digest != row["sha256"]
                ):
                    raise SnapshotIntegrityError(
                        f"snapshot checksum mismatch before key rotation: {snapshot_id}"
                    )
                fd, plaintext_name = tempfile.mkstemp(
                    prefix=".rotate-snapshot-plain-", suffix=".tar", dir=self.imports_dir
                )
                os.close(fd)
                plaintext = Path(plaintext_name)
                plaintext.unlink()
                encrypted_temp = self.snapshots_dir / f".rotate-snapshot-{snapshot_id}.tmp"
                journaled = False
                try:
                    if row["encryption_key_id"] is None:
                        shutil.copyfile(source, plaintext)
                    else:
                        source_key_id = decrypt_file(
                            source, plaintext, keyring=self.backup_keyring,
                            max_plaintext_bytes=self.MAX_ARCHIVE_BYTES,
                        )
                        if source_key_id != row["encryption_key_id"]:
                            raise SnapshotIntegrityError(
                                f"snapshot encryption key metadata mismatch: {snapshot_id}"
                            )
                    encrypt_file(
                        plaintext, encrypted_temp, key_id=new_key_id, key=new_key
                    )
                    new_size, new_digest = self._digest_file(encrypted_temp)
                    self.connection.execute(
                        """
                        INSERT OR REPLACE INTO snapshot_rotation_journal(
                            snapshot_id,temporary_path,new_key_id,new_size_bytes,new_sha256
                        ) VALUES(?,?,?,?,?)
                        """,
                        (snapshot_id, str(encrypted_temp), new_key_id, new_size, new_digest),
                    )
                    self.connection.commit()
                    journaled = True
                    os.replace(encrypted_temp, source)
                    self._fsync_directory(self.snapshots_dir)
                    self.connection.execute(
                        "UPDATE snapshots SET size_bytes=?,sha256=?,encryption_key_id=? "
                        "WHERE snapshot_id=?",
                        (new_size, new_digest, new_key_id, snapshot_id),
                    )
                    self.connection.execute(
                        "DELETE FROM snapshot_rotation_journal WHERE snapshot_id=?",
                        (snapshot_id,),
                    )
                    self.connection.commit()
                    journaled = False
                    rotated += 1
                finally:
                    plaintext.unlink(missing_ok=True)
                    if not journaled:
                        encrypted_temp.unlink(missing_ok=True)
            self.active_backup_key_id = new_key_id
            return rotated

    def rotate_backup_encryption_key(self, new_key_id: str, new_key: bytes) -> int:
        """Re-encrypt every retained backup with a new key, journaling each file."""
        if self.backup_keyring is None:
            raise BackupEncryptionError("backup encryption must be enabled before key rotation")
        updated = validate_keyring({new_key_id: new_key})
        with self._lock:
            self._ensure_open()
            existing_key = self.backup_keyring.get(new_key_id)
            if existing_key is not None and not hmac.compare_digest(existing_key, new_key):
                raise BackupEncryptionError(
                    "backup rotation cannot reuse a key ID with different key material"
                )
            self.backup_keyring.update(updated)
            rows = self.connection.execute(
                "SELECT backup_id,archive_path,encryption_key_id FROM backups "
                "ORDER BY created_at,backup_id"
            ).fetchall()
            rotated = 0
            for row in rows:
                backup_id = row["backup_id"]
                source = Path(row["archive_path"])
                if source.is_symlink() or not source.is_file():
                    raise BackupEncryptionError(f"backup file is missing or unsafe: {backup_id}")
                self._assert_within(source, self.backups_dir)
                fd, plaintext_name = tempfile.mkstemp(
                    prefix=".rotate-plain-", suffix=".tar", dir=self.imports_dir
                )
                os.close(fd)
                plaintext = Path(plaintext_name)
                plaintext.unlink()
                encrypted_temp = self.backups_dir / f".rotate-{backup_id}.tmp"
                journaled = False
                try:
                    if row["encryption_key_id"] is None:
                        shutil.copyfile(source, plaintext)
                    else:
                        source_key_id = decrypt_file(
                            source, plaintext, keyring=self.backup_keyring,
                            max_plaintext_bytes=self.MAX_ARCHIVE_BYTES,
                        )
                        if source_key_id != row["encryption_key_id"]:
                            raise BackupEncryptionError(
                                f"backup encryption key metadata mismatch: {backup_id}"
                            )
                    encrypt_file(
                        plaintext, encrypted_temp, key_id=new_key_id, key=new_key
                    )
                    new_size, new_digest = self._digest_file(encrypted_temp)
                    self.connection.execute(
                        """
                        INSERT OR REPLACE INTO backup_rotation_journal(
                            backup_id,temporary_path,new_key_id,new_size_bytes,new_sha256
                        ) VALUES(?,?,?,?,?)
                        """,
                        (backup_id, str(encrypted_temp), new_key_id, new_size, new_digest),
                    )
                    self.connection.commit()
                    journaled = True
                    os.replace(encrypted_temp, source)
                    self._fsync_directory(self.backups_dir)
                    self.connection.execute(
                        "UPDATE backups SET size_bytes=?,sha256=?,encryption_key_id=? "
                        "WHERE backup_id=?",
                        (new_size, new_digest, new_key_id, backup_id),
                    )
                    self.connection.execute(
                        "DELETE FROM backup_rotation_journal WHERE backup_id=?", (backup_id,)
                    )
                    self.connection.commit()
                    journaled = False
                    rotated += 1
                finally:
                    plaintext.unlink(missing_ok=True)
                    if not journaled:
                        encrypted_temp.unlink(missing_ok=True)
            self.active_backup_key_id = new_key_id
            return rotated

    def prune_backups(self, scope: str, volume_id: str, *, keep_last: int) -> int:
        scope = self._scope(scope)
        volume_id = self._component(volume_id, "volume_id")
        if not isinstance(keep_last, int) or isinstance(keep_last, bool) or keep_last < 1:
            raise ValueError("keep_last must be a positive integer")
        with self._lock:
            rows = self.connection.execute(
                """
                SELECT backup_id,archive_path FROM backups
                WHERE scope=? AND volume_id=? ORDER BY created_at DESC,backup_id DESC
                """,
                (scope, volume_id),
            ).fetchall()
            removed = 0
            for row in rows[keep_last:]:
                path = Path(row["archive_path"])
                if path.is_symlink():
                    raise SnapshotIntegrityError("refusing to prune a symlinked backup")
                self._assert_within(path, self.backups_dir)
                path.unlink(missing_ok=True)
                self.connection.execute(
                    "DELETE FROM backups WHERE backup_id=?", (row["backup_id"],)
                )
                removed += 1
            return removed

    def delete_backup(self, backup_id: str) -> bool:
        backup_id = self._component(backup_id, "backup_id")
        with self._lock:
            self._ensure_open()
            row = self.connection.execute(
                "SELECT archive_path FROM backups WHERE backup_id=?", (backup_id,)
            ).fetchone()
            if row is None:
                return False
            path = Path(row["archive_path"])
            if path.is_symlink():
                raise SnapshotIntegrityError("refusing to delete a symlinked backup")
            self._assert_within(path, self.backups_dir)
            path.unlink(missing_ok=True)
            self.connection.execute("DELETE FROM backups WHERE backup_id=?", (backup_id,))
            return True

    def _ensure_open(self) -> None:
        if self._closed:
            raise StorageError("storage provider is closed")

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self.connection.close()
                self._closed = True
