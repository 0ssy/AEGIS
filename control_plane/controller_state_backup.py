"""Encrypted snapshot of AEGIS fleet membership and desired/actual controller state.

This backup complements the PKI backup. It includes the persistent node registry,
the SQLite state repository (desired/actual state and command outbox/acknowledgement
records), and the durable scheduler database (controller epoch/lease, workload
leases, and dispatch records). It does not include node-local command inboxes,
container images, persistent-volume data, or external runtime state.
"""
from __future__ import annotations

from io import BytesIO
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
from typing import Final
import zipfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .node_store import NodeStateStore, PersistentNodeRegistry
from .state_store import SQLiteStateRepository
from .durable_scheduler import DurableSchedulerStore


class ControllerStateBackupError(RuntimeError):
    """Controller state backup is invalid or cannot be restored safely."""


_MAGIC: Final[bytes] = b"AEGIS-CONTROLLER-STATE\x01"
_SALT_BYTES: Final[int] = 16
_NONCE_BYTES: Final[int] = 12
_KEY_BYTES: Final[int] = 32
_ITERATIONS: Final[int] = 600_000
_MAX_BACKUP_BYTES: Final[int] = 256 * 1024 * 1024
_FILES: Final[tuple[str, ...]] = (
    "nodes.json", "desired-state.sqlite", "scheduler.sqlite",
)


def _derive_key(passphrase: bytes, salt: bytes) -> bytes:
    if not isinstance(passphrase, bytes) or len(passphrase) < 16:
        raise ValueError("backup passphrase must contain at least 16 bytes")
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=_KEY_BYTES,
        salt=salt,
        iterations=_ITERATIONS,
    ).derive(passphrase)


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def create_controller_state_backup(
    node_registry: PersistentNodeRegistry,
    state_repository: SQLiteStateRepository,
    scheduler_store: DurableSchedulerStore,
    *,
    passphrase: bytes,
) -> bytes:
    """Create an authenticated encrypted snapshot under a fixed lock order.

    The registry, desired-state, and scheduler locks are acquired in a fixed
    order. Each store is snapshotted coherently (the registry from its locked
    in-memory snapshot and each SQLite database with its online backup API).
    These independent stores do not share a cross-database transaction: the
    caller must quiesce deployments, reconciliation, and fleet mutations for
    the duration of this call to obtain a globally aligned recovery point.
    """
    if not isinstance(node_registry, PersistentNodeRegistry):
        raise TypeError("node_registry must be a PersistentNodeRegistry")
    if not isinstance(state_repository, SQLiteStateRepository):
        raise TypeError("state_repository must be a SQLiteStateRepository")
    if not isinstance(scheduler_store, DurableSchedulerStore):
        raise TypeError("scheduler_store must be a DurableSchedulerStore")
    if not isinstance(passphrase, bytes) or len(passphrase) < 16:
        raise ValueError("backup passphrase must contain at least 16 bytes")

    with tempfile.TemporaryDirectory(prefix="aegis-controller-state-") as temporary:
        root = Path(temporary)
        nodes_path = root / "nodes.json"
        database_path = root / "desired-state.sqlite"
        scheduler_path = root / "scheduler.sqlite"
        node_store = NodeStateStore(nodes_path)

        # Fixed backup lock order: fleet registry -> desired-state repository
        # -> scheduler store. This avoids lock inversion and stabilizes each
        # store, but callers must quiesce cross-store workflows for a globally
        # aligned recovery point.
        with node_registry._lock:
            with state_repository._lock:
                with scheduler_store._lock:
                    node_store.save(node_registry._registry)
                    destination = sqlite3.connect(str(database_path))
                    try:
                        state_repository._db.backup(destination)
                        destination.commit()
                    finally:
                        destination.close()
                    scheduler_destination = sqlite3.connect(str(scheduler_path))
                    try:
                        scheduler_store.connection.backup(scheduler_destination)
                        scheduler_destination.commit()
                    finally:
                        scheduler_destination.close()

        plaintext_buffer = BytesIO()
        with zipfile.ZipFile(
            plaintext_buffer, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for name in _FILES:
                archive.write(root / name, arcname=name)
        plaintext = plaintext_buffer.getvalue()
        if len(plaintext) > _MAX_BACKUP_BYTES:
            raise ControllerStateBackupError(
                "controller state backup exceeds the maximum supported size"
            )

        salt = os.urandom(_SALT_BYTES)
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = AESGCM(_derive_key(passphrase, salt)).encrypt(
            nonce, plaintext, _MAGIC
        )
        return _MAGIC + salt + nonce + ciphertext


def restore_controller_state_backup(
    backup: bytes,
    destination: str | os.PathLike[str],
    *,
    passphrase: bytes,
) -> Path:
    """Restore into a new directory, validating both stores before publication."""
    if not isinstance(backup, bytes) or len(backup) > _MAX_BACKUP_BYTES + 1024:
        raise ControllerStateBackupError(
            "controller state backup is missing or exceeds the maximum size"
        )
    minimum = len(_MAGIC) + _SALT_BYTES + _NONCE_BYTES + 16
    if not backup.startswith(_MAGIC) or len(backup) < minimum:
        raise ControllerStateBackupError("controller state backup header is invalid")
    if not isinstance(passphrase, bytes) or len(passphrase) < 16:
        raise ValueError("backup passphrase must contain at least 16 bytes")

    offset = len(_MAGIC)
    salt = backup[offset:offset + _SALT_BYTES]
    nonce_start = offset + _SALT_BYTES
    nonce = backup[nonce_start:nonce_start + _NONCE_BYTES]
    ciphertext = backup[nonce_start + _NONCE_BYTES:]
    try:
        plaintext = AESGCM(_derive_key(passphrase, salt)).decrypt(
            nonce, ciphertext, _MAGIC
        )
    except InvalidTag as exc:
        raise ControllerStateBackupError(
            "controller state backup authentication failed"
        ) from exc
    if len(plaintext) > _MAX_BACKUP_BYTES:
        raise ControllerStateBackupError(
            "controller state backup expands beyond the maximum size"
        )

    requested = Path(destination).expanduser()
    if requested.is_symlink():
        raise ControllerStateBackupError(
            "controller state restore destination must not be a symbolic link"
        )
    target = requested.resolve()
    if target.exists():
        raise ControllerStateBackupError(
            "controller state restore destination already exists"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(
        prefix=f".{target.name}.restore-", dir=target.parent
    ))
    published = False
    try:
        try:
            with zipfile.ZipFile(BytesIO(plaintext), "r") as archive:
                infos = archive.infolist()
                names = [item.filename for item in infos]
                if len(names) != len(_FILES) or set(names) != set(_FILES):
                    raise ControllerStateBackupError(
                        "controller state backup manifest is incomplete or unexpected"
                    )
                total = 0
                for info in infos:
                    mode = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (
                        0, stat.S_IFREG
                    ) or info.is_dir():
                        raise ControllerStateBackupError(
                            "controller state backup contains an unsafe filesystem entry"
                        )
                    total += info.file_size
                    if info.file_size < 0 or total > _MAX_BACKUP_BYTES:
                        raise ControllerStateBackupError(
                            "controller state backup expands beyond the maximum size"
                        )
                    data = archive.read(info)
                    if len(data) != info.file_size:
                        raise ControllerStateBackupError(
                            "controller state backup entry length is inconsistent"
                        )
                    output = stage / info.filename
                    with output.open("xb") as handle:
                        handle.write(data)
                        handle.flush()
                        os.fsync(handle.fileno())
        except (zipfile.BadZipFile, OSError, KeyError) as exc:
            if isinstance(exc, ControllerStateBackupError):
                raise
            raise ControllerStateBackupError(
                "controller state backup archive is malformed"
            ) from exc

        os.chmod(stage / "nodes.json", 0o600)
        os.chmod(stage / "desired-state.sqlite", 0o600)
        # Validate the fleet schema and every restored node record before the
        # backup is made visible to an operator.
        NodeStateStore(stage / "nodes.json").load()
        database = sqlite3.connect(str(stage / "desired-state.sqlite"))
        try:
            result = database.execute("PRAGMA integrity_check").fetchone()
            if result is None or result[0] != "ok":
                raise ControllerStateBackupError(
                    "desired-state database failed its integrity check"
                )
            tables = {
                row[0] for row in database.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if not {
                "aegis_state_scope", "aegis_resource_state",
                "aegis_command_outbox", "agent_acknowledgement", "node_heartbeat",
            }.issubset(tables):
                raise ControllerStateBackupError(
                    "desired-state database is missing required controller tables"
                )
        finally:
            database.close()

        scheduler_database = sqlite3.connect(str(stage / "scheduler.sqlite"))
        try:
            result = scheduler_database.execute("PRAGMA integrity_check").fetchone()
            if result is None or result[0] != "ok":
                raise ControllerStateBackupError(
                    "scheduler database failed its integrity check"
                )
            scheduler_tables = {
                row[0] for row in scheduler_database.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if not {
                "controller_lease", "workload_lease", "dispatch_record",
            }.issubset(scheduler_tables):
                raise ControllerStateBackupError(
                    "scheduler database is missing required controller tables"
                )
        finally:
            scheduler_database.close()

        os.chmod(stage, 0o700)
        _fsync_directory(stage)
        os.replace(stage, target)
        published = True
        _fsync_directory(target.parent)
        return target
    finally:
        if not published:
            shutil.rmtree(stage, ignore_errors=True)
