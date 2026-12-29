"""Encrypted, project-scoped secret storage for local AEGIS deployments.

The encryption key is supplied out-of-band and is never stored in SQLite.
Losing the key makes stored ciphertext unrecoverable; key rotation/migration is
an explicit operational procedure, not an automatic fallback.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3
import threading
from typing import Optional
import uuid

from cryptography.fernet import Fernet, InvalidToken


class SecretStoreError(RuntimeError):
    pass


class SecretNotFoundError(SecretStoreError):
    pass


class SecretVersionConflictError(SecretStoreError):
    pass


class SecretKeyError(SecretStoreError):
    """Secret key rotation or validation failed."""


@dataclass(frozen=True)
class SecretMetadata:
    secret_id: str
    scope: str
    name: str
    version: int
    created_at: str
    updated_at: str


class SQLiteSecretStore:
    """Encrypt secret values before persistence; metadata reads never decrypt."""

    MAX_SECRET_BYTES = 64 * 1024

    def __init__(
        self,
        path: str,
        encryption_key: str | bytes,
        *,
        timeout_seconds: float = 5.0,
        clock=lambda: datetime.now(timezone.utc),
    ):
        if not isinstance(path, str) or not path:
            raise ValueError("secret store path is required")
        if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if not callable(clock):
            raise ValueError("clock must be callable")
        try:
            key = encryption_key.encode("ascii") if isinstance(encryption_key, str) else encryption_key
            Fernet(key)  # validate
        except (TypeError, ValueError) as exc:
            raise ValueError("encryption_key must be a valid Fernet key") from exc
        self._fernet_keys: dict[str, Fernet] = {}
        self._active_key_id: Optional[str] = None
        self._clock = clock
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.execute("PRAGMA foreign_keys=ON")
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS aegis_secret (
                secret_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                name TEXT NOT NULL,
                version INTEGER NOT NULL CHECK(version > 0),
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(scope, name)
            )
            """
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_aegis_secret_scope ON aegis_secret(scope, name)"
        )
        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS aegis_secret_version (
                secret_id TEXT NOT NULL,
                version INTEGER NOT NULL CHECK(version > 0),
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(secret_id, version),
                FOREIGN KEY(secret_id) REFERENCES aegis_secret(secret_id) ON DELETE CASCADE
            )
            """
        )
        self._db.execute(
            "INSERT OR IGNORE INTO aegis_secret_version(secret_id,version,ciphertext,created_at) "
            "SELECT secret_id,version,ciphertext,updated_at FROM aegis_secret"
        )
        self._add_key(key)

    def _add_key(self, key: bytes | str) -> str:
        """Add a Fernet key and make it the active key. Returns the key ID."""
        key_bytes = key.encode("ascii") if isinstance(key, str) else key
        try:
            fernet = Fernet(key_bytes)
        except (TypeError, ValueError) as exc:
            raise ValueError("encryption_key must be a valid Fernet key") from exc
        key_id = str(uuid.uuid4())
        self._fernet_keys[key_id] = fernet
        self._active_key_id = key_id
        return key_id

    @staticmethod
    def _validate_scope(scope: str) -> None:
        if not isinstance(scope, str) or not scope.strip() or len(scope) > 256:
            raise ValueError("scope must be a non-empty string of at most 256 characters")

    @staticmethod
    def _validate_name(name: str) -> None:
        if (
            not isinstance(name, str) or not name
            or len(name) > 128
            or not name[0].isalnum()
            or any(not (ch.isalnum() or ch in "._-") for ch in name)
        ):
            raise ValueError("secret name must use letters, digits, dot, underscore, or hyphen")

    def _now(self, value: Optional[datetime] = None) -> str:
        current = value or self._clock()
        if not isinstance(current, datetime) or current.tzinfo is None:
            raise ValueError("secret store clock must return a timezone-aware datetime")
        return current.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _metadata(row: sqlite3.Row) -> SecretMetadata:
        return SecretMetadata(
            secret_id=row["secret_id"],
            scope=row["scope"],
            name=row["name"],
            version=int(row["version"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def put(
        self,
        scope: str,
        name: str,
        value: str,
        *,
        secret_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> SecretMetadata:
        self._validate_scope(scope)
        self._validate_name(name)
        if not isinstance(value, str):
            raise ValueError("secret value must be a string")
        encoded = value.encode("utf-8")
        if len(encoded) > self.MAX_SECRET_BYTES or b"\x00" in encoded:
            raise ValueError("secret value exceeds 64 KiB or contains a NUL byte")
        if secret_id is not None and (
            not isinstance(secret_id, str) or not secret_id.strip() or len(secret_id) > 128
        ):
            raise ValueError("secret_id is invalid")
        ciphertext = self._fernet_keys[self._active_key_id].encrypt(encoded)
        stamp = self._now(now)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                existing = self._db.execute(
                    "SELECT * FROM aegis_secret WHERE scope=? AND name=?",
                    (scope, name),
                ).fetchone()
                if existing is None:
                    identifier = secret_id or str(uuid.uuid4())
                    version = 1
                    self._db.execute(
                        "INSERT INTO aegis_secret(secret_id,scope,name,version,ciphertext,created_at,updated_at) "
                        "VALUES(?,?,?,?,?,?,?)",
                        (identifier, scope, name, version, ciphertext, stamp, stamp),
                    )
                else:
                    identifier = existing["secret_id"]
                    if secret_id is not None and secret_id != identifier:
                        raise SecretStoreError("secret name already exists with a different secret_id")
                    version = int(existing["version"]) + 1
                    self._db.execute(
                        "UPDATE aegis_secret SET version=?,ciphertext=?,updated_at=? "
                        "WHERE secret_id=?",
                        (version, ciphertext, stamp, identifier),
                    )
                self._db.execute(
                    "INSERT INTO aegis_secret_version(secret_id,version,ciphertext,created_at) "
                    "VALUES(?,?,?,?)",
                    (identifier, version, ciphertext, stamp),
                )
                row = self._db.execute(
                    "SELECT * FROM aegis_secret WHERE secret_id=?", (identifier,)
                ).fetchone()
                self._db.execute("COMMIT")
                return self._metadata(row)
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def rotate_encryption_key(self, encryption_key: str | bytes) -> str:
        """Add a new encryption key and make it the active key.

        Existing ciphertext remains decryptable because resolve() tries all
        known keys. New writes use the newly active key.
        """
        return self._add_key(encryption_key)

    def list_metadata(self, scope: str) -> tuple[SecretMetadata, ...]:
        self._validate_scope(scope)
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM aegis_secret WHERE scope=? ORDER BY name",
                (scope,),
            ).fetchall()
            return tuple(self._metadata(row) for row in rows)

    def get_metadata(self, scope: str, secret_id: str) -> SecretMetadata:
        self._validate_scope(scope)
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM aegis_secret WHERE scope=? AND secret_id=?",
                (scope, secret_id),
            ).fetchone()
            if row is None:
                raise SecretNotFoundError("secret was not found in this project scope")
            return self._metadata(row)

    def has_version(self, scope: str, secret_id: str, version: int) -> bool:
        self._validate_scope(scope)
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            return False
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM aegis_secret s JOIN aegis_secret_version v "
                "ON s.secret_id=v.secret_id WHERE s.scope=? AND s.secret_id=? AND v.version=?",
                (scope, secret_id, version),
            ).fetchone()
            return row is not None

    def resolve(self, scope: str, secret_id: str, version: int) -> str:
        self._validate_scope(scope)
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValueError("secret version must be a positive integer")
        with self._lock:
            owner = self._db.execute(
                "SELECT 1 FROM aegis_secret WHERE scope=? AND secret_id=?",
                (scope, secret_id),
            ).fetchone()
            if owner is None:
                raise SecretNotFoundError("secret was not found in this project scope")
            row = self._db.execute(
                "SELECT ciphertext FROM aegis_secret_version WHERE secret_id=? AND version=?",
                (secret_id, version),
            ).fetchone()
        if row is None:
            raise SecretNotFoundError("requested secret version was not found")
        ciphertext = row["ciphertext"]
        last_error: Optional[Exception] = None
        for key_id, fernet in self._fernet_keys.items():
            try:
                return fernet.decrypt(ciphertext).decode("utf-8")
            except (InvalidToken, UnicodeDecodeError) as exc:
                last_error = exc
        raise SecretStoreError("secret ciphertext could not be authenticated or decoded with any key") from last_error

    def delete(self, scope: str, secret_id: str) -> bool:
        self._validate_scope(scope)
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM aegis_secret WHERE scope=? AND secret_id=?",
                (scope, secret_id),
            )
            return cursor.rowcount == 1

    def close(self) -> None:
        with self._lock:
            self._db.close()
