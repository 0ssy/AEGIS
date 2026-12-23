"""Content-addressed local OCI artifact registry for AEGIS.

Archives are immutable, checksum-verified, stored with private permissions, and
indexed in SQLite. This is a local registry adapter, not an Internet-facing
OCI Distribution API.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading


_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


class ArtifactRegistryError(RuntimeError):
    pass


@dataclass(frozen=True)
class ArtifactRecord:
    artifact_id: str
    archive_sha256: str
    size_bytes: int
    archive_name: str
    metadata: Mapping[str, Any]
    created_at: str


class LocalArtifactRegistry:
    """Private filesystem archive store with durable content identity."""

    def __init__(
        self, root_dir: str, *, max_artifact_bytes: int = 2 * 1024 * 1024 * 1024,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not isinstance(root_dir, str) or not root_dir.strip():
            raise ValueError("root_dir is required")
        if not isinstance(max_artifact_bytes, int) or isinstance(max_artifact_bytes, bool) or max_artifact_bytes < 1:
            raise ValueError("max_artifact_bytes must be positive")
        if not callable(clock):
            raise ValueError("clock must be callable")
        root = Path(root_dir).expanduser()
        if root.is_symlink():
            raise ValueError("artifact registry root must not be a symlink")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root = root.resolve(strict=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self.max_artifact_bytes = max_artifact_bytes
        self.clock = clock
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.root / "registry.sqlite"), isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("""CREATE TABLE IF NOT EXISTS artifacts(
            artifact_id TEXT PRIMARY KEY,
            archive_sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            archive_name TEXT NOT NULL UNIQUE,
            metadata_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @staticmethod
    def _record(row: sqlite3.Row) -> ArtifactRecord:
        return ArtifactRecord(
            artifact_id=row["artifact_id"],
            archive_sha256=row["archive_sha256"],
            size_bytes=int(row["size_bytes"]),
            archive_name=row["archive_name"],
            metadata=json.loads(row["metadata_json"]),
            created_at=row["created_at"],
        )

    def publish(
        self, artifact_id: str, exporter: Callable[[str, str], Mapping[str, Any]],
        *, metadata: Optional[Mapping[str, Any]] = None,
    ) -> ArtifactRecord:
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        if not callable(exporter):
            raise ValueError("exporter must be callable")
        existing = self.get(artifact_id, verify=True, missing_ok=True)
        if existing is not None:
            return existing
        workspace = Path(tempfile.mkdtemp(prefix=".publish-", dir=str(self.root)))
        archive = workspace / "artifact.tar"
        try:
            exported = exporter(artifact_id, str(archive))
            if not isinstance(exported, Mapping) or exported.get("artifact_id") != artifact_id:
                raise ArtifactRegistryError("OCI exporter returned mismatched artifact metadata")
            if archive.is_symlink() or not archive.is_file():
                raise ArtifactRegistryError("OCI exporter did not create a regular archive")
            size = archive.stat().st_size
            if size < 1 or size > self.max_artifact_bytes:
                raise ArtifactRegistryError("artifact archive size is outside registry limits")
            digest = hashlib.sha256()
            with archive.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            archive_digest = digest.hexdigest()
            if exported.get("archive_sha256") != archive_digest or exported.get("size_bytes") != size:
                raise ArtifactRegistryError("OCI archive checksum or size does not match exporter metadata")
            archive_name = artifact_id.replace(":", "-") + ".tar"
            destination = self.root / archive_name
            if destination.exists() or destination.is_symlink():
                raise ArtifactRegistryError("artifact archive already exists without a registry record")
            os.replace(archive, destination)
            try:
                os.chmod(destination, 0o600)
            except OSError:
                pass
            now = self.clock()
            if now.tzinfo is None:
                raise ValueError("artifact registry clock must be timezone-aware")
            metadata_json = json.dumps(dict(metadata or {}), sort_keys=True, separators=(",", ":"))
            with self._lock:
                self._db.execute(
                    "INSERT INTO artifacts VALUES(?,?,?,?,?,?)",
                    (artifact_id, archive_digest, size, archive_name, metadata_json, now.astimezone(timezone.utc).isoformat()),
                )
                row = self._db.execute("SELECT * FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
            return self._record(row)
        except sqlite3.IntegrityError as exc:
            raise ArtifactRegistryError("artifact already exists in the registry") from exc
        finally:
            shutil.rmtree(workspace, ignore_errors=True)

    def get(self, artifact_id: str, *, verify: bool = True, missing_ok: bool = False) -> Optional[ArtifactRecord]:
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        with self._lock:
            row = self._db.execute("SELECT * FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
        if row is None:
            if missing_ok:
                return None
            raise KeyError(artifact_id)
        record = self._record(row)
        expected_name = artifact_id.replace(":", "-") + ".tar"
        if record.archive_name != expected_name:
            raise ArtifactRegistryError("registered artifact archive name is invalid")
        path = self.root / expected_name
        if path.is_symlink() or not path.is_file():
            raise ArtifactRegistryError("registered artifact archive is missing or unsafe")
        if path.stat().st_size != record.size_bytes:
            raise ArtifactRegistryError("registered artifact archive size changed")
        if verify:
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != record.archive_sha256:
                raise ArtifactRegistryError("registered artifact archive checksum mismatch")
        return record

    def list(self, *, limit: int = 100) -> tuple[ArtifactRecord, ...]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM artifacts ORDER BY created_at DESC,artifact_id LIMIT ?", (limit,)
            ).fetchall()
        return tuple(self._record(row) for row in rows)
