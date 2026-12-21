"""Local, policy-bounded OCI image builds and durable artifact records.

This is a local build adapter, not a remote build service. It deliberately
accepts only filesystem contexts under configured roots, a relative Dockerfile,
no build arguments, no shell invocation, and network-disabled builds.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Optional
import hashlib
import json
import math
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import uuid


_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_BUILD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class BuildError(RuntimeError):
    """Base class for bounded local build failures."""


class BuildExecutionError(BuildError):
    """The local OCI builder failed or returned an invalid artifact identity."""


class BuildConflictError(BuildError):
    """A build ID was reused with different input or an invalid state transition."""


class BuildStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class BuildRequest:
    scope: str
    context_path: str
    dockerfile: str = "Dockerfile"
    build_id: str = ""

    def __post_init__(self):
        if not isinstance(self.scope, str) or not self.scope.strip():
            raise ValueError("build scope is required")
        if not isinstance(self.context_path, str) or not self.context_path.strip():
            raise ValueError("build context_path is required")
        if not isinstance(self.dockerfile, str) or not self.dockerfile.strip():
            raise ValueError("dockerfile is required")
        if (
            Path(self.dockerfile).is_absolute()
            or ".." in Path(self.dockerfile).parts
            or "\\" in self.dockerfile
            or ":" in self.dockerfile
        ):
            raise ValueError("dockerfile must be a safe path relative to the build context")
        identifier = self.build_id or str(uuid.uuid4())
        if not _BUILD_ID.fullmatch(identifier):
            raise ValueError("build_id must contain only safe identifier characters")
        object.__setattr__(self, "build_id", identifier)


@dataclass(frozen=True)
class BuildRecord:
    build_id: str
    scope: str
    context_path: str
    dockerfile: str
    status: BuildStatus
    artifact_id: Optional[str]
    error: Optional[str]
    created_at: str
    started_at: Optional[str]
    completed_at: Optional[str]
    fingerprint: str


class BuildRepository:
    """SQLite-backed build state with guarded status transitions."""

    def __init__(self, path: str = ":memory:", *, timeout_seconds: float = 5.0):
        if not path or timeout_seconds <= 0:
            raise ValueError("path and positive timeout are required")
        self._db = sqlite3.connect(
            path, timeout=timeout_seconds, isolation_level=None,
            check_same_thread=False,
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout=5000")
        if path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
        self._lock = threading.RLock()
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS builds (
                build_id TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                context_path TEXT NOT NULL,
                dockerfile TEXT NOT NULL,
                status TEXT NOT NULL,
                artifact_id TEXT,
                error TEXT,
                created_at TEXT NOT NULL,
                started_at TEXT,
                completed_at TEXT,
                fingerprint TEXT NOT NULL
            )
        """)

    @staticmethod
    def _fingerprint(request: BuildRequest) -> str:
        body = {
            "scope": request.scope,
            "context_path": str(Path(request.context_path).expanduser()),
            "dockerfile": request.dockerfile,
        }
        return hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def create(self, request: BuildRequest, *, now: datetime) -> BuildRecord:
        timestamp = self._timestamp(now)
        fingerprint = self._fingerprint(request)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                existing = self._db.execute(
                    "SELECT * FROM builds WHERE build_id=?", (request.build_id,)
                ).fetchone()
                if existing is not None:
                    if existing["fingerprint"] != fingerprint:
                        raise BuildConflictError("build_id was reused with different inputs")
                    self._db.execute("COMMIT")
                    return self._record(existing)
                self._db.execute(
                    """INSERT INTO builds(
                        build_id,scope,context_path,dockerfile,status,created_at,fingerprint
                    ) VALUES(?,?,?,?,?,?,?)""",
                    (
                        request.build_id, request.scope, request.context_path,
                        request.dockerfile, BuildStatus.QUEUED.value,
                        timestamp, fingerprint,
                    ),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            return self.get(request.build_id)

    def mark_running(self, build_id: str, *, now: datetime) -> BuildRecord:
        with self._lock:
            cursor = self._db.execute(
                """UPDATE builds SET status=?,started_at=?
                   WHERE build_id=? AND status=?""",
                (
                    BuildStatus.RUNNING.value, self._timestamp(now),
                    build_id, BuildStatus.QUEUED.value,
                ),
            )
            if cursor.rowcount != 1:
                raise BuildConflictError("build is not in QUEUED state")
            return self.get(build_id)

    def mark_succeeded(self, build_id: str, artifact_id: str, *, now: datetime) -> BuildRecord:
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        with self._lock:
            cursor = self._db.execute(
                """UPDATE builds SET status=?,artifact_id=?,error=NULL,completed_at=?
                   WHERE build_id=? AND status=?""",
                (
                    BuildStatus.SUCCEEDED.value, artifact_id, self._timestamp(now),
                    build_id, BuildStatus.RUNNING.value,
                ),
            )
            if cursor.rowcount != 1:
                raise BuildConflictError("build is not in RUNNING state")
            return self.get(build_id)

    def mark_failed(self, build_id: str, error: str, *, now: datetime) -> BuildRecord:
        safe_error = (error or "build failed")[:500]
        with self._lock:
            cursor = self._db.execute(
                """UPDATE builds SET status=?,error=?,completed_at=?
                   WHERE build_id=? AND status=?""",
                (
                    BuildStatus.FAILED.value, safe_error, self._timestamp(now),
                    build_id, BuildStatus.RUNNING.value,
                ),
            )
            if cursor.rowcount != 1:
                raise BuildConflictError("build is not in RUNNING state")
            return self.get(build_id)

    def get(self, build_id: str) -> BuildRecord:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM builds WHERE build_id=?", (build_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"unknown build {build_id!r}")
            return self._record(row)

    def list(self, scope: Optional[str] = None, *, limit: int = 100) -> tuple[BuildRecord, ...]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            if scope is None:
                rows = self._db.execute(
                    "SELECT * FROM builds ORDER BY created_at DESC,build_id LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    """SELECT * FROM builds WHERE scope=?
                       ORDER BY created_at DESC,build_id LIMIT ?""",
                    (scope, limit),
                ).fetchall()
            return tuple(self._record(row) for row in rows)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @staticmethod
    def _timestamp(value: datetime) -> str:
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise ValueError("build timestamps must be timezone-aware")
        return value.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _record(row: sqlite3.Row) -> BuildRecord:
        return BuildRecord(
            build_id=row["build_id"], scope=row["scope"],
            context_path=row["context_path"], dockerfile=row["dockerfile"],
            status=BuildStatus(row["status"]), artifact_id=row["artifact_id"],
            error=row["error"], created_at=row["created_at"],
            started_at=row["started_at"], completed_at=row["completed_at"],
            fingerprint=row["fingerprint"],
        )


class LocalOCIBuilder:
    """Build a local image without shell execution or implicit network access."""

    def __init__(
        self,
        *,
        allowed_roots: Iterable[str],
        executable: str = "docker",
        timeout_seconds: float = 900.0,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ):
        roots = tuple(Path(item).expanduser().resolve(strict=True) for item in allowed_roots)
        if not roots or any(not root.is_dir() for root in roots):
            raise ValueError("allowed_roots must contain existing directories")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds) or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and positive")
        resolved = shutil.which(executable) if "/" not in executable else executable
        if not resolved:
            raise BuildExecutionError(f"OCI builder executable not found: {executable}")
        self.allowed_roots = roots
        self.executable = resolved
        self.timeout_seconds = float(timeout_seconds)
        self.runner = runner

    def _context(self, request: BuildRequest) -> tuple[Path, Path]:
        raw_context = Path(request.context_path).expanduser()
        try:
            context = raw_context.resolve(strict=True)
        except OSError as exc:
            raise BuildExecutionError("build context does not exist") from exc
        if not context.is_dir() or not any(
            context == root or root in context.parents for root in self.allowed_roots
        ):
            raise BuildExecutionError("build context is outside configured allowed roots")
        dockerfile_candidate = context / request.dockerfile
        if dockerfile_candidate.is_symlink():
            raise BuildExecutionError("Dockerfile symlinks are not allowed")
        try:
            dockerfile = dockerfile_candidate.resolve(strict=True)
        except OSError as exc:
            raise BuildExecutionError("Dockerfile does not exist") from exc
        if context not in dockerfile.parents or not dockerfile.is_file():
            raise BuildExecutionError("Dockerfile must be a file inside the build context")
        return context, dockerfile

    def build(self, request: BuildRequest) -> str:
        context, dockerfile = self._context(request)
        relative_dockerfile = dockerfile.relative_to(context)
        tag = f"aegis-build:{request.build_id}"
        with tempfile.TemporaryDirectory(prefix="aegis-build-") as directory:
            iidfile = str(Path(directory) / "image-id")
            command = [
                self.executable, "build",
                "--network=none",
                "--pull=false",
                "--progress=plain",
                "--iidfile", iidfile,
                "--file", str(relative_dockerfile),
                "--tag", tag,
                str(context),
            ]
            try:
                result = self.runner(
                    command, capture_output=True, text=True,
                    timeout=self.timeout_seconds, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise BuildExecutionError("local OCI build exceeded its timeout") from exc
            except OSError as exc:
                raise BuildExecutionError("local OCI builder could not be started") from exc
            if result.returncode != 0:
                raise BuildExecutionError(
                    f"local OCI build failed with exit code {result.returncode}"
                )
            try:
                artifact_id = Path(iidfile).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise BuildExecutionError("OCI builder did not write an image ID") from exc
            if not _IMAGE_ID.fullmatch(artifact_id):
                raise BuildExecutionError("OCI builder returned an invalid immutable image ID")
            return artifact_id


class BuildService:
    """Coordinates durable build state and the local OCI builder."""

    def __init__(
        self,
        repository: BuildRepository,
        builder: LocalOCIBuilder,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        self.repository = repository
        self.builder = builder
        self.clock = clock

    def build(self, request: BuildRequest) -> BuildRecord:
        record = self.repository.create(request, now=self.clock())
        if record.status == BuildStatus.SUCCEEDED:
            return record
        if record.status != BuildStatus.QUEUED:
            raise BuildConflictError(
                f"build {request.build_id!r} is already {record.status.value.lower()}"
            )
        self.repository.mark_running(request.build_id, now=self.clock())
        try:
            artifact_id = self.builder.build(request)
        except BuildExecutionError as exc:
            return self.repository.mark_failed(
                request.build_id, str(exc), now=self.clock()
            )
        except Exception:
            return self.repository.mark_failed(
                request.build_id, "unexpected local build failure",
                now=self.clock(),
            )
        return self.repository.mark_succeeded(
            request.build_id, artifact_id, now=self.clock()
        )
