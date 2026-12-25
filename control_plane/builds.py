"""Local, policy-bounded OCI image builds and durable artifact records.

This is a local build adapter, not a remote build service. It deliberately
accepts only filesystem contexts under configured roots, a relative Dockerfile,
no build arguments, no shell invocation, and network-disabled builds.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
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
    attempts: int = 0
    lease_owner: Optional[str] = None
    lease_expires_at: Optional[str] = None
    worker_id: Optional[str] = None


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
                fingerprint TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                lease_owner TEXT,
                lease_expires_at TEXT,
                worker_id TEXT
            )
        """)
        columns = {
            row["name"] for row in self._db.execute("PRAGMA table_info(builds)").fetchall()
        }
        migrations = {
            "attempts": "INTEGER NOT NULL DEFAULT 0",
            "lease_owner": "TEXT",
            "lease_expires_at": "TEXT",
            "worker_id": "TEXT",
        }
        for name, definition in migrations.items():
            if name not in columns:
                self._db.execute(f"ALTER TABLE builds ADD COLUMN {name} {definition}")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_builds_status_lease_created "
            "ON builds(status,lease_expires_at,created_at)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_builds_scope_created "
            "ON builds(scope,created_at)"
        )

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

    def claim_pending(
        self,
        worker_id: str,
        *,
        now: datetime,
        lease_seconds: float = 960.0,
        limit: int = 10,
        max_attempts: int = 3,
        build_id: Optional[str] = None,
        include_queued: bool = True,
    ) -> tuple[BuildRecord, ...]:
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id is required")
        if not isinstance(include_queued, bool):
            raise ValueError("include_queued must be a boolean")
        if (
            not isinstance(lease_seconds, (int, float)) or isinstance(lease_seconds, bool)
            or not math.isfinite(lease_seconds) or not 0 < lease_seconds <= 86400
        ):
            raise ValueError("lease_seconds must be finite, positive, and at most one day")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        timestamp = self._timestamp(now)
        expiry = self._timestamp(now + timedelta(seconds=lease_seconds))
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                exhausted_query = (
                    "UPDATE builds SET status=?,error=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL "
                    "WHERE status=? AND (lease_expires_at IS NULL OR lease_expires_at<=?) AND attempts>=?"
                )
                exhausted_args = (
                    BuildStatus.FAILED.value, "worker lease expired; maximum attempts exhausted",
                    timestamp, BuildStatus.RUNNING.value, timestamp, max_attempts,
                )
                if build_id is not None:
                    exhausted_query += " AND build_id=?"
                    exhausted_args += (build_id,)
                self._db.execute(exhausted_query, exhausted_args)
                if include_queued:
                    query = (
                        "SELECT build_id FROM builds WHERE "
                        "(status=? OR (status=? AND (lease_expires_at IS NULL OR lease_expires_at<=?) AND attempts<?))"
                    )
                    args = [BuildStatus.QUEUED.value, BuildStatus.RUNNING.value, timestamp, max_attempts]
                else:
                    query = (
                        "SELECT build_id FROM builds WHERE "
                        "(status=? AND (lease_expires_at IS NULL OR lease_expires_at<=?) AND attempts<?)"
                    )
                    args = [BuildStatus.RUNNING.value, timestamp, max_attempts]
                if build_id is not None:
                    query += " AND build_id=?"
                    args.append(build_id)
                query += " ORDER BY created_at,build_id LIMIT ?"
                args.append(limit)
                candidates = self._db.execute(query, tuple(args)).fetchall()
                claimed = []
                for candidate in candidates:
                    cursor = self._db.execute(
                        """UPDATE builds SET status=?,lease_owner=?,lease_expires_at=?,
                           attempts=attempts+1,started_at=COALESCE(started_at,?),error=NULL
                           WHERE build_id=? AND (
                               status=? OR (status=? AND (lease_expires_at IS NULL OR lease_expires_at<=?))
                           )""",
                        (
                            BuildStatus.RUNNING.value, worker_id, expiry, timestamp,
                            candidate["build_id"], BuildStatus.QUEUED.value,
                            BuildStatus.RUNNING.value, timestamp,
                        ),
                    )
                    if cursor.rowcount == 1:
                        claimed.append(candidate["build_id"])
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            return tuple(self.get(identifier) for identifier in claimed)

    def mark_running(self, build_id: str, *, now: datetime) -> BuildRecord:
        """Compatibility wrapper that claims one queued build with a bounded lease."""
        claims = self.claim_pending(
            "legacy-build-worker", now=now, lease_seconds=960, limit=1,
            build_id=build_id,
        )
        if not claims:
            raise BuildConflictError("build is not available to claim")
        return claims[0]

    def mark_succeeded(
        self, build_id: str, artifact_id: str, *, worker_id: str, now: datetime
    ) -> BuildRecord:
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        with self._lock:
            cursor = self._db.execute(
                """UPDATE builds SET status=?,artifact_id=?,error=NULL,completed_at=?,worker_id=?,
                   lease_owner=NULL,lease_expires_at=NULL
                   WHERE build_id=? AND status=? AND lease_owner=? AND lease_expires_at>?""",
                (
                    BuildStatus.SUCCEEDED.value, artifact_id, self._timestamp(now),
                    worker_id, build_id, BuildStatus.RUNNING.value, worker_id, self._timestamp(now),
                ),
            )
            if cursor.rowcount != 1:
                raise BuildConflictError("build is not RUNNING under this worker lease")
            return self.get(build_id)

    def mark_failed(
        self, build_id: str, error: str, *, worker_id: str, now: datetime
    ) -> BuildRecord:
        safe_error = str(error or "build failed")[:500]
        with self._lock:
            cursor = self._db.execute(
                """UPDATE builds SET status=?,error=?,completed_at=?,worker_id=?,
                   lease_owner=NULL,lease_expires_at=NULL
                   WHERE build_id=? AND status=? AND lease_owner=? AND lease_expires_at>?""",
                (
                    BuildStatus.FAILED.value, safe_error, self._timestamp(now),
                    worker_id, build_id, BuildStatus.RUNNING.value, worker_id, self._timestamp(now),
                ),
            )
            if cursor.rowcount != 1:
                raise BuildConflictError("build is not RUNNING under this worker lease")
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
            attempts=int(row["attempts"]),
            lease_owner=row["lease_owner"],
            lease_expires_at=row["lease_expires_at"],
            worker_id=row["worker_id"],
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


    def export_artifact(self, artifact_id: str, destination: str) -> dict:
        """Export an immutable local image to a Docker archive for secure transfer."""
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            raise BuildExecutionError("artifact_id must be an immutable sha256 image ID")
        if not isinstance(destination, str) or not destination.strip():
            raise ValueError("destination must be a non-empty path")
        target = Path(destination).expanduser()
        if target.exists() or target.is_symlink():
            raise BuildExecutionError("artifact archive destination must not already exist")
        parent = target.parent.resolve(strict=True)
        if not parent.is_dir():
            raise BuildExecutionError("artifact archive parent must be a directory")
        target = parent / target.name
        command = [
            self.executable, "save", "--output", str(target), artifact_id,
        ]
        try:
            result = self.runner(
                command, capture_output=True, text=True,
                timeout=self.timeout_seconds, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise BuildExecutionError("OCI artifact export exceeded its timeout") from exc
        except OSError as exc:
            raise BuildExecutionError("OCI artifact exporter could not be started") from exc
        if result.returncode != 0:
            raise BuildExecutionError(
                f"OCI artifact export failed with exit code {result.returncode}"
            )
        if target.is_symlink() or not target.is_file():
            raise BuildExecutionError("OCI artifact exporter did not create a regular archive")
        size = target.stat().st_size
        if size < 1:
            target.unlink(missing_ok=True)
            raise BuildExecutionError("OCI artifact archive is empty")
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return {
            "artifact_id": artifact_id,
            "archive_path": str(target),
            "archive_sha256": digest.hexdigest(),
            "size_bytes": size,
        }

    def build(self, request: BuildRequest) -> str:
        context, dockerfile = self._context(request)
        tag = f"aegis-build:{request.build_id}"
        with tempfile.TemporaryDirectory(prefix="aegis-build-") as directory:
            iidfile = str(Path(directory) / "image-id")
            command = [
                self.executable, "build",
                "--network=none",
                "--pull=false",
                "--progress=plain",
                "--label", "io.aegis.managed=true",
                "--label", f"io.aegis.build-id={request.build_id}",
                "--iidfile", iidfile,
                # The Docker CLI resolves an explicit relative --file from
                # its process working directory, which may differ from the
                # validated build context. Pass the validated absolute path.
                "--file", str(dockerfile),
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
    """Coordinates durable build state and leased local build workers."""

    def __init__(
        self,
        repository: BuildRepository,
        builder: LocalOCIBuilder,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        lease_seconds: Optional[float] = None,
        max_attempts: int = 3,
    ):
        default_lease = float(getattr(builder, "timeout_seconds", 900.0)) + 60.0
        selected_lease = default_lease if lease_seconds is None else lease_seconds
        builder_timeout = float(getattr(builder, "timeout_seconds", 900.0))
        if (
            not isinstance(selected_lease, (int, float)) or isinstance(selected_lease, bool)
            or not math.isfinite(selected_lease) or selected_lease <= builder_timeout
            or selected_lease > 86400
        ):
            raise ValueError("lease_seconds must exceed the builder timeout and be at most one day")
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        self.repository = repository
        self.builder = builder
        self.clock = clock
        self.lease_seconds = float(selected_lease)
        self.max_attempts = max_attempts

    def build(self, request: BuildRequest) -> BuildRecord:
        record = self.repository.create(request, now=self.clock())
        if record.status == BuildStatus.SUCCEEDED:
            return record
        if record.status == BuildStatus.FAILED:
            raise BuildConflictError(f"build {request.build_id!r} has failed")
        worker_id = "build-" + str(uuid.uuid4())
        claims = self.repository.claim_pending(
            worker_id, now=self.clock(), lease_seconds=self.lease_seconds,
            limit=1, max_attempts=self.max_attempts, build_id=request.build_id,
        )
        if not claims:
            raise BuildConflictError(
                f"build {request.build_id!r} is leased by another worker or unavailable"
            )
        return self._execute(claims[0], worker_id)

    def recover_pending(self, worker_id: str, *, limit: int = 10) -> tuple[BuildRecord, ...]:
        """Claim queued or lease-expired builds for a supervised worker."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        completed = []
        for _ in range(limit):
            claims = self.repository.claim_pending(
                worker_id, now=self.clock(), lease_seconds=self.lease_seconds,
                limit=1, max_attempts=self.max_attempts,
            )
            if not claims:
                break
            completed.append(self._execute(claims[0], worker_id))
        return tuple(completed)

    def recover_expired(self, worker_id: str, *, limit: int = 4) -> tuple[BuildRecord, ...]:
        """Recover only expired RUNNING builds; never race synchronous QUEUED builds."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        completed = []
        for _ in range(limit):
            claims = self.repository.claim_pending(
                worker_id, now=self.clock(), lease_seconds=self.lease_seconds,
                limit=1, max_attempts=self.max_attempts, include_queued=False,
            )
            if not claims:
                break
            completed.append(self._execute(claims[0], worker_id))
        return tuple(completed)

    def run_recovery_forever(
        self, stop_event: threading.Event, *, worker_id: str,
        interval_seconds: float = 5.0, limit: int = 4,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        """Supervise expired-build recovery without claiming new queued work."""
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id is required")
        if (
            not isinstance(interval_seconds, (int, float))
            or isinstance(interval_seconds, bool)
            or not math.isfinite(interval_seconds) or interval_seconds <= 0
        ):
            raise ValueError("interval_seconds must be finite and positive")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        while not stop_event.is_set():
            try:
                self.recover_expired(worker_id, limit=limit)
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
            stop_event.wait(interval_seconds)

    def _execute(self, record: BuildRecord, worker_id: str) -> BuildRecord:
        request = BuildRequest(
            scope=record.scope, context_path=record.context_path,
            dockerfile=record.dockerfile, build_id=record.build_id,
        )
        try:
            artifact_id = self.builder.build(request)
        except BuildExecutionError as exc:
            return self.repository.mark_failed(
                record.build_id, str(exc), worker_id=worker_id, now=self.clock()
            )
        except Exception:
            return self.repository.mark_failed(
                record.build_id, "unexpected local build failure",
                worker_id=worker_id, now=self.clock(),
            )
        if not isinstance(artifact_id, str) or not _IMAGE_ID.fullmatch(artifact_id):
            return self.repository.mark_failed(
                record.build_id, "builder returned an invalid immutable image ID",
                worker_id=worker_id, now=self.clock(),
            )
        return self.repository.mark_succeeded(
            record.build_id, artifact_id, worker_id=worker_id, now=self.clock()
        )
