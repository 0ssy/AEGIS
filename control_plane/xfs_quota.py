"""Fail-closed XFS project-quota backend for hard per-volume write limits.

The backend requires an XFS mount with project quotas enabled (prjquota/pquota)
and the xfs_quota utility. It does not silently fall back to directory-size
accounting when kernel enforcement is unavailable.
"""
from __future__ import annotations

import math
from pathlib import Path
import shlex
import shutil
import subprocess
from typing import Callable, Optional


class XFSQuotaError(RuntimeError):
    """XFS project quota setup, enforcement, or verification failed."""


class XFSProjectQuotaBackend:
    MIN_CAPACITY_BYTES = 1024
    MAX_PROJECT_ID = 2_147_483_647

    def __init__(
        self,
        *,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        xfs_quota_executable: str = "xfs_quota",
        findmnt_executable: str = "findmnt",
        timeout_seconds: float = 30.0,
    ):
        if not callable(runner):
            raise ValueError("runner must be callable")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if not isinstance(xfs_quota_executable, str) or not xfs_quota_executable.strip():
            raise ValueError("xfs_quota_executable is required")
        if not isinstance(findmnt_executable, str) or not findmnt_executable.strip():
            raise ValueError("findmnt_executable is required")
        self.runner = runner
        self.xfs_quota_executable = xfs_quota_executable
        self.findmnt_executable = findmnt_executable
        self.timeout_seconds = float(timeout_seconds)
        self.mountpoint: Optional[Path] = None

    def _run(self, command: list[str]) -> subprocess.CompletedProcess:
        try:
            result = self.runner(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise XFSQuotaError(f"quota command could not be executed: {command[0]}") from exc
        if result.returncode:
            detail = (result.stderr or result.stdout or "command failed").strip()
            raise XFSQuotaError(detail[:2000])
        return result

    def preflight(self, root_dir: str) -> Path:
        root = Path(root_dir).expanduser().resolve(strict=True)
        result = self._run([
            self.findmnt_executable, "-n", "-o", "FSTYPE,OPTIONS,TARGET",
            "--target", str(root),
        ])
        fields = result.stdout.strip().split(None, 2)
        if len(fields) != 3:
            raise XFSQuotaError("findmnt returned an invalid filesystem description")
        filesystem, raw_options, mountpoint = fields
        options = set(raw_options.split(","))
        if filesystem != "xfs":
            raise XFSQuotaError(
                f"hard volume quotas require XFS; detected {filesystem!r}"
            )
        if not ({"prjquota", "pquota"} & options):
            raise XFSQuotaError(
                "XFS mount must enable project quotas with prjquota or pquota"
            )
        self.mountpoint = Path(mountpoint).resolve(strict=True)
        # Confirm the quota administration tool and its project-report path
        # work before allowing the provider to create any volume.
        self._run([
            self.xfs_quota_executable, "-x", "-c", "state",
            str(self.mountpoint),
        ])
        return self.mountpoint

    def _require_mount(self) -> Path:
        if self.mountpoint is None:
            raise XFSQuotaError("XFS quota backend has not passed filesystem preflight")
        return self.mountpoint

    @classmethod
    def _validate_project(cls, project_id: int, capacity_bytes: int) -> int:
        if (
            not isinstance(project_id, int) or isinstance(project_id, bool)
            or not 1 <= project_id <= cls.MAX_PROJECT_ID
        ):
            raise ValueError("project_id must be a positive 31-bit integer")
        if (
            not isinstance(capacity_bytes, int) or isinstance(capacity_bytes, bool)
            or capacity_bytes < cls.MIN_CAPACITY_BYTES
        ):
            raise ValueError("XFS hard quota capacity must be at least 1024 bytes")
        # XFS reports and configures block quotas in KiB. Rounding down
        # guarantees the enforced limit never exceeds the requested byte cap.
        return capacity_bytes // 1024

    def _resolve_project_path(self, path: Path, *, strict: bool) -> Path:
        mountpoint = self._require_mount()
        requested = Path(path).expanduser()
        if requested.is_symlink():
            raise XFSQuotaError("quota project path cannot be a symbolic link")
        resolved = requested.resolve(strict=strict)
        try:
            resolved.relative_to(mountpoint)
        except ValueError as exc:
            raise XFSQuotaError("quota project path is outside the XFS mount") from exc
        if strict and not resolved.is_dir():
            raise XFSQuotaError("quota project path must be a real directory")
        return resolved

    def _project_command(self, path: Path, project_id: int, operation: str) -> subprocess.CompletedProcess:
        mountpoint = self._require_mount()
        resolved = self._resolve_project_path(path, strict=True)
        command = f"project {operation} -p {shlex.quote(str(resolved))} {project_id}"
        return self._run([
            self.xfs_quota_executable, "-x", "-c", command, str(mountpoint)
        ])

    @classmethod
    def _validate_inode_limit(cls, inode_limit: Optional[int]) -> Optional[int]:
        if inode_limit is None:
            return None
        if (
            not isinstance(inode_limit, int) or isinstance(inode_limit, bool)
            or not 1 <= inode_limit <= cls.MAX_PROJECT_ID
        ):
            raise ValueError("inode_limit must be a positive 31-bit integer")
        return inode_limit

    def apply(
        self,
        path: Path,
        project_id: int,
        capacity_bytes: int,
        *,
        inode_limit: Optional[int] = None,
    ) -> None:
        limit_kib = self._validate_project(project_id, capacity_bytes)
        inode_limit = self._validate_inode_limit(inode_limit)
        project_path = self._resolve_project_path(Path(path), strict=True)
        try:
            self._project_command(project_path, project_id, "-s")
            self._run([
                self.xfs_quota_executable, "-x", "-c",
                f"limit -p bhard={limit_kib}k {project_id}",
                str(self._require_mount()),
            ])
            if inode_limit is not None:
                self._run([
                    self.xfs_quota_executable, "-x", "-c",
                    f"limit -p ihard={inode_limit} {project_id}",
                    str(self._require_mount()),
                ])
            if not self.verify(
                project_path, project_id, capacity_bytes,
                inode_limit=inode_limit,
            ):
                raise XFSQuotaError("XFS did not report the requested hard project quotas")
        except Exception:
            # A partial setup must not leave an untracked project ID or quota.
            try:
                self.remove(project_path, project_id)
            except Exception as cleanup_error:
                raise XFSQuotaError(
                    "XFS quota setup failed and rollback could not be completed"
                ) from cleanup_error
            raise

    def _reported_hard_limit(self, project_id: int, *, inode: bool) -> Optional[int]:
        command = "report -p -i -n" if inode else "report -p -n"
        report = self._run([
            self.xfs_quota_executable, "-x", "-c", command,
            str(self._require_mount()),
        ])
        for line in report.stdout.splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            if fields[0].lstrip("#") != str(project_id):
                continue
            try:
                return int(fields[3])
            except ValueError:
                return None
        return None

    def verify(
        self,
        path: Path,
        project_id: int,
        capacity_bytes: int,
        *,
        inode_limit: Optional[int] = None,
    ) -> bool:
        limit_kib = self._validate_project(project_id, capacity_bytes)
        inode_limit = self._validate_inode_limit(inode_limit)
        path_check = self._project_command(Path(path), project_id, "-c")
        if path_check.stdout.strip():
            return False
        if self._reported_hard_limit(project_id, inode=False) != limit_kib:
            return False
        if inode_limit is not None and self._reported_hard_limit(
            project_id, inode=True
        ) != inode_limit:
            return False
        return True

    def remove(self, path: Path, project_id: int) -> None:
        mountpoint = self._require_mount()
        resolved = self._resolve_project_path(Path(path), strict=False)
        if resolved.exists():
            self._project_command(resolved, project_id, "-C")
        self._run([
            self.xfs_quota_executable, "-x", "-c",
            f"limit -p bhard=0 {project_id}", str(mountpoint),
        ])
        self._run([
            self.xfs_quota_executable, "-x", "-c",
            f"limit -p ihard=0 {project_id}", str(mountpoint),
        ])
