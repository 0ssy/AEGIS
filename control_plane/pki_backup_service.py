"""Scheduled, verified local and off-host replication of encrypted CA backups."""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import os
from pathlib import Path
import posixpath
import random
import re
import secrets
import shlex
import subprocess
import tempfile
import threading
from typing import Callable, ContextManager, Optional, Protocol

from .pki import NodeCertificateAuthority, NodeEnrollmentService
from .file_security import secure_private_path
from .pki_backup import PKIBackupError, create_ca_backup, restore_ca_backup
from .controller_state_backup import restore_controller_state_backup
from .recovery_set import build_recovery_set
from .file_security import secure_private_path


class BackupReplicator(Protocol):
    """A destination that durably stores and verifies an encrypted backup."""

    def replicate(self, backup_path: Path, sha256: str) -> str:
        """Copy a backup and return a non-secret destination reference."""


class PKIBackupReplicationError(PKIBackupError):
    """Off-host replication failed after a verified local backup was written."""

    def __init__(self, message: str, *, backup_path: Path):
        super().__init__(message)
        self.backup_path = backup_path


@dataclass(frozen=True)
class PKIBackupRunResult:
    backup_path: Path
    sha256: str
    size_bytes: int
    created_at: datetime
    replicated: bool
    remote_reference: Optional[str] = None
    controller_state_included: bool = False


class SFTPBackupDestination:
    """Replicate backups over OpenSSH SFTP and verify them with remote sha256sum.

    Authentication is key-based. Host-key verification is mandatory; password
    authentication and StrictHostKeyChecking=no are intentionally unsupported.
    The remote directory must already exist and be writable by the SSH account.
    """

    def __init__(
        self,
        *,
        host: str,
        username: str,
        remote_directory: str,
        identity_file: str,
        known_hosts_file: str,
        port: int = 22,
        timeout_seconds: float = 45.0,
        sftp_executable: str = "sftp",
        ssh_executable: str = "ssh",
    ):
        if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
            raise ValueError("SFTP host is invalid")
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", username):
            raise ValueError("SFTP username is invalid")
        if not isinstance(remote_directory, str) or not remote_directory.startswith("/"):
            raise ValueError("SFTP remote_directory must be an absolute POSIX path")
        if any(ord(ch) < 32 for ch in remote_directory):
            raise ValueError("SFTP remote_directory contains control characters")
        normalized = posixpath.normpath(remote_directory)
        if normalized != remote_directory.rstrip("/") or any(part in (".", "..") for part in remote_directory.split("/")):
            raise ValueError("SFTP remote_directory must be normalized and must not traverse")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("SFTP port must be between 1 and 65535")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("SFTP timeout_seconds must be positive")
        if not isinstance(sftp_executable, str) or not sftp_executable:
            raise ValueError("sftp_executable is required")
        if not isinstance(ssh_executable, str) or not ssh_executable:
            raise ValueError("ssh_executable is required")

        self.identity_file = self._secure_file(identity_file, "SSH identity file")
        self.known_hosts_file = self._secure_file(known_hosts_file, "known_hosts file")
        if os.name != "nt" and (self.identity_file.stat().st_mode & 0o077):
            raise ValueError("SSH identity file permissions must be owner-only (0600)")
        self.host = host
        self.username = username
        self.remote_directory = normalized
        self.port = port
        self.timeout_seconds = float(timeout_seconds)
        self.sftp_executable = sftp_executable
        self.ssh_executable = ssh_executable

    @staticmethod
    def _secure_file(value: str, label: str) -> Path:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label} is required")
        requested = Path(value).expanduser()
        if requested.is_symlink() or not requested.is_file():
            raise ValueError(f"{label} must be an existing regular file, not a symlink")
        return requested.resolve(strict=True)

    @staticmethod
    def _sftp_quote(value: str) -> str:
        if any(ch in value for ch in ("\n", "\r", "\x00")):
            raise ValueError("SFTP paths cannot contain control characters")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def _ssh_options(self) -> list[str]:
        return [
            "-i", str(self.identity_file),
            "-oBatchMode=yes",
            "-oIdentitiesOnly=yes",
            "-oStrictHostKeyChecking=yes",
            f"-oUserKnownHostsFile={self.known_hosts_file}",
            "-oConnectTimeout=10",
        ]

    def fetch_latest_recovery_set(self, destination: str | Path) -> tuple[Path, str, str]:
        """Fetch the newest paired recovery set from this SFTP destination.

        The remote listing, remote digest, and file transfer all use strict
        host-key verification. The local file is published only after its
        digest matches the remote sha256sum result.
        """
        requested = Path(destination).expanduser()
        if requested.is_symlink():
            raise PKIBackupError("recovery drill destination must not be a symbolic link")
        requested.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if requested.exists():
            raise PKIBackupError("recovery drill destination already exists")
        target_dir = requested.parent.resolve(strict=True)
        final_path = target_dir / requested.name
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,180}\.backup", requested.name):
            raise ValueError("recovery drill destination must have a safe backup filename")

        target = f"{self.username}@{self.host}"
        listing_command = (
            "find -- " + shlex.quote(self.remote_directory)
            + " -maxdepth 1 -type f -name 'aegis-recovery-set-*.backup' "
            + "-printf '%T@ %f\\n' | sort -nr | head -n 1"
        )
        try:
            listing = subprocess.run(
                [self.ssh_executable, "-p", str(self.port), *self._ssh_options(),
                 target, listing_command],
                text=True, capture_output=True, timeout=self.timeout_seconds, check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PKIBackupError("could not list off-host recovery sets") from exc
        lines = [line.strip() for line in (listing.stdout or "").splitlines() if line.strip()]
        if not lines:
            raise PKIBackupError("off-host destination contains no paired recovery sets")
        try:
            _, filename = lines[-1].split(maxsplit=1)
        except ValueError as exc:
            raise PKIBackupError("off-host recovery-set listing is malformed") from exc
        if not re.fullmatch(r"aegis-recovery-set-[A-Za-z0-9._-]+\.backup", filename):
            raise PKIBackupError("off-host recovery-set filename is unsafe")
        remote_path = posixpath.join(self.remote_directory, filename)
        try:
            remote_check = subprocess.run(
                [self.ssh_executable, "-p", str(self.port), *self._ssh_options(),
                 target, "sha256sum -- " + shlex.quote(remote_path)],
                text=True, capture_output=True, timeout=self.timeout_seconds, check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PKIBackupError("could not verify off-host recovery-set digest") from exc
        digest_fields = (remote_check.stdout or "").strip().split()
        if not digest_fields or not re.fullmatch(r"[0-9a-f]{64}", digest_fields[0]):
            raise PKIBackupError("off-host recovery-set digest response is malformed")
        expected_digest = digest_fields[0]

        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".aegis-offhost-drill-", suffix=".tmp", dir=target_dir
        )
        os.close(descriptor)
        temporary = Path(temporary_name)
        secure_private_path(temporary)
        try:
            batch = (
                "get " + self._sftp_quote(remote_path) + " "
                + self._sftp_quote(temporary.as_posix()) + "\n"
            )
            subprocess.run(
                [self.sftp_executable, "-b", "-", "-P", str(self.port),
                 *self._ssh_options(), target],
                input=batch, text=True, capture_output=True,
                timeout=self.timeout_seconds, check=True,
            )
            actual_digest = hashlib.sha256(temporary.read_bytes()).hexdigest()
            if not hmac.compare_digest(actual_digest, expected_digest):
                raise PKIBackupError("downloaded off-host recovery set failed SHA-256 verification")
            os.replace(temporary, final_path)
            secure_private_path(final_path)
            if os.name != "nt":
                descriptor = os.open(target_dir, os.O_RDONLY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            return final_path, expected_digest, f"sftp://{target}:{self.port}{remote_path}"
        except (OSError, subprocess.SubprocessError) as exc:
            raise PKIBackupError("off-host recovery-set download failed") from exc
        finally:
            temporary.unlink(missing_ok=True)

    def replicate(self, backup_path: Path, sha256: str) -> str:
        requested_backup = Path(backup_path)
        if requested_backup.is_symlink() or not requested_backup.is_file():
            raise PKIBackupError("off-host source must be a regular backup file")
        backup_path = requested_backup.resolve(strict=True)
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("expected SHA-256 digest is invalid")
        actual = hashlib.sha256(backup_path.read_bytes()).hexdigest()
        if actual != sha256:
            raise PKIBackupError("local backup changed before off-host replication")

        remote_path = posixpath.join(self.remote_directory, backup_path.name)
        batch = (
            "put "
            + self._sftp_quote(backup_path.as_posix())
            + " "
            + self._sftp_quote(remote_path)
            + "\\n"
        )
        target = f"{self.username}@{self.host}"
        try:
            subprocess.run(
                [
                    self.sftp_executable, "-b", "-", "-P", str(self.port),
                    *self._ssh_options(), target,
                ],
                input=batch,
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=True,
            )
            remote_check = f"sha256sum -- {shlex.quote(remote_path)}"
            verified = subprocess.run(
                [
                    self.ssh_executable, "-p", str(self.port),
                    *self._ssh_options(), target, remote_check,
                ],
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PKIBackupError("off-host SFTP transfer or remote verification failed") from exc

        remote_digest = (verified.stdout or "").strip().split()
        if not remote_digest or not re.fullmatch(r"[0-9a-f]{64}", remote_digest[0]):
            raise PKIBackupError("remote backup verification returned no valid SHA-256 digest")
        if remote_digest[0] != sha256:
            raise PKIBackupError("off-host backup SHA-256 does not match the local backup")
        return f"sftp://{target}:{self.port}{remote_path}"


class _ExclusiveFileLock:
    """Small cross-platform non-blocking process lock for scheduled runs."""

    def __init__(self, path: Path):
        self.path = path
        self.handle = None

    def __enter__(self):
        if self.path.is_symlink():
            raise PKIBackupError("backup lock path must not be a symbolic link")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.path, flags, 0o600)
        secure_private_path(self.path)
        self.handle = os.fdopen(descriptor, "r+b")
        try:
            if os.name == "nt":
                import msvcrt
                self.handle.seek(0, os.SEEK_END)
                if self.handle.tell() == 0:
                    self.handle.write(b"0")
                    self.handle.flush()
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError) as exc:
            self.handle.close()
            self.handle = None
            raise PKIBackupError("another process is already running a CA backup") from exc
        return self

    def __exit__(self, exc_type, exc, traceback):
        if self.handle is None:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        finally:
            self.handle.close()
            self.handle = None


class PKIBackupScheduler:
    """Create, restore-verify, optionally replicate, and retain controller security-state backups."""

    def __init__(
        self,
        authority: NodeCertificateAuthority,
        *,
        backup_directory: str,
        ca_passphrase_provider: Callable[[], bytes],
        backup_passphrase_provider: Callable[[], bytes],
        retention_count: int = 30,
        replicator: Optional[BackupReplicator] = None,
        enrollment_service: Optional[NodeEnrollmentService] = None,
        controller_state_backup_provider: Optional[Callable[[bytes], bytes]] = None,
        recovery_set_quiesce: Optional[Callable[[], ContextManager[object]]] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        jitter: Callable[[float], float] = lambda seconds: random.uniform(seconds * 0.95, seconds * 1.05),
    ):
        if not isinstance(authority, NodeCertificateAuthority):
            raise TypeError("authority must be a NodeCertificateAuthority")
        if not callable(ca_passphrase_provider) or not callable(backup_passphrase_provider):
            raise ValueError("CA and backup passphrase providers must be callable")
        if isinstance(retention_count, bool) or not isinstance(retention_count, int) or retention_count < 1:
            raise ValueError("retention_count must be a positive integer")
        if (controller_state_backup_provider is None) != (recovery_set_quiesce is None):
            raise ValueError("controller-state backup provider and recovery-set quiescence barrier must be supplied together")
        if controller_state_backup_provider is not None and not callable(controller_state_backup_provider):
            raise ValueError("controller-state backup provider must be callable")
        if recovery_set_quiesce is not None and not callable(recovery_set_quiesce):
            raise ValueError("recovery-set quiescence barrier must be callable")
        if not callable(clock) or not callable(jitter):
            raise ValueError("clock and jitter must be callable")

        if enrollment_service is not None and (
            not isinstance(enrollment_service, NodeEnrollmentService)
            or enrollment_service.authority is not authority
        ):
            raise ValueError("enrollment_service must belong to the supplied CA authority")

        requested = Path(backup_directory).expanduser()
        if not str(backup_directory).strip():
            raise ValueError("backup_directory is required")
        if requested.is_symlink():
            raise PKIBackupError("backup directory must not be a symbolic link")
        self.backup_directory = requested.resolve()
        self.storage_directory = Path(authority.storage_dir).resolve()
        if (
            self.backup_directory == self.storage_directory
            or self.backup_directory in self.storage_directory.parents
            or self.storage_directory in self.backup_directory.parents
        ):
            raise PKIBackupError("backup directory must be separate from the CA storage directory")

        if enrollment_service is not None:
            enrollment_path = Path(enrollment_service.database_path).resolve()
            ca_files = {
                self.storage_directory / name
                for name in ("ca-key.pem", "ca-cert.pem", "ca-crl.pem", "revocations.sqlite")
            }
            if (
                enrollment_path in ca_files
                or enrollment_path == self.backup_directory
                or self.backup_directory in enrollment_path.parents
            ):
                raise PKIBackupError(
                    "enrollment database must not overlap a CA key/state file or backup directory"
                )
        self.authority = authority
        self.enrollment_service = enrollment_service
        self.controller_state_backup_provider = controller_state_backup_provider
        self.recovery_set_quiesce = recovery_set_quiesce
        self.ca_passphrase_provider = ca_passphrase_provider
        self.backup_passphrase_provider = backup_passphrase_provider
        self.retention_count = retention_count
        self.replicator = replicator
        self.clock = clock
        self.jitter = jitter
        self._run_lock = threading.Lock()

    def _ensure_directory(self) -> None:
        if self.backup_directory.is_symlink():
            raise PKIBackupError("backup directory must not be a symbolic link")
        self.backup_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        secure_private_path(self.backup_directory, directory=True)

    def _verify_backup(self, backup: bytes, backup_passphrase: bytes, ca_passphrase: bytes) -> None:
        with tempfile.TemporaryDirectory(prefix="aegis-ca-verify-") as temporary:
            destination = Path(temporary) / "restored"
            restored_path = restore_ca_backup(
                backup,
                str(destination),
                backup_passphrase=backup_passphrase,
                ca_passphrase=ca_passphrase,
            )
            restored = NodeCertificateAuthority(
                str(restored_path), passphrase=ca_passphrase
            )
            try:
                if restored.certificate_pem != self.authority.certificate_pem:
                    raise PKIBackupError("restored backup CA certificate differs from the active CA")
                if self.enrollment_service is not None:
                    enrollment_path = restored_path / "enrollment.sqlite"
                    if not enrollment_path.is_file():
                        raise PKIBackupError(
                            "controller backup restore omitted the enrollment token database"
                        )
                    import sqlite3
                    restored_db = sqlite3.connect(str(enrollment_path))
                    try:
                        restored_rows = restored_db.execute(
                            "SELECT token_hash,node_id,expires_at,consumed_at "
                            "FROM enrollment_token ORDER BY token_hash"
                        ).fetchall()
                        active_rows = self.enrollment_service._db.execute(
                            "SELECT token_hash,node_id,expires_at,consumed_at "
                            "FROM enrollment_token ORDER BY token_hash"
                        ).fetchall()
                        if restored_rows != active_rows:
                            raise PKIBackupError(
                                "restored enrollment token state differs from active state"
                            )
                    finally:
                        restored_db.close()
            finally:
                restored.close()

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        if os.name == "nt":
            return
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _write_backup(self, data: bytes, created_at: datetime) -> Path:
        timestamp = created_at.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        prefix = "aegis-recovery-set" if self.controller_state_backup_provider is not None else "aegis-ca"
        destination = self.backup_directory / f"{prefix}-{timestamp}-{secrets.token_hex(4)}.backup"
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".aegis-ca-backup-", suffix=".tmp", dir=self.backup_directory
        )
        temporary = Path(temporary_name)
        secure_private_path(temporary)
        try:
            secure_private_path(temporary)
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            secure_private_path(destination)
            self._fsync_directory(self.backup_directory)
            if destination.read_bytes() != data:
                raise PKIBackupError("written backup failed its read-after-write verification")
            return destination
        except Exception:
            try:
                os.close(descriptor)
            except OSError:
                pass
            temporary.unlink(missing_ok=True)
            destination.unlink(missing_ok=True)
            raise

    def _prune(self) -> None:
        backups = sorted(
            (
                path for pattern in ("aegis-ca-*.backup", "aegis-recovery-set-*.backup")
                for path in self.backup_directory.glob(pattern)
                if path.is_file() and not path.is_symlink()
            ),
            key=lambda path: path.stat().st_mtime_ns,
            reverse=True,
        )
        for obsolete in backups[self.retention_count:]:
            obsolete.unlink()
        self._fsync_directory(self.backup_directory)

    def _run_locked(self) -> PKIBackupRunResult:
        ca_passphrase = self.ca_passphrase_provider()
        backup_passphrase = self.backup_passphrase_provider()
        if not isinstance(ca_passphrase, bytes) or len(ca_passphrase) < 16:
            raise ValueError("CA passphrase provider returned an invalid secret")
        if not isinstance(backup_passphrase, bytes) or len(backup_passphrase) < 16:
            raise ValueError("backup passphrase provider returned an invalid secret")
        if hmac.compare_digest(ca_passphrase, backup_passphrase):
            raise ValueError("CA and backup passphrases must be different")

        created_at = self.clock()
        if created_at.tzinfo is None:
            raise ValueError("backup clock must return a timezone-aware datetime")
        with (self.recovery_set_quiesce() if self.recovery_set_quiesce is not None else nullcontext()):
            if self.enrollment_service is None:
                backup = create_ca_backup(
                    self.authority, passphrase=backup_passphrase
                )
                self._verify_backup(backup, backup_passphrase, ca_passphrase)
            else:
                # Keep both state stores frozen through restore verification so
                # concurrent token issue/consume or certificate revocation cannot
                # make a valid snapshot appear inconsistent after it is created.
                with self.enrollment_service._lock:
                    with self.authority._lock:
                        backup = create_ca_backup(
                            self.authority,
                            passphrase=backup_passphrase,
                            enrollment_service=self.enrollment_service,
                        )
                        self._verify_backup(
                            backup, backup_passphrase, ca_passphrase
                        )
    
            controller_state_included = False
            if self.controller_state_backup_provider is not None:
                controller_backup = self.controller_state_backup_provider(backup_passphrase)
                if not isinstance(controller_backup, bytes) or not controller_backup:
                    raise PKIBackupError("controller-state backup provider returned an empty or invalid archive")
                with tempfile.TemporaryDirectory(prefix="aegis-controller-verify-") as temporary:
                    restore_controller_state_backup(
                        controller_backup,
                        Path(temporary) / "restored",
                        passphrase=backup_passphrase,
                    )
                backup = build_recovery_set(
                    backup, controller_backup, created_at=created_at
                )
                controller_state_included = True
        backup_path = self._write_backup(backup, created_at)
        digest = hashlib.sha256(backup).hexdigest()
        remote_reference = None
        if self.replicator is not None:
            try:
                remote_reference = self.replicator.replicate(backup_path, digest)
            except Exception as exc:
                raise PKIBackupReplicationError(
                    "local CA backup is verified, but off-host replication failed",
                    backup_path=backup_path,
                ) from exc
        self._prune()
        return PKIBackupRunResult(
            backup_path=backup_path,
            sha256=digest,
            size_bytes=len(backup),
            created_at=created_at.astimezone(timezone.utc),
            replicated=self.replicator is not None,
            remote_reference=remote_reference,
            controller_state_included=controller_state_included,
        )

    def run_once(self) -> PKIBackupRunResult:
        if not self._run_lock.acquire(blocking=False):
            raise PKIBackupError("a CA backup run is already in progress")
        try:
            self._ensure_directory()
            with _ExclusiveFileLock(self.backup_directory / ".aegis-pki-backup.lock"):
                return self._run_locked()
        finally:
            self._run_lock.release()

    def run_forever(
        self,
        stop_event: threading.Event,
        *,
        interval_seconds: float = 86400.0,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)) or interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        while not stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:
                if on_error is not None:
                    try:
                        on_error(exc)
                    except Exception:
                        pass
            try:
                delay = float(self.jitter(float(interval_seconds)))
            except Exception:
                delay = float(interval_seconds)
            stop_event.wait(max(1.0, delay))
