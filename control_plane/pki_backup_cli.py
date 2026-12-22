"""Operator CLI for one-time verified AEGIS CA backup and replication."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Optional, Sequence

from .pki import NodeCertificateAuthority, NodeEnrollmentService, PKIError
from .controller_state_backup import create_controller_state_backup
from .durable_scheduler import DurableSchedulerStore
from .node_store import NodeStateStore
from .state_store import SQLiteStateRepository
from .pki_backup import PKIBackupError
from .pki_backup_service import (
    PKIBackupReplicationError,
    PKIBackupScheduler,
    SFTPBackupDestination,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-pki-backup",
        description="Create, restore-verify, and optionally replicate an encrypted AEGIS controller security-state backup.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    backup = commands.add_parser(
        "backup-once",
        help="Create and verify one CA backup; suitable for systemd timers and Windows Scheduled Tasks.",
    )
    backup.add_argument("--pki-dir", required=True)
    backup.add_argument("--backup-dir", required=True)
    backup.add_argument("--ca-passphrase-file", required=True)
    backup.add_argument("--backup-passphrase-file", required=True)
    backup.add_argument("--enrollment-db")
    backup.add_argument("--node-registry")
    backup.add_argument("--desired-state-db")
    backup.add_argument("--scheduler-db")
    backup.add_argument(
        "--controller-runtime-stopped", action="store_true",
        help="confirm the AEGIS controller service and remote listeners are stopped for a consistent paired recovery point",
    )
    backup.add_argument("--retention-count", type=int, default=30)
    backup.add_argument("--sftp-host")
    backup.add_argument("--sftp-user")
    backup.add_argument("--sftp-dir")
    backup.add_argument("--sftp-identity-file")
    backup.add_argument("--sftp-known-hosts-file")
    backup.add_argument("--sftp-port", type=int, default=22)
    backup.add_argument("--sftp-timeout-seconds", type=float, default=45.0)
    return parser


def _read_secret_file(path_value: str, label: str) -> tuple[Path, bytes]:
    requested = Path(path_value).expanduser()
    if requested.is_symlink() or not requested.is_file():
        raise ValueError(f"{label} must be an existing regular file, not a symlink")
    path = requested.resolve(strict=True)
    if os.name != "nt":
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise ValueError(f"{label} permissions must be owner-only (0600)")
    secret = path.read_bytes().rstrip(b"\r\n")
    if len(secret) < 16:
        raise ValueError(f"{label} must contain at least 16 bytes")
    return path, secret


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    authority = None
    enrollment_service = None
    node_registry = None
    state_repository = None
    scheduler_store = None
    try:
        pki_dir = Path(args.pki_dir).expanduser().resolve()
        backup_dir_requested = Path(args.backup_dir).expanduser()
        if backup_dir_requested.is_symlink():
            raise ValueError("backup directory must not be a symbolic link")
        backup_dir = backup_dir_requested.resolve()
        if not (pki_dir / "ca-key.pem").is_file() or not (pki_dir / "ca-cert.pem").is_file():
            raise ValueError("configured CA key and certificate must already exist; refusing to create a new CA")

        ca_file, ca_passphrase = _read_secret_file(
            args.ca_passphrase_file, "CA passphrase file"
        )
        backup_file, backup_passphrase = _read_secret_file(
            args.backup_passphrase_file, "backup passphrase file"
        )
        if ca_file == backup_file:
            raise ValueError("CA and backup passphrases must use separate secret files")
        if ca_passphrase == backup_passphrase:
            raise ValueError("CA and backup passphrases must be different")
        for secret_file in (ca_file, backup_file):
            if _inside(secret_file, pki_dir) or _inside(secret_file, backup_dir):
                raise ValueError("passphrase files must be outside both CA storage and backup directories")

        sftp_values = (
            args.sftp_host, args.sftp_user, args.sftp_dir,
            args.sftp_identity_file, args.sftp_known_hosts_file,
        )
        replicator = None
        if any(value is not None for value in sftp_values):
            if not all(value is not None for value in sftp_values):
                raise ValueError(
                    "SFTP replication requires --sftp-host, --sftp-user, --sftp-dir, "
                    "--sftp-identity-file, and --sftp-known-hosts-file"
                )
            replicator = SFTPBackupDestination(
                host=args.sftp_host,
                username=args.sftp_user,
                remote_directory=args.sftp_dir,
                identity_file=args.sftp_identity_file,
                known_hosts_file=args.sftp_known_hosts_file,
                port=args.sftp_port,
                timeout_seconds=args.sftp_timeout_seconds,
            )

        controller_paths = (
            args.node_registry, args.desired_state_db, args.scheduler_db,
        )
        controller_state_enabled = any(value is not None for value in controller_paths)
        if controller_state_enabled and not all(value is not None for value in controller_paths):
            raise ValueError(
                "paired controller recovery requires --node-registry, --desired-state-db, and --scheduler-db together"
            )
        if controller_state_enabled and not args.controller_runtime_stopped:
            raise ValueError(
                "paired controller recovery requires --controller-runtime-stopped; stop the AEGIS service and remote listeners first"
            )

        authority = NodeCertificateAuthority(
            str(pki_dir), passphrase=ca_passphrase
        )
        if args.enrollment_db:
            enrollment_path = Path(args.enrollment_db).expanduser()
            if enrollment_path.is_symlink() or not enrollment_path.is_file():
                raise ValueError(
                    "enrollment database must be an existing regular file, not a symlink"
                )
            enrollment_service = NodeEnrollmentService(
                fleet=None,
                authority=authority,
                database_path=str(enrollment_path),
            )
        controller_state_backup_provider = None
        recovery_set_quiesce = None
        if controller_state_enabled:
            node_path = Path(args.node_registry).expanduser()
            state_path = Path(args.desired_state_db).expanduser()
            scheduler_path = Path(args.scheduler_db).expanduser()
            for path, label in (
                (node_path, "node registry"),
                (state_path, "desired-state database"),
                (scheduler_path, "scheduler database"),
            ):
                if path.is_symlink() or not path.is_file():
                    raise ValueError(f"{label} must be an existing regular file, not a symlink")
            resolved_paths = (node_path.resolve(), state_path.resolve(), scheduler_path.resolve())
            if len(set(resolved_paths)) != 3:
                raise ValueError("node registry, desired-state, and scheduler stores must be separate files")
            if any(
                _inside(path, backup_dir) or _inside(path, pki_dir)
                for path in resolved_paths
            ):
                raise ValueError("controller-state stores must be outside CA and backup directories")

            node_registry = NodeStateStore(str(resolved_paths[0])).open_registry()
            state_repository = SQLiteStateRepository(str(resolved_paths[1]))
            scheduler_store = DurableSchedulerStore(str(resolved_paths[2]))

            def assert_controller_stopped():
                lease = scheduler_store.current_controller_lease()
                if lease is None:
                    return
                lease_until = datetime.fromisoformat(lease.lease_until)
                if lease_until.tzinfo is None or lease_until.astimezone(timezone.utc) > datetime.now(timezone.utc):
                    raise ValueError(
                        "controller lease is still active; stop the controller and wait for its lease to expire before backing up"
                    )

            @contextmanager
            def recovery_quiescence():
                # The operator stops the whole service (including mTLS
                # listeners) before invoking this offline CLI. The persisted
                # lease check fails closed if a controller still owns a live
                # lease, and is repeated after both archives are captured.
                if not args.controller_runtime_stopped:
                    raise ValueError("controller runtime stop confirmation is required")
                assert_controller_stopped()
                yield
                assert_controller_stopped()

            controller_state_backup_provider = lambda passphrase: create_controller_state_backup(
                node_registry, state_repository, scheduler_store,
                passphrase=passphrase,
            )
            recovery_set_quiesce = recovery_quiescence

        scheduler = PKIBackupScheduler(
            authority,
            backup_directory=str(backup_dir),
            ca_passphrase_provider=lambda: ca_passphrase,
            backup_passphrase_provider=lambda: backup_passphrase,
            retention_count=args.retention_count,
            replicator=replicator,
            enrollment_service=enrollment_service,
            controller_state_backup_provider=controller_state_backup_provider,
            recovery_set_quiesce=recovery_set_quiesce,
        )
        result = scheduler.run_once()
        print(json.dumps({
            "backup_path": str(result.backup_path),
            "sha256": result.sha256,
            "size_bytes": result.size_bytes,
            "created_at": result.created_at.isoformat(),
            "replicated": result.replicated,
            "enrollment_database_included": enrollment_service is not None,
            "controller_state_included": result.controller_state_included,
            "remote_reference": result.remote_reference,
        }, sort_keys=True))
        return 0
    except PKIBackupReplicationError as exc:
        print(json.dumps({
            "error": str(exc),
            "local_backup_path": str(exc.backup_path),
            "off_host_replication": "failed",
            "local_backup_retained": True,
        }, sort_keys=True), file=sys.stderr)
        return 3
    except (OSError, ValueError, PKIError, PKIBackupError, sqlite3.Error) as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    finally:
        if enrollment_service is not None:
            enrollment_service.close()
        if scheduler_store is not None:
            scheduler_store.close()
        if state_repository is not None:
            state_repository.close()
        if authority is not None:
            authority.close()


if __name__ == "__main__":
    raise SystemExit(main())
