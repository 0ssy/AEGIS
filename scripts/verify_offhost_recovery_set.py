"""Fetch and drill the newest paired recovery set from the configured off-host SFTP store."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from control_plane.pki_backup_service import SFTPBackupDestination
from control_plane.recovery_drill import run_recovery_drill


def _secret(path_value: str, label: str) -> bytes:
    path = Path(path_value).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must be an existing regular file, not a symlink")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise ValueError(f"{label} permissions must be owner-only (0600)")
    value = path.read_bytes().rstrip(b"\\r\\n")
    if len(value) < 16:
        raise ValueError(f"{label} must contain at least 16 bytes")
    return value


def _write_report(path_value: str, report: dict) -> None:
    destination = Path(path_value).expanduser()
    if destination.is_symlink():
        raise ValueError("report destination must not be a symbolic link")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".aegis-drill-report-", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write("\\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        if os.name != "nt":
            os.chmod(destination, 0o600)
            directory_fd = os.open(destination.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch the newest off-host paired recovery set, verify its digest, and perform an isolated restore drill."
    )
    parser.add_argument("--sftp-host", required=True)
    parser.add_argument("--sftp-user", required=True)
    parser.add_argument("--sftp-dir", required=True)
    parser.add_argument("--sftp-identity-file", required=True)
    parser.add_argument("--sftp-known-hosts-file", required=True)
    parser.add_argument("--sftp-port", type=int, default=22)
    parser.add_argument("--ca-passphrase-file", required=True)
    parser.add_argument("--backup-passphrase-file", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report-file", required=True)
    args = parser.parse_args(argv)

    try:
        ca_secret = _secret(args.ca_passphrase_file, "CA passphrase file")
        backup_secret = _secret(args.backup_passphrase_file, "backup passphrase file")
        if ca_secret == backup_secret:
            raise ValueError("CA and backup passphrases must be different")

        work_dir = Path(args.work_dir).expanduser()
        if work_dir.is_symlink():
            raise ValueError("recovery drill work directory must not be a symbolic link")
        work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(work_dir, 0o700)

        destination = SFTPBackupDestination(
            host=args.sftp_host,
            username=args.sftp_user,
            remote_directory=args.sftp_dir,
            identity_file=args.sftp_identity_file,
            known_hosts_file=args.sftp_known_hosts_file,
            port=args.sftp_port,
        )
        with tempfile.TemporaryDirectory(prefix="aegis-offhost-drill-", dir=work_dir) as temporary:
            local_backup = Path(temporary) / "aegis-recovery-set-offhost.backup"
            backup_path, digest, remote_reference = destination.fetch_latest_recovery_set(local_backup)
            drill = run_recovery_drill(
                backup_path,
                backup_passphrase=backup_secret,
                ca_passphrase=ca_secret,
            )
            report = {
                "schema_version": "1.0",
                "drill_timestamp": datetime.now(timezone.utc).isoformat(),
                "success": True,
                "source": "off-host-sftp",
                "remote_reference": remote_reference,
                "backup_filename": backup_path.name,
                "backup_sha256": digest,
                "backup_size_bytes": backup_path.stat().st_size,
                "host_identity": f"{args.sftp_user}@{args.sftp_host}:{args.sftp_port}",
                "drill": drill,
            }
            _write_report(args.report_file, report)
            print(json.dumps({
                "success": True,
                "backup_sha256": digest,
                "remote_reference": remote_reference,
                "report_file": args.report_file,
            }, sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        failure = {
            "schema_version": "1.0",
            "drill_timestamp": datetime.now(timezone.utc).isoformat(),
            "success": False,
            "error": str(exc),
        }
        try:
            _write_report(args.report_file, failure)
        except OSError:
            pass
        print(json.dumps(failure, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
