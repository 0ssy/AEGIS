"""Safely stop AEGIS, create a paired recovery set, and restore prior service state."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from typing import Callable


def _service_manager(platform_name: str) -> str:
    return "windows" if platform_name == "nt" else "systemd"


def _run_service_command(
    service: str, action: str, *, manager: str,
    runner: Callable = subprocess.run,
) -> subprocess.CompletedProcess:
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", service):
        raise ValueError("controller service name contains unsupported characters")
    if manager == "systemd":
        command = ["systemctl", action, service]
    elif manager == "windows":
        command_text = (
            f"Stop-Service -Name '{service}' -Force -ErrorAction Stop"
            if action == "stop"
            else f"Start-Service -Name '{service}' -ErrorAction Stop"
        )
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command_text]
    else:
        raise ValueError("unsupported service manager")
    result = runner(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"could not {action} controller service {service}: "
            f"{(result.stderr or result.stdout or 'service manager returned an error').strip()}"
        )
    return result


def _service_is_active(
    service: str, *, manager: str, runner: Callable = subprocess.run,
) -> bool:
    if manager == "systemd":
        result = runner(
            ["systemctl", "is-active", "--quiet", service],
            capture_output=True, text=True, check=False,
        )
        if result.returncode == 0:
            return True
        if result.returncode == 3:
            return False
        raise RuntimeError(
            f"could not determine systemd service state for {service}: "
            f"{(result.stderr or result.stdout or 'unknown service state').strip()}"
        )
    if manager == "windows":
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", service):
            raise ValueError("Windows service name contains unsupported characters")
        result = runner(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             f"(Get-Service -Name '{service}' -ErrorAction Stop).Status.ToString()"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"could not determine Windows service state for {service}")
        state = result.stdout.strip().lower()
        if state == "running":
            return True
        if state == "stopped":
            return False
        raise RuntimeError(f"controller service {service} is in transitional state {state!r}")
    raise ValueError("unsupported service manager")


def _wait_for_expired_controller_lease(
    scheduler_database: str | Path, *, timeout_seconds: float = 300.0,
    poll_seconds: float = 1.0, sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> None:
    path = Path(scheduler_database).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError("scheduler database must be an existing regular file, not a symlink")
    if timeout_seconds <= 0 or poll_seconds <= 0:
        raise ValueError("lease wait timeout and polling interval must be positive")
    deadline = time.monotonic() + timeout_seconds
    while True:
        connection = sqlite3.connect(
            path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2.0
        )
        try:
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if "controller_lease" not in tables:
                raise ValueError("scheduler database is missing controller_lease")
            row = connection.execute(
                "SELECT lease_until FROM controller_lease WHERE singleton=1"
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            return
        try:
            lease_until = datetime.fromisoformat(row[0])
        except (TypeError, ValueError) as exc:
            raise ValueError("controller lease expiry is malformed") from exc
        if lease_until.tzinfo is None:
            raise ValueError("controller lease expiry must include a timezone")
        if lease_until.astimezone(timezone.utc) <= clock().astimezone(timezone.utc):
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                "controller lease did not expire before the paired-backup timeout"
            )
        sleep(min(poll_seconds, remaining))


def run_paired_backup(
    args: argparse.Namespace, *, runner: Callable = subprocess.run,
    manager: str | None = None,
) -> int:
    manager = manager or _service_manager(os.name)
    was_active = _service_is_active(args.controller_service, manager=manager, runner=runner)
    stopped_by_us = False
    try:
        if was_active:
            _run_service_command(
                args.controller_service, "stop", manager=manager, runner=runner
            )
            stopped_by_us = True
        _wait_for_expired_controller_lease(
            args.scheduler_db,
            timeout_seconds=args.lease_wait_timeout,
            poll_seconds=args.lease_poll_interval,
        )
        command = [
            sys.executable, "-m", "control_plane.pki_backup_cli", "backup-once",
            "--pki-dir", args.pki_dir,
            "--backup-dir", args.backup_dir,
            "--ca-passphrase-file", args.ca_passphrase_file,
            "--backup-passphrase-file", args.backup_passphrase_file,
            "--node-registry", args.node_registry,
            "--desired-state-db", args.desired_state_db,
            "--scheduler-db", args.scheduler_db,
            "--controller-runtime-stopped",
            "--retention-count", str(args.retention_count),
        ]
        if args.enrollment_db:
            command.extend(["--enrollment-db", args.enrollment_db])
        for option, value in (
            ("--sftp-host", args.sftp_host),
            ("--sftp-user", args.sftp_user),
            ("--sftp-dir", args.sftp_dir),
            ("--sftp-identity-file", args.sftp_identity_file),
            ("--sftp-known-hosts-file", args.sftp_known_hosts_file),
        ):
            if value:
                command.extend([option, value])
        if args.sftp_port:
            command.extend(["--sftp-port", str(args.sftp_port)])
        result = runner(command, capture_output=True, text=True, check=False)
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr)
        return result.returncode
    finally:
        if stopped_by_us:
            _run_service_command(
                args.controller_service, "start", manager=manager, runner=runner
            )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Stop the controller, wait for its durable lease to expire, create a paired backup, and restore its prior service state."
    )
    parser.add_argument("--controller-service", required=True)
    parser.add_argument("--pki-dir", required=True)
    parser.add_argument("--backup-dir", required=True)
    parser.add_argument("--ca-passphrase-file", required=True)
    parser.add_argument("--backup-passphrase-file", required=True)
    parser.add_argument("--node-registry", required=True)
    parser.add_argument("--desired-state-db", required=True)
    parser.add_argument("--scheduler-db", required=True)
    parser.add_argument("--enrollment-db")
    parser.add_argument("--retention-count", type=int, default=30)
    parser.add_argument("--lease-wait-timeout", type=float, default=300.0)
    parser.add_argument("--lease-poll-interval", type=float, default=1.0)
    parser.add_argument("--sftp-host")
    parser.add_argument("--sftp-user")
    parser.add_argument("--sftp-dir")
    parser.add_argument("--sftp-identity-file")
    parser.add_argument("--sftp-known-hosts-file")
    parser.add_argument("--sftp-port", type=int, default=22)
    args = parser.parse_args(argv)
    sftp_values = (
        args.sftp_host, args.sftp_user, args.sftp_dir,
        args.sftp_identity_file, args.sftp_known_hosts_file,
    )
    if any(sftp_values) and not all(sftp_values):
        parser.error("SFTP replication requires host, user, directory, identity, and known_hosts")
    try:
        return run_paired_backup(args)
    except (OSError, ValueError, RuntimeError, TimeoutError, sqlite3.Error) as exc:
        print(f"paired backup failed: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
