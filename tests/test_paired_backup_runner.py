import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock

from scripts.run_paired_backup import (
    _service_is_active, _wait_for_expired_controller_lease, run_paired_backup,
)


class TestPairedBackupRunner(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.scheduler = self.root / "scheduler.sqlite"
        connection = sqlite3.connect(self.scheduler)
        connection.execute(
            "CREATE TABLE controller_lease (singleton INTEGER PRIMARY KEY, lease_until TEXT NOT NULL)"
        )
        connection.commit()
        connection.close()

    def tearDown(self):
        self.temp.cleanup()

    def _lease(self, expiry):
        connection = sqlite3.connect(self.scheduler)
        connection.execute("DELETE FROM controller_lease")
        connection.execute(
            "INSERT INTO controller_lease(singleton, lease_until) VALUES (1, ?)",
            (expiry.isoformat(),),
        )
        connection.commit()
        connection.close()

    def test_wait_returns_when_no_controller_lease_exists(self):
        _wait_for_expired_controller_lease(self.scheduler, timeout_seconds=1)

    def test_wait_returns_for_expired_timezone_aware_lease(self):
        self._lease(datetime.now(timezone.utc) - timedelta(seconds=1))
        _wait_for_expired_controller_lease(self.scheduler, timeout_seconds=1)

    def test_wait_fails_closed_for_naive_lease_timestamp(self):
        self._lease(datetime.now().replace(tzinfo=None))
        with self.assertRaisesRegex(ValueError, "timezone"):
            _wait_for_expired_controller_lease(self.scheduler, timeout_seconds=1)

    def test_wait_times_out_while_lease_is_live(self):
        self._lease(datetime.now(timezone.utc) + timedelta(minutes=5))
        with self.assertRaises(TimeoutError):
            _wait_for_expired_controller_lease(
                self.scheduler, timeout_seconds=0.01, poll_seconds=0.005
            )

    def test_systemd_state_distinguishes_active_and_inactive(self):
        active = Mock(return_value=CompletedProcess([], 0, "", ""))
        inactive = Mock(return_value=CompletedProcess([], 3, "", ""))
        self.assertTrue(_service_is_active("aegis.service", manager="systemd", runner=active))
        self.assertFalse(_service_is_active("aegis.service", manager="systemd", runner=inactive))

    def test_service_is_restarted_even_when_backup_command_fails(self):
        self._lease(datetime.now(timezone.utc) - timedelta(seconds=1))
        args = type("Args", (), {
            "controller_service": "aegis.service",
            "scheduler_db": str(self.scheduler),
            "lease_wait_timeout": 1,
            "lease_poll_interval": 0.01,
            "pki_dir": "/pki", "backup_dir": "/backups",
            "ca_passphrase_file": "/secrets/ca",
            "backup_passphrase_file": "/secrets/backup",
            "node_registry": "/state/nodes.json",
            "desired_state_db": "/state/desired.sqlite",
            "scheduler_db": str(self.scheduler),
            "enrollment_db": None,
            "retention_count": 30,
            "sftp_host": None, "sftp_user": None, "sftp_dir": None,
            "sftp_identity_file": None, "sftp_known_hosts_file": None,
            "sftp_port": 22,
        })()
        calls = []
        def fake_runner(command, **kwargs):
            calls.append(command)
            if command[:3] == ["systemctl", "is-active", "--quiet"]:
                return CompletedProcess(command, 0, "", "")
            if command[:2] == ["systemctl", "stop"]:
                return CompletedProcess(command, 0, "", "")
            if command[1:4] == ["-m", "control_plane.pki_backup_cli", "backup-once"]:
                return CompletedProcess(command, 2, "", "backup failed")
            if command[:2] == ["systemctl", "start"]:
                return CompletedProcess(command, 0, "", "")
            raise AssertionError(command)
        result = run_paired_backup(args, runner=fake_runner, manager="systemd")
        self.assertEqual(result, 2)
        self.assertEqual(calls[0][:3], ["systemctl", "is-active", "--quiet"])
        self.assertEqual(calls[1][:2], ["systemctl", "stop"])
        self.assertEqual(calls[-1][:2], ["systemctl", "start"])

    def test_initially_stopped_controller_is_not_started_by_backup_runner(self):
        self._lease(datetime.now(timezone.utc) - timedelta(seconds=1))
        args = type("Args", (), {
            "controller_service": "aegis.service", "scheduler_db": str(self.scheduler),
            "lease_wait_timeout": 1, "lease_poll_interval": 0.01,
            "pki_dir": "/pki", "backup_dir": "/backups",
            "ca_passphrase_file": "/secrets/ca", "backup_passphrase_file": "/secrets/backup",
            "node_registry": "/state/nodes.json", "desired_state_db": "/state/desired.sqlite",
            "enrollment_db": None, "retention_count": 30,
            "sftp_host": None, "sftp_user": None, "sftp_dir": None,
            "sftp_identity_file": None, "sftp_known_hosts_file": None, "sftp_port": 22,
        })()
        calls = []
        def fake_runner(command, **kwargs):
            calls.append(command)
            if command[:3] == ["systemctl", "is-active", "--quiet"]:
                return CompletedProcess(command, 3, "", "")
            return CompletedProcess(command, 0, "", "")
        self.assertEqual(run_paired_backup(args, runner=fake_runner, manager="systemd"), 0)
        self.assertFalse(any(command[:2] == ["systemctl", "start"] for command in calls))


if __name__ == "__main__":
    unittest.main()
