import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from control_plane.pki import NodeCertificateAuthority, NodeEnrollmentService
from control_plane.durable_scheduler import DurableSchedulerStore
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeRegistry
from control_plane.state_store import SQLiteStateRepository
from control_plane.pki_backup_cli import main


class PKIBackupCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.pki_dir = self.root / "pki"
        self.backup_dir = self.root / "backups"
        self.ca_passphrase = b"cli-ca-passphrase-independent"
        self.backup_passphrase = b"cli-backup-passphrase-separate"
        authority = NodeCertificateAuthority(
            str(self.pki_dir), passphrase=self.ca_passphrase
        )
        authority.close()
        self.ca_file = self.root / "ca.pass"
        self.backup_file = self.root / "backup.pass"
        self.ca_file.write_bytes(self.ca_passphrase)
        self.backup_file.write_bytes(self.backup_passphrase)
        if os.name != "nt":
            self.ca_file.chmod(0o600)
            self.backup_file.chmod(0o600)

    def tearDown(self):
        self.temp.cleanup()

    def _args(self, *extra):
        return [
            "backup-once",
            "--pki-dir", str(self.pki_dir),
            "--backup-dir", str(self.backup_dir),
            "--ca-passphrase-file", str(self.ca_file),
            "--backup-passphrase-file", str(self.backup_file),
            *extra,
        ]

    def test_creates_verified_backup_without_printing_secrets(self):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args())
        self.assertEqual(status, 0, errors.getvalue())
        result = json.loads(output.getvalue())
        backup = Path(result["backup_path"])
        self.assertTrue(backup.is_file())
        self.assertEqual(result["replicated"], False)
        self.assertNotIn(self.ca_passphrase.decode(), output.getvalue())
        self.assertNotIn(self.backup_passphrase.decode(), output.getvalue())

    def test_cli_can_include_enrollment_database_in_controller_backup(self):
        authority = NodeCertificateAuthority(
            str(self.pki_dir), passphrase=self.ca_passphrase
        )
        enrollment_path = self.root / "enrollment.sqlite"
        enrollment = NodeEnrollmentService(
            fleet=None, authority=authority, database_path=str(enrollment_path)
        )
        enrollment.close()
        authority.close()

        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args("--enrollment-db", str(enrollment_path)))
        self.assertEqual(status, 0, errors.getvalue())
        result = json.loads(output.getvalue())
        self.assertTrue(result["enrollment_database_included"])
        self.assertTrue(Path(result["backup_path"]).is_file())

    def _controller_store_args(self):
        node_path = self.root / "nodes.json"
        NodeStateStore(node_path).save(NodeRegistry())
        state_path = self.root / "state.sqlite"
        scheduler_path = self.root / "scheduler.sqlite"
        repository = SQLiteStateRepository(str(state_path))
        scheduler = DurableSchedulerStore(str(scheduler_path))
        repository.close()
        scheduler.close()
        return (
            "--node-registry", str(node_path),
            "--desired-state-db", str(state_path),
            "--scheduler-db", str(scheduler_path),
        )

    def test_cli_creates_paired_recovery_set_when_runtime_is_stopped(self):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args(
                *self._controller_store_args(),
                "--controller-runtime-stopped",
            ))
        self.assertEqual(status, 0, errors.getvalue())
        result = json.loads(output.getvalue())
        self.assertTrue(result["controller_state_included"])
        self.assertTrue(Path(result["backup_path"]).name.startswith("aegis-recovery-set-"))
        self.assertTrue(Path(result["backup_path"]).is_file())

    def test_cli_refuses_paired_backup_without_runtime_stop_confirmation(self):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args(*self._controller_store_args()))
        self.assertEqual(status, 2)
        self.assertIn("--controller-runtime-stopped", errors.getvalue())

    def test_cli_refuses_paired_backup_while_controller_lease_is_live(self):
        paths = self._controller_store_args()
        scheduler_path = paths[-1]
        scheduler = DurableSchedulerStore(scheduler_path)
        from datetime import datetime, timezone
        scheduler.acquire_controller(
            "still-running-controller", lease_seconds=300,
            now=datetime.now(timezone.utc),
        )
        scheduler.close()
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args(*paths, "--controller-runtime-stopped"))
        self.assertEqual(status, 2)
        self.assertIn("lease is still active", errors.getvalue())

    def test_refuses_reused_passphrase_file(self):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main([
                "backup-once",
                "--pki-dir", str(self.pki_dir),
                "--backup-dir", str(self.backup_dir),
                "--ca-passphrase-file", str(self.ca_file),
                "--backup-passphrase-file", str(self.ca_file),
            ])
        self.assertEqual(status, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("separate secret files", errors.getvalue())

    def test_refuses_secret_file_inside_ca_or_backup_directory(self):
        unsafe = self.pki_dir / "backup.pass"
        unsafe.write_bytes(self.backup_passphrase)
        if os.name != "nt":
            unsafe.chmod(0o600)
        args = self._args()
        args[args.index(str(self.backup_file))] = str(unsafe)
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(args)
        self.assertEqual(status, 2)
        self.assertIn("outside both CA storage", errors.getvalue())

    @unittest.skipIf(os.name == "nt", "POSIX permission-bit check is not available on Windows")
    def test_refuses_world_or_group_readable_secret_files(self):
        self.ca_file.chmod(0o644)
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args())
        self.assertEqual(status, 2)
        self.assertIn("owner-only", errors.getvalue())

    def test_partial_sftp_configuration_is_rejected(self):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(self._args("--sftp-host", "backup.example"))
        self.assertEqual(status, 2)
        self.assertIn("requires --sftp-host", errors.getvalue())

    def test_failed_replication_reports_and_retains_verified_local_backup(self):
        class FailingDestination:
            def __init__(self, **kwargs):
                pass

            def replicate(self, backup_path, sha256):
                raise RuntimeError("remote host unavailable")

        output = io.StringIO()
        errors = io.StringIO()
        with patch(
            "control_plane.pki_backup_cli.SFTPBackupDestination",
            FailingDestination,
        ):
            with redirect_stdout(output), redirect_stderr(errors):
                status = main(self._args(
                    "--sftp-host", "backup.example",
                    "--sftp-user", "aegis",
                    "--sftp-dir", "/srv/backups",
                    "--sftp-identity-file", str(self.ca_file),
                    "--sftp-known-hosts-file", str(self.backup_file),
                ))
        self.assertEqual(status, 3)
        result = json.loads(errors.getvalue())
        self.assertTrue(result["local_backup_retained"])
        self.assertTrue(Path(result["local_backup_path"]).is_file())


if __name__ == "__main__":
    unittest.main()
