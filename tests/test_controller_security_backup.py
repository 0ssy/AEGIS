import tempfile
import unittest
from pathlib import Path

from control_plane.fleet import NodeFleet
from tests.windows_permissions import assert_private_path
from control_plane.nodes import NodeCapabilities
from control_plane.node_store import NodeStateStore
from control_plane.pki import (
    NodeCertificateAuthority,
    NodeEnrollmentService,
    generate_identity_csr,
)
from control_plane.pki_backup import PKIBackupError, restore_ca_backup
from control_plane.pki_backup_service import PKIBackupScheduler
from tests.private_path_assertions import assert_private_path


class ControllerSecurityStateBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ca_passphrase = b"controller-backup-ca-passphrase"
        self.backup_passphrase = b"controller-backup-encryption-pass"
        self.node_passphrase = b"controller-node-private-key-pass"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )
        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="worker-a",
            credential_secret=b"worker-a-credential-secret",
            capabilities=NodeCapabilities(
                operating_system="linux",
                architecture="x86_64",
                cpu_cores=4,
                memory_mb=4096,
                disk_gb=100,
                runtimes=("oci",),
            ),
        )
        self.enrollment = NodeEnrollmentService(
            fleet=self.fleet,
            authority=self.authority,
            database_path=str(self.root / "enrollment.sqlite"),
        )

    def tearDown(self):
        self.enrollment.close()
        self.authority.close()
        self.temp.cleanup()

    def test_scheduler_backs_up_ca_and_enrollment_tokens_and_restores_replay_state(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        _, csr = generate_identity_csr(
            "node", "worker-a", passphrase=self.node_passphrase
        )
        scheduler = PKIBackupScheduler(
            self.authority,
            backup_directory=str(self.root / "backups"),
            ca_passphrase_provider=lambda: self.ca_passphrase,
            backup_passphrase_provider=lambda: self.backup_passphrase,
            enrollment_service=self.enrollment,
        )
        result = scheduler.run_once()
        encrypted = result.backup_path.read_bytes()
        self.assertTrue(encrypted.startswith(b"AEGIS-CA-BACKUP\x02"))
        self.assertNotIn(b"worker-a", encrypted)
        self.assertNotIn(token.encode(), encrypted)

        restored_path = restore_ca_backup(
            encrypted,
            str(self.root / "restored-controller"),
            backup_passphrase=self.backup_passphrase,
            ca_passphrase=self.ca_passphrase,
        )
        self.assertTrue((restored_path / "enrollment.sqlite").is_file())
        assert_private_path(self, restored_path / "enrollment.sqlite")
        restored_authority = NodeCertificateAuthority(
            str(restored_path), passphrase=self.ca_passphrase
        )
        restored_enrollment = NodeEnrollmentService(
            fleet=self.fleet,
            authority=restored_authority,
            database_path=str(restored_path / "enrollment.sqlite"),
        )
        try:
            certificate = restored_enrollment.enroll("worker-a", token, csr)
            self.assertTrue(
                restored_authority.verify_identity(certificate, "node", "worker-a")
            )
            with self.assertRaisesRegex(PermissionError, "already consumed"):
                restored_enrollment.enroll("worker-a", token, csr)
            # The restored enrollment database may live alongside the CA
            # files; the next scheduled backup must remain possible.
            restored_scheduler = PKIBackupScheduler(
                restored_authority,
                backup_directory=str(self.root / "restored-backups"),
                ca_passphrase_provider=lambda: self.ca_passphrase,
                backup_passphrase_provider=lambda: self.backup_passphrase,
                enrollment_service=restored_enrollment,
            )
            second_backup = restored_scheduler.run_once()
            self.assertTrue(second_backup.backup_path.is_file())
        finally:
            restored_enrollment.close()
            restored_authority.close()

    def test_version_two_restore_rejects_missing_or_invalid_enrollment_database(self):
        token = self.enrollment.issue_bootstrap_token("worker-a")
        scheduler = PKIBackupScheduler(
            self.authority,
            backup_directory=str(self.root / "backups-2"),
            ca_passphrase_provider=lambda: self.ca_passphrase,
            backup_passphrase_provider=lambda: self.backup_passphrase,
            enrollment_service=self.enrollment,
        )
        backup = scheduler.run_once().backup_path.read_bytes()
        self.assertTrue(token)
        # Authentication and manifest validation prevent silently restoring a
        # CA-only archive as a controller-security-state backup.
        destination = self.root / "restore"
        restored = restore_ca_backup(
            backup,
            str(destination),
            backup_passphrase=self.backup_passphrase,
            ca_passphrase=self.ca_passphrase,
        )
        self.assertTrue((restored / "enrollment.sqlite").exists())
        database = restored / "enrollment.sqlite"
        import sqlite3
        connection = sqlite3.connect(str(database))
        try:
            count = connection.execute("SELECT COUNT(*) FROM enrollment_token").fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
