import hashlib
import os
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from control_plane.pki import NodeCertificateAuthority
from control_plane.pki_backup import PKIBackupError, restore_ca_backup
from tests.private_path_assertions import assert_private_path
from control_plane.pki_backup_service import (
    PKIBackupReplicationError,
    PKIBackupScheduler,
    SFTPBackupDestination,
)


class TestPKIBackupScheduler(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ca_passphrase = b"backup-service-ca-passphrase"
        self.backup_passphrase = b"backup-service-separate-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )

    def tearDown(self):
        self.authority.close()
        self.temp.cleanup()

    def _scheduler(self, backup_dir, **kwargs):
        return PKIBackupScheduler(
            self.authority,
            backup_directory=str(backup_dir),
            ca_passphrase_provider=lambda: self.ca_passphrase,
            backup_passphrase_provider=lambda: self.backup_passphrase,
            **kwargs,
        )

    def test_run_once_writes_encrypted_restore_verified_backup(self):
        scheduler = self._scheduler(self.root / "backups")
        result = scheduler.run_once()
        self.assertTrue(result.backup_path.is_file())
        self.assertEqual(result.size_bytes, result.backup_path.stat().st_size)
        self.assertEqual(
            hashlib.sha256(result.backup_path.read_bytes()).hexdigest(),
            result.sha256,
        )
        self.assertNotIn(b"BEGIN", result.backup_path.read_bytes())
        assert_private_path(self, result.backup_path)
        assert_private_path(self, result.backup_path.parent, directory=True)
        self.assertFalse(result.replicated)
        restored_path = restore_ca_backup(
            result.backup_path.read_bytes(),
            str(self.root / "manual-restore"),
            backup_passphrase=self.backup_passphrase,
            ca_passphrase=self.ca_passphrase,
        )
        restored = NodeCertificateAuthority(
            str(restored_path), passphrase=self.ca_passphrase
        )
        try:
            self.assertEqual(
                restored.certificate_pem, self.authority.certificate_pem
            )
        finally:
            restored.close()

    def test_retention_prunes_only_after_verified_backup(self):
        instants = [
            datetime(2026, 1, 1, tzinfo=timezone.utc),
            datetime(2026, 1, 2, tzinfo=timezone.utc),
            datetime(2026, 1, 3, tzinfo=timezone.utc),
        ]
        scheduler = self._scheduler(
            self.root / "retained",
            retention_count=2,
            clock=lambda: instants.pop(0),
        )
        results = [scheduler.run_once() for _ in range(3)]
        backups = list((self.root / "retained").glob("aegis-ca-*.backup"))
        self.assertEqual(len(backups), 2)
        self.assertFalse(results[0].backup_path.exists())
        self.assertTrue(results[1].backup_path.exists())
        self.assertTrue(results[2].backup_path.exists())

    def test_failed_off_host_replication_keeps_local_backup_and_old_history(self):
        class FailingReplicator:
            def replicate(self, backup_path, sha256):
                raise RuntimeError("remote unavailable")

        backup_dir = self.root / "replication-failure"
        backup_dir.mkdir()
        previous = backup_dir / "aegis-ca-previous.backup"
        previous.write_bytes(b"previous verified backup")
        scheduler = self._scheduler(
            backup_dir, retention_count=1, replicator=FailingReplicator()
        )
        with self.assertRaises(PKIBackupReplicationError) as caught:
            scheduler.run_once()
        self.assertTrue(caught.exception.backup_path.is_file())
        self.assertTrue(previous.exists())
        self.assertTrue(caught.exception.backup_path.exists())

    def test_ca_and_backup_passphrases_must_be_independent(self):
        scheduler = PKIBackupScheduler(
            self.authority,
            backup_directory=str(self.root / "same-passphrase"),
            ca_passphrase_provider=lambda: self.ca_passphrase,
            backup_passphrase_provider=lambda: self.ca_passphrase,
        )
        with self.assertRaisesRegex(ValueError, "must be different"):
            scheduler.run_once()

    def test_backup_directory_must_be_separate_from_ca_storage(self):
        with self.assertRaisesRegex(PKIBackupError, "separate"):
            self._scheduler(self.root / "ca" / "backups")
        with self.assertRaisesRegex(PKIBackupError, "separate"):
            self._scheduler(self.root)

    def test_process_lock_prevents_overlapping_scheduled_runs(self):
        entered = threading.Event()
        release = threading.Event()

        class BlockingReplicator:
            def replicate(self, backup_path, sha256):
                entered.set()
                release.wait(5)
                return "sftp://backup-host/backups/" + backup_path.name

        backup_dir = self.root / "locked"
        first = self._scheduler(
            backup_dir, replicator=BlockingReplicator()
        )
        second = self._scheduler(backup_dir)
        errors = []

        worker = threading.Thread(
            target=lambda: first.run_once(), daemon=True
        )
        worker.start()
        self.assertTrue(entered.wait(10))
        try:
            with self.assertRaisesRegex(PKIBackupError, "already running"):
                second.run_once()
        finally:
            release.set()
            worker.join(timeout=10)
        self.assertFalse(worker.is_alive())


class TestSFTPBackupDestination(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.identity = self.root / "backup-key"
        self.known_hosts = self.root / "known_hosts"
        self.identity.write_text("test-key-material", encoding="utf-8")
        if os.name != "nt":
            self.identity.chmod(0o600)
        self.known_hosts.write_text(
            "backup.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
            encoding="utf-8",
        )
        self.backup = self.root / "aegis-ca-test.backup"
        self.backup.write_bytes(b"encrypted backup bytes")
        self.digest = hashlib.sha256(self.backup.read_bytes()).hexdigest()
        self.destination = SFTPBackupDestination(
            host="backup.example",
            username="aegis",
            remote_directory="/srv/aegis-backups",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known_hosts),
            port=2222,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_sftp_upload_requires_host_key_check_and_remote_hash_match(self):
        responses = [
            subprocess.CompletedProcess([], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                [], 0,
                stdout=f"{self.digest}  /srv/aegis-backups/{self.backup.name}\n",
                stderr="",
            ),
        ]
        with patch(
            "control_plane.pki_backup_service.subprocess.run",
            side_effect=responses,
        ) as run:
            remote = self.destination.replicate(self.backup, self.digest)
        self.assertEqual(
            remote,
            f"sftp://aegis@backup.example:2222/srv/aegis-backups/{self.backup.name}",
        )
        self.assertEqual(run.call_count, 2)
        sftp_args = run.call_args_list[0].args[0]
        self.assertIn("-oStrictHostKeyChecking=yes", sftp_args)
        self.assertIn("-oIdentitiesOnly=yes", sftp_args)
        self.assertIn("put", run.call_args_list[0].kwargs["input"])
        ssh_args = run.call_args_list[1].args[0]
        self.assertIn("sha256sum", ssh_args[-1])

    def test_remote_hash_mismatch_is_rejected(self):
        responses = [
            subprocess.CompletedProcess([], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                [], 0, stdout=("0" * 64) + "  remote-file\n", stderr=""
            ),
        ]
        with patch(
            "control_plane.pki_backup_service.subprocess.run",
            side_effect=responses,
        ):
            with self.assertRaisesRegex(PKIBackupError, "does not match"):
                self.destination.replicate(self.backup, self.digest)

    @unittest.skipIf(os.name == "nt", "creating symbolic links requires Windows Developer Mode or elevated privilege")
    def test_rejects_symlinked_identity_file_and_unsafe_remote_path(self):
        link = self.root / "identity-link"
        link.symlink_to(self.identity)
        with self.assertRaisesRegex(ValueError, "regular file"):
            SFTPBackupDestination(
                host="backup.example",
                username="aegis",
                remote_directory="/srv/aegis-backups",
                identity_file=str(link),
                known_hosts_file=str(self.known_hosts),
            )
        with self.assertRaisesRegex(ValueError, "traverse"):
            SFTPBackupDestination(
                host="backup.example",
                username="aegis",
                remote_directory="/srv/../etc",
                identity_file=str(self.identity),
                known_hosts_file=str(self.known_hosts),
            )


if __name__ == "__main__":
    unittest.main()
