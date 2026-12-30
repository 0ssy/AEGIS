import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from control_plane.pki_backup_service import PKIBackupError, SFTPBackupDestination
from tests.private_path_assertions import assert_private_path


class TestOffhostRecoveryFetch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.identity = self.root / "identity"
        self.known_hosts = self.root / "known_hosts"
        self.identity.write_text("key", encoding="utf-8")
        self.known_hosts.write_text("backup.example ssh-ed25519 AAAA\n", encoding="utf-8")
        if os.name != "nt":
            self.identity.chmod(0o600)
        self.payload = b"encrypted paired recovery set"
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.destination = SFTPBackupDestination(
            host="backup.example", username="aegis",
            remote_directory="/srv/aegis-backups",
            identity_file=str(self.identity), known_hosts_file=str(self.known_hosts),
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_fetches_newest_remote_set_and_publishes_only_verified_bytes(self):
        calls = []
        def fake_run(command, **kwargs):
            calls.append((command, kwargs))
            if command[0].lower().endswith("whoami.exe"):
                return subprocess.CompletedProcess(command, 0, "User Name: TEST\\user\nSID: S-1-5-21-1\n", "")
            if command[0].lower().endswith("icacls.exe"):
                return subprocess.CompletedProcess(command, 0, "TEST\\user:(F)\n", "")
            if command[0] == "ssh" and "find --" in command[-1]:
                return subprocess.CompletedProcess(command, 0, "1790000000 aegis-recovery-set-20261222T020000Z-abcd.backup\n", "")
            if command[0] == "ssh" and "sha256sum" in command[-1]:
                return subprocess.CompletedProcess(command, 0, f"{self.digest}  remote\n", "")
            if command[0] == "sftp":
                batch = kwargs["input"]
                self.assertIn("get", batch)
                Path(batch.split()[-1].strip('"')).write_bytes(self.payload)
                return subprocess.CompletedProcess(command, 0, "", "")
            raise AssertionError(command)

        target = self.root / "work" / "download.backup"
        with patch("control_plane.pki_backup_service.subprocess.run", side_effect=fake_run):
            path, digest, remote = self.destination.fetch_latest_recovery_set(target)
        self.assertEqual(path.read_bytes(), self.payload)
        self.assertEqual(digest, self.digest)
        self.assertIn("aegis-recovery-set-20261222", remote)
        assert_private_path(self, path)
        transport_calls = [call for call in calls if call[0][0] in ("ssh", "sftp")]
        self.assertEqual(len(transport_calls), 3)
        self.assertTrue(any("-oStrictHostKeyChecking=yes" in c[0] for c in transport_calls))

    def test_rejects_empty_remote_directory(self):
        with patch(
            "control_plane.pki_backup_service.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ):
            with self.assertRaisesRegex(PKIBackupError, "no paired recovery sets"):
                self.destination.fetch_latest_recovery_set(self.root / "work" / "x.backup")

    def test_rejects_unsafe_remote_filename(self):
        with patch(
            "control_plane.pki_backup_service.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, "1 ../../evil.backup\n", ""),
        ):
            with self.assertRaisesRegex(PKIBackupError, "unsafe"):
                self.destination.fetch_latest_recovery_set(self.root / "work" / "x.backup")

    def test_download_hash_mismatch_never_publishes_file(self):
        def fake_run(command, **kwargs):
            if command[0].lower().endswith("whoami.exe"):
                return subprocess.CompletedProcess(command, 0, "User Name: TEST\\user\nSID: S-1-5-21-1\n", "")
            if command[0].lower().endswith("icacls.exe"):
                return subprocess.CompletedProcess(command, 0, "TEST\\user:(F)\n", "")
            if command[0] == "ssh" and "find --" in command[-1]:
                return subprocess.CompletedProcess(command, 0, "1 aegis-recovery-set-latest.backup\n", "")
            if command[0] == "ssh":
                return subprocess.CompletedProcess(command, 0, f"{self.digest} remote\n", "")
            batch = kwargs["input"]
            Path(batch.split()[-1].strip('"')).write_bytes(b"tampered")
            return subprocess.CompletedProcess(command, 0, "", "")
        target = self.root / "work" / "download.backup"
        with patch("control_plane.pki_backup_service.subprocess.run", side_effect=fake_run):
            with self.assertRaisesRegex(PKIBackupError, "SHA-256"):
                self.destination.fetch_latest_recovery_set(target)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
