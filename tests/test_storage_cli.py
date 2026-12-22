import json
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from control_plane.storage import LocalFilesystemVolumeProvider
from control_plane.storage_cli import main


class StorageCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root_a = Path(self.temp.name) / "node-a"
        self.root_b = Path(self.temp.name) / "node-b"

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, root, node, *args):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main([
                "--root-dir", str(root),
                "--node-id", node,
                *args,
            ])
        return status, output.getvalue(), errors.getvalue()

    def test_volume_cli_creates_and_lists_without_disclosing_host_paths(self):
        status, output, errors = self.run_cli(
            self.root_a, "node-a",
            "volume", "create", "--scope", "project-a",
            "--volume-id", "database", "--capacity-bytes", "1048576",
        )
        self.assertEqual(status, 0, errors)
        record = json.loads(output)
        self.assertEqual(record["volume_id"], "database")
        self.assertNotIn("path", record)

        status, output, errors = self.run_cli(
            self.root_a, "node-a", "volume", "list", "--scope", "project-a"
        )
        self.assertEqual(status, 0, errors)
        self.assertEqual(json.loads(output)[0]["volume_id"], "database")

    def test_cli_imports_and_restores_portable_backup_on_another_node(self):
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root_a), node_id="node-a"
        )
        try:
            volume = provider.provision("project-a", "database", 1024 * 1024)
            (Path(volume.path) / "records.db").write_bytes(b"portable-cli-data")
            snapshot = provider.create_snapshot("project-a", "database", "snapshot-1")
            backup = provider.create_backup(snapshot.snapshot_id, "backup-1")
            backup_path = Path(backup.archive_path)
            digest = backup.sha256
        finally:
            provider.close()

        self.root_b.mkdir(parents=True, exist_ok=True)
        other = LocalFilesystemVolumeProvider(
            root_dir=str(self.root_b), node_id="node-b"
        )
        try:
            copied = other.imports_dir / "database.tar"
            shutil.copyfile(backup_path, copied)
        finally:
            other.close()

        status, output, errors = self.run_cli(
            self.root_b, "node-b",
            "backup", "import",
            "--filename", "database.tar",
            "--backup-id", "backup-from-node-a",
            "--scope", "project-a",
            "--sha256", digest,
        )
        self.assertEqual(status, 0, errors)
        imported = json.loads(output)
        self.assertEqual(imported["backup_id"], "backup-from-node-a")
        self.assertNotIn("archive_path", imported)

        status, output, errors = self.run_cli(
            self.root_b, "node-b",
            "backup", "restore",
            "--backup-id", "backup-from-node-a",
            "--new-volume-id", "database-restored",
        )
        self.assertEqual(status, 0, errors)
        restored = json.loads(output)
        self.assertEqual(restored["node_id"], "node-b")
        self.assertNotIn("path", restored)

        other = LocalFilesystemVolumeProvider(
            root_dir=str(self.root_b), node_id="node-b"
        )
        try:
            volume = other.get_volume("project-a", "database-restored")
            self.assertEqual(
                (Path(volume.path) / "records.db").read_bytes(),
                b"portable-cli-data",
            )
        finally:
            other.close()

    @patch("control_plane.storage_cli.LinuxLUKSEncryptionVerifier")
    def test_cli_can_require_verified_luks_storage(self, verifier_cls):
        verifier_cls.return_value.verify.return_value = True
        status, output, errors = self.run_cli(
            self.root_a, "node-a",
            "--require-encrypted-storage",
            "volume", "create", "--scope", "project-a",
            "--volume-id", "encrypted-database", "--capacity-bytes", "1048576",
        )
        self.assertEqual(status, 0, errors)
        self.assertTrue(json.loads(output)["at_rest_encryption_enforced"])
        self.assertEqual(verifier_cls.return_value.verify.call_count, 2)

    def test_cli_returns_nonzero_for_invalid_storage_request(self):
        status, output, errors = self.run_cli(
            self.root_a, "node-a",
            "volume", "delete", "--scope", "project-a", "--volume-id", "missing",
        )
        self.assertEqual(status, 2)
        self.assertEqual(output, "")
        self.assertIn("does not exist", errors)


if __name__ == "__main__":
    unittest.main()
