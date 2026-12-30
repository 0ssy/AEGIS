import io
import json
import os
from pathlib import Path
import shutil
import tarfile
from concurrent.futures import ThreadPoolExecutor
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from control_plane.storage import (
    LocalFilesystemVolumeProvider,
    SnapshotIntegrityError,
    StorageCapacityError,
    StorageError,
    VolumeConflictError,
    VolumeNotFoundError,
)
from control_plane.volume_encryption import VolumeEncryptionError
from tests.windows_permissions import assert_private_path


class Clock:
    def __init__(self):
        self.value = datetime(2026, 12, 22, tzinfo=timezone.utc)

    def __call__(self):
        result = self.value
        self.value += timedelta(seconds=1)
        return result


class LocalFilesystemVolumeProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "node-a-storage"
        self.clock = Clock()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root),
            node_id="node-a",
            clock=self.clock,
        )

    def tearDown(self):
        self.provider.close()
        self.temp.cleanup()

    def create_volume(self, volume_id="data", scope="project-a", capacity=1024 * 1024):
        return self.provider.provision(scope, volume_id, capacity)

    def write_file(self, volume, relative_path, data):
        path = Path(volume.path) / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def test_provision_creates_private_node_affine_volume(self):
        from tests.private_path_assertions import assert_private_path
        volume = self.create_volume()
        self.assertEqual(volume.node_id, "node-a")
        self.assertEqual(volume.scope, "project-a")
        self.assertEqual(volume.volume_id, "data")
        self.assertTrue(Path(volume.path).is_dir())
        self.assertEqual(volume.used_bytes, 0)
        volume_path = Path(volume.path)
        assert_private_path(self, volume_path, directory=True)

    def test_volume_metadata_survives_provider_restart(self):
        volume = self.create_volume()
        (Path(volume.path) / "state.db").write_bytes(b"durable-state")
        self.provider.close()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root), node_id="node-a", clock=self.clock
        )
        volume = self.provider.get_volume("project-a", "data")
        self.assertEqual(volume.capacity_bytes, 1024 * 1024)
        self.assertEqual((Path(volume.path) / "state.db").read_bytes(), b"durable-state")

    def test_volume_identifiers_reject_path_traversal(self):
        for volume_id in ("../escape", ".", "..", "/tmp/escape", "has space"):
            with self.subTest(volume_id=volume_id), self.assertRaises(ValueError):
                self.provider.provision("project-a", volume_id, 1024)

    def test_scope_isolation_prevents_cross_project_lookup(self):
        self.create_volume(scope="project-a")
        with self.assertRaises(VolumeNotFoundError):
            self.provider.get_volume("project-b", "data")

    def test_provision_rejects_duplicate_volume(self):
        self.create_volume()
        with self.assertRaises(VolumeConflictError):
            self.create_volume()

    def test_capacity_reservations_fail_closed(self):
        with patch(
            "control_plane.storage.shutil.disk_usage",
            return_value=SimpleNamespace(free=1000),
        ):
            self.provider.provision("project-a", "first", 700)
            with self.assertRaises(StorageCapacityError):
                self.provider.provision("project-a", "second", 400)

    def test_single_writer_attachment_is_idempotent_and_exclusive(self):
        volume = self.create_volume()
        path = self.provider.attach("project-a", "data", "web")
        self.assertEqual(path, volume.path)
        self.assertEqual(self.provider.attach("project-a", "data", "web"), path)
        with self.assertRaises(VolumeConflictError):
            self.provider.attach("project-a", "data", "worker")
        self.assertEqual(self.provider.get_volume("project-a", "data").attached_to, "web")

    def test_detach_workload_releases_all_of_its_volume_claims(self):
        self.create_volume("data-a")
        self.create_volume("data-b")
        self.provider.attach("project-a", "data-a", "web")
        self.provider.attach("project-a", "data-b", "web")
        self.assertEqual(self.provider.detach_workload("project-a", "web"), 2)
        self.assertIsNone(self.provider.get_volume("project-a", "data-a").attached_to)
        self.assertIsNone(self.provider.get_volume("project-a", "data-b").attached_to)

    def test_concurrent_attach_attempts_preserve_single_writer_invariant(self):
        self.create_volume()
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.provider.attach, "project-a", "data", "web-a")
            second = pool.submit(self.provider.attach, "project-a", "data", "web-b")
            outcomes = []
            for future in (first, second):
                try:
                    outcomes.append(("attached", future.result()))
                except VolumeConflictError:
                    outcomes.append(("conflict", None))
        self.assertEqual(
            sorted(item[0] for item in outcomes),
            ["attached", "conflict"],
        )
        attached = self.provider.get_volume("project-a", "data").attached_to
        self.assertIn(attached, {"web-a", "web-b"})

    def test_concurrent_attach_and_delete_never_leave_a_dangling_claim(self):
        self.create_volume()
        barrier = threading.Barrier(2)

        def attach():
            barrier.wait()
            try:
                self.provider.attach("project-a", "data", "web", generation=1)
                return "attached"
            except VolumeNotFoundError:
                return "missing"

        def delete():
            barrier.wait()
            try:
                self.provider.delete("project-a", "data")
                return "deleted"
            except VolumeConflictError:
                return "blocked"
            except VolumeNotFoundError:
                return "missing"

        with ThreadPoolExecutor(max_workers=2) as pool:
            attach_result = pool.submit(attach)
            delete_result = pool.submit(delete)
            outcomes = {attach_result.result(), delete_result.result()}
        self.assertIn(outcomes, ({"attached", "blocked"}, {"missing", "deleted"}))

    def test_attached_volume_cannot_be_deleted_or_snapshotted(self):
        self.create_volume()
        self.provider.attach("project-a", "data", "web")
        with self.assertRaises(VolumeConflictError):
            self.provider.delete("project-a", "data")
        with self.assertRaises(VolumeConflictError):
            self.provider.create_snapshot("project-a", "data")

    def test_detach_and_delete_are_scoped_and_idempotent(self):
        self.create_volume()
        self.provider.attach("project-a", "data", "web")
        self.assertFalse(self.provider.detach("project-a", "data", "other"))
        self.assertTrue(self.provider.detach("project-a", "data", "web"))
        self.assertFalse(self.provider.detach("project-a", "data", "web"))
        self.assertTrue(self.provider.delete("project-a", "data"))
        with self.assertRaises(VolumeNotFoundError):
            self.provider.get_volume("project-a", "data")

    def test_data_survives_detach_and_new_generation_reattach(self):
        volume = self.create_volume()
        path = self.provider.attach("project-a", "data", "database", generation=1)
        (Path(path) / "records.db").write_bytes(b"generation-one-data")
        self.provider.detach("project-a", "data", "database", generation=1)
        next_path = self.provider.attach(
            "project-a", "data", "database", generation=2
        )
        self.assertEqual(next_path, path)
        self.assertEqual(
            (Path(next_path) / "records.db").read_bytes(),
            b"generation-one-data",
        )
        self.provider.detach("project-a", "data", "database", generation=2)

    def test_snapshot_restore_preserves_file_contents(self):
        volume = self.create_volume()
        path = self.provider.attach("project-a", "data", "web")
        (Path(path) / "db").mkdir()
        (Path(path) / "db" / "records.bin").write_bytes(b"persistent-data\x00\x01")
        self.provider.detach("project-a", "data", "web")
        snapshot = self.provider.create_snapshot("project-a", "data", "snapshot-1")
        restored = self.provider.restore_snapshot(snapshot.snapshot_id, "restored")
        self.assertEqual(
            (Path(restored.path) / "db" / "records.bin").read_bytes(),
            b"persistent-data\x00\x01",
        )
        self.assertEqual(restored.node_id, "node-a")

    def test_snapshot_refuses_symlinked_volume_entries(self):
        volume = self.create_volume()
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("outside", encoding="utf-8")
        try:
            (Path(volume.path) / "escape").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable on this platform")
        with self.assertRaises(StorageError):
            self.provider.create_snapshot("project-a", "data")

    def test_snapshot_retention_keeps_only_configured_count(self):
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(Path(self.temp.name) / "retention"),
            node_id="node-a",
            max_snapshots_per_volume=2,
            clock=self.clock,
        )
        try:
            volume = provider.provision("project-a", "data", 1024 * 1024)
            for index in range(3):
                path = Path(volume.path) / "records"
                path.write_text(str(index), encoding="utf-8")
                provider.create_snapshot("project-a", "data", f"snapshot-{index}")
            self.assertEqual(len(provider.list_snapshots("project-a", "data")), 2)
        finally:
            provider.close()

    def test_interrupted_snapshot_write_leaves_no_partial_archive_or_record(self):
        self.create_volume()
        with patch(
            "control_plane.storage.tarfile.open",
            side_effect=OSError("simulated storage write failure"),
        ):
            with self.assertRaisesRegex(OSError, "simulated storage write failure"):
                self.provider.create_snapshot("project-a", "data", "interrupted")
        self.assertEqual(self.provider.list_snapshots("project-a", "data"), ())
        self.assertEqual(list(self.provider.snapshots_dir.glob("*.tar")), [])
        self.assertEqual(list(self.provider.snapshots_dir.glob(".snapshot-*.tmp")), [])

    def test_snapshot_can_be_deleted_without_deleting_volume(self):
        self.create_volume()
        snapshot = self.provider.create_snapshot("project-a", "data", "delete-me")
        self.assertTrue(self.provider.delete_snapshot(snapshot.snapshot_id))
        self.assertFalse(self.provider.delete_snapshot(snapshot.snapshot_id))
        self.assertEqual(self.provider.get_volume("project-a", "data").volume_id, "data")

    def test_live_volume_storage_encryption_is_required_and_persisted(self):
        class Verifier:
            def __init__(self, result):
                self.result = result
            def verify(self, path):
                return self.result

        encrypted_root = Path(self.temp.name) / "encrypted-root"
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(encrypted_root),
            node_id="node-encrypted",
            require_encrypted_storage=True,
            encryption_verifier=Verifier(True),
        )
        volume = provider.provision("project-a", "database", 1024 * 1024)
        self.assertTrue(volume.at_rest_encryption_enforced)
        provider.close()

        with self.assertRaisesRegex(VolumeEncryptionError, "requires an encryption verifier"):
            LocalFilesystemVolumeProvider(
                root_dir=str(encrypted_root), node_id="node-encrypted"
            )
        with self.assertRaisesRegex(VolumeEncryptionError, "requires an encryption verifier"):
            LocalFilesystemVolumeProvider(
                root_dir=str(encrypted_root), node_id="node-encrypted",
                encryption_verifier=Verifier(False),
            )

        reopened = LocalFilesystemVolumeProvider(
            root_dir=str(encrypted_root), node_id="node-encrypted",
            encryption_verifier=Verifier(True),
        )
        try:
            self.assertTrue(
                reopened.get_volume("project-a", "database").at_rest_encryption_enforced
            )
        finally:
            reopened.close()

    def test_required_encryption_rejects_plaintext_nested_volumes_mount(self):
        class Verifier:
            def __init__(self):
                self.results = iter((True, False))
            def verify(self, path):
                return next(self.results)
        with self.assertRaisesRegex(
            VolumeEncryptionError, "storage root and volumes directory"
        ):
            LocalFilesystemVolumeProvider(
                root_dir=str(Path(self.temp.name) / "nested-plaintext"),
                node_id="node-a",
                require_encrypted_storage=True,
                encryption_verifier=Verifier(),
            )

    def test_required_encryption_fails_closed_without_verifier_or_luks(self):
        with self.assertRaisesRegex(ValueError, "requires an encryption_verifier"):
            LocalFilesystemVolumeProvider(
                root_dir=str(Path(self.temp.name) / "missing-verifier"),
                node_id="node-a",
                require_encrypted_storage=True,
            )
        class Verifier:
            def verify(self, path):
                return False
        with self.assertRaisesRegex(VolumeEncryptionError, "both be on verified encrypted filesystems"):
            LocalFilesystemVolumeProvider(
                root_dir=str(Path(self.temp.name) / "plaintext"),
                node_id="node-a",
                require_encrypted_storage=True,
                encryption_verifier=Verifier(),
            )

    def test_snapshot_checksum_detects_corruption_before_restore(self):
        volume = self.create_volume()
        (Path(volume.path) / "file.txt").write_text("good", encoding="utf-8")
        snapshot = self.provider.create_snapshot("project-a", "data", "snapshot-corrupt")
        with open(snapshot.archive_path, "ab") as handle:
            handle.write(b"tamper")
        with self.assertRaises(SnapshotIntegrityError):
            self.provider.restore_snapshot(snapshot.snapshot_id, "should-not-exist")
        with self.assertRaises(VolumeNotFoundError):
            self.provider.get_volume("project-a", "should-not-exist")
        self.assertEqual(self.provider.get_volume("project-a", "data").volume_id, "data")
        self.assertEqual(self.provider.get_snapshot(snapshot.snapshot_id).snapshot_id, snapshot.snapshot_id)

    def test_restore_rejects_existing_target_volume(self):
        volume = self.create_volume()
        (Path(volume.path) / "file.txt").write_text("data", encoding="utf-8")
        snapshot = self.provider.create_snapshot("project-a", "data")
        with self.assertRaises(VolumeConflictError):
            self.provider.restore_snapshot(snapshot.snapshot_id, "data")

    def test_restore_capacity_must_not_shrink_source_volume(self):
        volume = self.create_volume(capacity=4096)
        snapshot = self.provider.create_snapshot("project-a", "data")
        with self.assertRaises(StorageCapacityError):
            self.provider.restore_snapshot(snapshot.snapshot_id, "small", capacity_bytes=1024)

    def test_portable_backup_import_and_restore_to_another_node(self):
        volume = self.create_volume()
        (Path(volume.path) / "records.txt").write_text("cross-node-data", encoding="utf-8")
        snapshot = self.provider.create_snapshot("project-a", "data", "snapshot-portable")
        backup = self.provider.create_backup(snapshot.snapshot_id, "backup-portable")

        other_root = Path(self.temp.name) / "node-b-storage"
        other = LocalFilesystemVolumeProvider(
            root_dir=str(other_root), node_id="node-b", clock=self.clock
        )
        try:
            imported = other.import_backup(
                backup.archive_path,
                "imported-backup",
                expected_sha256=backup.sha256,
                scope="project-a",
            )
            restored = other.restore_backup(imported.backup_id, "data-restored")
            self.assertEqual(restored.node_id, "node-b")
            self.assertEqual(
                (Path(restored.path) / "records.txt").read_text(encoding="utf-8"),
                "cross-node-data",
            )
        finally:
            other.close()

    def test_import_backup_file_uses_only_the_configured_import_directory(self):
        volume = self.create_volume()
        (Path(volume.path) / "records.txt").write_text("portable", encoding="utf-8")
        snapshot = self.provider.create_snapshot("project-a", "data", "snap-import")
        backup = self.provider.create_backup(snapshot.snapshot_id, "backup-import")
        other = LocalFilesystemVolumeProvider(
            root_dir=str(Path(self.temp.name) / "node-b-import"), node_id="node-b"
        )
        try:
            copied = other.imports_dir / "portable.tar"
            shutil.copyfile(backup.archive_path, copied)
            imported = other.import_backup_file(
                copied.name, "backup-on-b",
                expected_sha256=backup.sha256, scope="project-a",
            )
            restored = other.restore_backup(imported.backup_id, "restored-on-b")
            self.assertEqual(
                (Path(restored.path) / "records.txt").read_text(encoding="utf-8"),
                "portable",
            )
        finally:
            other.close()

    def test_backup_import_rejects_wrong_checksum(self):
        volume = self.create_volume()
        (Path(volume.path) / "records.txt").write_text("data", encoding="utf-8")
        snapshot = self.provider.create_snapshot("project-a", "data")
        backup = self.provider.create_backup(snapshot.snapshot_id)
        other = LocalFilesystemVolumeProvider(
            root_dir=str(Path(self.temp.name) / "other"), node_id="node-b"
        )
        try:
            with self.assertRaises(SnapshotIntegrityError):
                other.import_backup(
                    backup.archive_path, "bad-backup",
                    expected_sha256="0" * 64, scope="project-a",
                )
        finally:
            other.close()

    def test_interrupted_backup_copy_leaves_no_partial_backup(self):
        volume = self.create_volume()
        (Path(volume.path) / "file.txt").write_text("data", encoding="utf-8")
        snapshot = self.provider.create_snapshot("project-a", "data")
        with patch(
            "control_plane.storage.shutil.copyfile",
            side_effect=OSError("simulated backup copy failure"),
        ):
            with self.assertRaisesRegex(OSError, "simulated backup copy failure"):
                self.provider.create_backup(snapshot.snapshot_id, "interrupted-backup")
        self.assertEqual(self.provider.list_backups("project-a", "data"), ())
        self.assertEqual(list(self.provider.backups_dir.glob("*.tar")), [])
        self.assertEqual(list(self.provider.backups_dir.glob(".backup-*.tmp")), [])

    def test_backup_retention_keeps_only_configured_count(self):
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(Path(self.temp.name) / "backup-retention"),
            node_id="node-a",
            max_backups_per_volume=1,
            clock=self.clock,
        )
        try:
            volume = provider.provision("project-a", "data", 1024 * 1024)
            (Path(volume.path) / "file.txt").write_text("v1", encoding="utf-8")
            first = provider.create_snapshot("project-a", "data", "snap-1")
            first_backup = provider.create_backup(first.snapshot_id, "backup-1")
            (Path(volume.path) / "file.txt").write_text("v2", encoding="utf-8")
            second = provider.create_snapshot("project-a", "data", "snap-2")
            provider.create_backup(second.snapshot_id, "backup-2")
            self.assertEqual(
                [item.backup_id for item in provider.list_backups("project-a", "data")],
                ["backup-2"],
            )
            with self.assertRaises(StorageError):
                provider.get_backup(first_backup.backup_id)
        finally:
            provider.close()

    def test_restore_rejects_archive_path_traversal(self):
        archive_path = Path(self.temp.name) / "malicious.tar"
        manifest = {
            "format_version": 1,
            "scope": "project-a",
            "volume_id": "source",
            "source_node_id": "node-a",
            "capacity_bytes": 4096,
            "used_bytes": 1,
            "created_at": "2026-12-22T00:00:00+00:00",
        }
        with tarfile.open(archive_path, "w") as archive:
            raw = json.dumps(manifest).encode()
            info = tarfile.TarInfo("AEGIS-MANIFEST.json")
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
            evil = tarfile.TarInfo("../escape.txt")
            evil.size = 1
            archive.addfile(evil, io.BytesIO(b"x"))
        digest = self.provider._digest_file(archive_path)[1]
        imported = self.provider.import_backup(
            str(archive_path), "malicious", expected_sha256=digest, scope="project-a"
        )
        with self.assertRaises(SnapshotIntegrityError):
            self.provider.restore_backup(imported.backup_id, "restored")
        self.assertFalse((Path(self.temp.name) / "escape.txt").exists())
        with self.assertRaises(VolumeNotFoundError):
            self.provider.get_volume("project-a", "restored")

    def test_import_rejects_oversized_backup_before_copy(self):
        source = Path(self.temp.name) / "too-large.tar"
        source.write_bytes(b"x" * 8)
        with patch.object(
            LocalFilesystemVolumeProvider, "MAX_ARCHIVE_BYTES", 4
        ):
            with self.assertRaises(SnapshotIntegrityError):
                self.provider.import_backup(
                    str(source), "large", expected_sha256=self.provider._digest_file(source)[1],
                    scope="project-a",
                )


if __name__ == "__main__":
    unittest.main()
