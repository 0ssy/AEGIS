from pathlib import Path
import tempfile
import unittest

from control_plane.backup_crypto import (
    MAGIC,
    BackupEncryptionError,
    decrypt_file,
    encrypt_file,
)
from control_plane.storage import (
    LocalFilesystemVolumeProvider,
    SnapshotIntegrityError,
    VolumeNotFoundError,
)


class BackupCryptoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key = b"k" * 32
        self.source = self.root / "source.tar"
        self.source.write_bytes((b"AEGIS encrypted backup payload\x00" * 10000))

    def tearDown(self):
        self.temp.cleanup()

    def test_streaming_encrypt_decrypt_round_trip_and_key_id(self):
        encrypted = self.root / "encrypted.aegis"
        restored = self.root / "restored.tar"
        encrypt_file(self.source, encrypted, key_id="backup-2026", key=self.key)
        key_id = decrypt_file(
            encrypted, restored, keyring={"backup-2026": self.key},
            max_plaintext_bytes=1024 * 1024,
        )
        self.assertEqual(key_id, "backup-2026")
        self.assertEqual(restored.read_bytes(), self.source.read_bytes())
        self.assertNotEqual(encrypted.read_bytes(), self.source.read_bytes())

    def test_authentication_failure_removes_partial_plaintext(self):
        encrypted = self.root / "encrypted.aegis"
        restored = self.root / "restored.tar"
        encrypt_file(self.source, encrypted, key_id="key-a", key=self.key)
        data = bytearray(encrypted.read_bytes())
        data[-20] ^= 0x01
        encrypted.write_bytes(data)
        with self.assertRaisesRegex(BackupEncryptionError, "authentication failed"):
            decrypt_file(
                encrypted, restored, keyring={"key-a": self.key},
                max_plaintext_bytes=1024 * 1024,
            )
        self.assertFalse(restored.exists())

    def test_unknown_key_and_size_limit_fail_closed(self):
        encrypted = self.root / "encrypted.aegis"
        encrypt_file(self.source, encrypted, key_id="key-a", key=self.key)
        with self.assertRaisesRegex(BackupEncryptionError, "unavailable"):
            decrypt_file(
                encrypted, self.root / "unknown.tar", keyring={"key-b": self.key},
                max_plaintext_bytes=1024 * 1024,
            )
        with self.assertRaisesRegex(BackupEncryptionError, "exceeds"):
            decrypt_file(
                encrypted, self.root / "oversize.tar", keyring={"key-a": self.key},
                max_plaintext_bytes=32,
            )

    def test_rejects_invalid_key_sizes_and_ids(self):
        with self.assertRaises(ValueError):
            encrypt_file(self.source, self.root / "bad1", key_id="bad/id", key=self.key)
        with self.assertRaises(ValueError):
            encrypt_file(self.source, self.root / "bad2", key_id="valid", key=b"short")


class EncryptedBackupProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key_a = b"a" * 32
        self.key_b = b"b" * 32
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-a"),
            node_id="node-a",
            backup_keyring={"key-a": self.key_a},
            active_backup_key_id="key-a",
        )

    def tearDown(self):
        self.provider.close()
        self.temp.cleanup()

    def test_backup_is_encrypted_and_round_trips_to_another_node(self):
        volume = self.provider.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "records.db").write_bytes(b"secret-volume-state")
        snapshot = self.provider.create_snapshot("project-a", "database")
        snapshot_bytes = Path(snapshot.archive_path).read_bytes()
        self.assertTrue(snapshot_bytes.startswith(MAGIC))
        self.assertEqual(snapshot.encryption_key_id, "key-a")
        self.assertNotIn(b"secret-volume-state", snapshot_bytes)
        restored_snapshot = self.provider.restore_snapshot(
            snapshot.snapshot_id, "snapshot-restored"
        )
        self.assertEqual(
            (Path(restored_snapshot.path) / "records.db").read_bytes(),
            b"secret-volume-state",
        )
        backup = self.provider.create_backup(snapshot.snapshot_id, "encrypted-1")
        stored = Path(backup.archive_path).read_bytes()
        self.assertTrue(stored.startswith(MAGIC))
        self.assertEqual(backup.encryption_key_id, "key-a")
        self.assertNotIn(b"secret-volume-state", stored)

        other = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-b"),
            node_id="node-b",
            backup_keyring={"key-a": self.key_a},
            active_backup_key_id="key-a",
        )
        try:
            imported = other.import_backup(
                backup.archive_path, "imported-1",
                expected_sha256=backup.sha256, scope="project-a",
            )
            self.assertEqual(imported.encryption_key_id, "key-a")
            restored = other.restore_backup(imported.backup_id, "restored-db")
            self.assertEqual(
                (Path(restored.path) / "records.db").read_bytes(),
                b"secret-volume-state",
            )
        finally:
            other.close()

    def test_stored_backup_checksum_is_verified_before_record_is_returned(self):
        volume = self.provider.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"checksum-protected")
        snapshot = self.provider.create_snapshot("project-a", "database")
        backup = self.provider.create_backup(snapshot.snapshot_id, "tamper-stored")
        archive = Path(backup.archive_path)
        data = bytearray(archive.read_bytes())
        data[-1] ^= 0x01
        archive.write_bytes(data)
        with self.assertRaisesRegex(SnapshotIntegrityError, "checksum"):
            self.provider.get_backup(backup.backup_id)

    def test_encrypted_backup_rejects_missing_or_wrong_key(self):
        volume = self.provider.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "data").write_text("private")
        snapshot = self.provider.create_snapshot("project-a", "database")
        backup = self.provider.create_backup(snapshot.snapshot_id, "encrypted-2")
        other = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "wrong-key"), node_id="node-c",
            backup_keyring={"key-a": self.key_b}, active_backup_key_id="key-a",
        )
        try:
            with self.assertRaises(BackupEncryptionError):
                other.import_backup(
                    backup.archive_path, "wrong-key-import",
                    expected_sha256=backup.sha256, scope="project-a",
                )
        finally:
            other.close()

    def test_key_rotation_reencrypts_all_backups_and_preserves_restore(self):
        volume = self.provider.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"rotate-me")
        snapshot = self.provider.create_snapshot("project-a", "database")
        backup = self.provider.create_backup(snapshot.snapshot_id, "rotate-backup")
        old_digest = backup.sha256

        rotated = self.provider.rotate_backup_encryption_key("key-b", self.key_b)
        self.assertEqual(rotated, 1)
        updated = self.provider.get_backup("rotate-backup")
        self.assertEqual(updated.encryption_key_id, "key-b")
        self.assertNotEqual(updated.sha256, old_digest)

        restored = self.provider.restore_backup("rotate-backup", "restored-after-rotation")
        self.assertEqual(
            (Path(restored.path) / "data").read_bytes(), b"rotate-me"
        )

    def test_rotation_recovery_finishes_after_archive_replace_before_metadata_commit(self):
        volume = self.provider.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"recover-rotation")
        snapshot = self.provider.create_snapshot("project-a", "database")
        self.provider.create_backup(snapshot.snapshot_id, "recover-backup")
        backup = self.provider.get_backup("recover-backup")
        encrypted_temp = self.provider.backups_dir / ".rotate-recover-backup.tmp"
        from control_plane.backup_crypto import decrypt_file, encrypt_file
        plaintext = self.root / "rotation-plaintext.tar"
        decrypt_file(
            Path(backup.archive_path), plaintext,
            keyring={"key-a": self.key_a}, max_plaintext_bytes=1024 * 1024,
        )
        encrypt_file(plaintext, encrypted_temp, key_id="key-b", key=self.key_b)
        size, digest = self.provider._digest_file(encrypted_temp)
        self.provider.connection.execute(
            """
            INSERT INTO backup_rotation_journal(
                backup_id,temporary_path,new_key_id,new_size_bytes,new_sha256
            ) VALUES(?,?,?,?,?)
            """,
            ("recover-backup", str(encrypted_temp), "key-b", size, digest),
        )
        self.provider.connection.commit()
        self.provider.close()

        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-a"),
            node_id="node-a",
            backup_keyring={"key-a": self.key_a, "key-b": self.key_b},
            active_backup_key_id="key-b",
        )
        recovered = self.provider.get_backup("recover-backup")
        self.assertEqual(recovered.encryption_key_id, "key-b")
        self.assertFalse(encrypted_temp.exists())
        restored = self.provider.restore_backup("recover-backup", "recovered-volume")
        self.assertEqual(
            (Path(restored.path) / "data").read_bytes(), b"recover-rotation"
        )

    def test_key_rotation_migrates_existing_plaintext_backups(self):
        volume = self.provider.provision("project-a", "legacy", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"legacy-plaintext-backup")
        self.provider.close()
        legacy_provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-a"), node_id="node-a"
        )
        try:
            snapshot = legacy_provider.create_snapshot("project-a", "legacy")
            plain_backup = legacy_provider.create_backup(
                snapshot.snapshot_id, "legacy-plain"
            )
            self.assertIsNone(plain_backup.encryption_key_id)
        finally:
            legacy_provider.close()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-a"), node_id="node-a",
            backup_keyring={"key-a": self.key_a}, active_backup_key_id="key-a",
        )
        self.assertEqual(
            self.provider.rotate_backup_encryption_key("key-b", self.key_b), 1
        )
        migrated = self.provider.get_backup("legacy-plain")
        self.assertEqual(migrated.encryption_key_id, "key-b")
        restored = self.provider.restore_backup("legacy-plain", "legacy-restored")
        self.assertEqual(
            (Path(restored.path) / "data").read_bytes(), b"legacy-plaintext-backup"
        )

    def test_encrypted_snapshot_tampering_is_rejected_before_restore(self):
        volume = self.provider.provision("project-a", "tampered-snapshot", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"tamper-detection")
        snapshot = self.provider.create_snapshot(
            "project-a", "tampered-snapshot", "tampered-encrypted-snapshot"
        )
        archive = Path(snapshot.archive_path)
        payload = bytearray(archive.read_bytes())
        payload[-1] ^= 0x01
        archive.write_bytes(payload)
        with self.assertRaisesRegex(SnapshotIntegrityError, "checksum"):
            self.provider.restore_snapshot(
                snapshot.snapshot_id, "must-not-exist"
            )
        with self.assertRaises(VolumeNotFoundError):
            self.provider.get_volume("project-a", "must-not-exist")

    def test_snapshot_key_rotation_reencrypts_and_preserves_restore(self):
        volume = self.provider.provision("project-a", "snapshot-rotation", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"snapshot-rotate-me")
        snapshot = self.provider.create_snapshot(
            "project-a", "snapshot-rotation", "rotate-snapshot"
        )
        old_digest = snapshot.sha256
        rotated = self.provider.rotate_snapshot_encryption_key("key-b", self.key_b)
        self.assertEqual(rotated, 1)
        updated = self.provider.get_snapshot("rotate-snapshot")
        self.assertEqual(updated.encryption_key_id, "key-b")
        self.assertNotEqual(updated.sha256, old_digest)
        restored = self.provider.restore_snapshot(
            "rotate-snapshot", "snapshot-after-rotation"
        )
        self.assertEqual(
            (Path(restored.path) / "data").read_bytes(), b"snapshot-rotate-me"
        )

    def test_snapshot_rotation_recovers_after_archive_replace_before_metadata_commit(self):
        volume = self.provider.provision("project-a", "snapshot-recovery", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"recover-snapshot-rotation")
        snapshot = self.provider.create_snapshot(
            "project-a", "snapshot-recovery", "recover-snapshot"
        )
        encrypted_temp = self.provider.snapshots_dir / ".rotate-snapshot-recover-snapshot.tmp"
        plaintext = self.root / "snapshot-rotation-plaintext.tar"
        from control_plane.backup_crypto import decrypt_file, encrypt_file
        decrypt_file(
            Path(snapshot.archive_path), plaintext,
            keyring={"key-a": self.key_a}, max_plaintext_bytes=1024 * 1024,
        )
        encrypt_file(plaintext, encrypted_temp, key_id="key-b", key=self.key_b)
        size, digest = self.provider._digest_file(encrypted_temp)
        self.provider.connection.execute(
            """
            INSERT INTO snapshot_rotation_journal(
                snapshot_id,temporary_path,new_key_id,new_size_bytes,new_sha256
            ) VALUES(?,?,?,?,?)
            """,
            ("recover-snapshot", str(encrypted_temp), "key-b", size, digest),
        )
        self.provider.connection.commit()
        self.provider.close()

        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-a"),
            node_id="node-a",
            backup_keyring={"key-a": self.key_a, "key-b": self.key_b},
            active_backup_key_id="key-b",
        )
        recovered = self.provider.get_snapshot("recover-snapshot")
        self.assertEqual(recovered.encryption_key_id, "key-b")
        self.assertFalse(encrypted_temp.exists())
        restored = self.provider.restore_snapshot(
            "recover-snapshot", "snapshot-recovered-volume"
        )
        self.assertEqual(
            (Path(restored.path) / "data").read_bytes(),
            b"recover-snapshot-rotation",
        )

    def test_encryption_enabled_provider_rejects_legacy_plaintext_snapshot_restore(self):
        plain = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "legacy-snapshot"), node_id="node-a"
        )
        volume = plain.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "data").write_text("legacy-snapshot-data")
        snapshot = plain.create_snapshot("project-a", "database", "legacy-snapshot")
        plain.close()
        encrypted = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "legacy-snapshot"), node_id="node-a",
            backup_keyring={"key-a": self.key_a}, active_backup_key_id="key-a",
        )
        try:
            with self.assertRaisesRegex(BackupEncryptionError, "plaintext snapshots"):
                encrypted.restore_snapshot(snapshot.snapshot_id, "rejected-restore")
        finally:
            encrypted.close()

    def test_key_rotation_rejects_archive_key_id_metadata_mismatch(self):
        volume = self.provider.provision("project-a", "metadata-mismatch", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"metadata-mismatch")
        snapshot = self.provider.create_snapshot(
            "project-a", "metadata-mismatch", "metadata-mismatch-snapshot"
        )
        backup = self.provider.create_backup(
            snapshot.snapshot_id, "metadata-mismatch-backup"
        )
        self.provider.connection.execute(
            "UPDATE snapshots SET encryption_key_id='key-b' WHERE snapshot_id=?",
            (snapshot.snapshot_id,),
        )
        self.provider.connection.execute(
            "UPDATE backups SET encryption_key_id='key-b' WHERE backup_id=?",
            (backup.backup_id,),
        )
        with self.assertRaisesRegex(SnapshotIntegrityError, "key metadata mismatch"):
            self.provider.rotate_snapshot_encryption_key("key-c", b"c" * 32)
        with self.assertRaisesRegex(BackupEncryptionError, "key metadata mismatch"):
            self.provider.rotate_backup_encryption_key("key-c", b"c" * 32)

    def test_key_rotation_rejects_reusing_existing_key_id_with_different_material(self):
        volume = self.provider.provision("project-a", "key-id-reuse", 1024 * 1024)
        (Path(volume.path) / "data").write_bytes(b"key-id-reuse-protection")
        snapshot = self.provider.create_snapshot(
            "project-a", "key-id-reuse", "key-id-reuse-snapshot"
        )
        backup = self.provider.create_backup(snapshot.snapshot_id, "key-id-reuse-backup")
        with self.assertRaisesRegex(BackupEncryptionError, "reuse a key ID"):
            self.provider.rotate_snapshot_encryption_key("key-a", self.key_b)
        with self.assertRaisesRegex(BackupEncryptionError, "reuse a key ID"):
            self.provider.rotate_backup_encryption_key("key-a", self.key_b)
        restored_snapshot = self.provider.restore_snapshot(
            snapshot.snapshot_id, "key-id-reuse-snapshot-restored"
        )
        restored_backup = self.provider.restore_backup(
            backup.backup_id, "key-id-reuse-backup-restored"
        )
        self.assertEqual(
            (Path(restored_snapshot.path) / "data").read_bytes(),
            b"key-id-reuse-protection",
        )
        self.assertEqual(
            (Path(restored_backup.path) / "data").read_bytes(),
            b"key-id-reuse-protection",
        )

    def test_encryption_requires_explicit_active_key(self):
        with self.assertRaisesRegex(ValueError, "active_backup_key_id"):
            LocalFilesystemVolumeProvider(
                root_dir=str(self.root / "invalid"), node_id="node-z",
                backup_keyring={"key-a": self.key_a},
            )

    def test_plaintext_backup_is_rejected_by_encryption_enabled_importer(self):
        plain = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "plain"), node_id="plain"
        )
        try:
            volume = plain.provision("project-a", "database", 1024 * 1024)
            (Path(volume.path) / "data").write_text("private")
            snapshot = plain.create_snapshot("project-a", "database")
            backup = plain.create_backup(snapshot.snapshot_id, "plain-backup")
            with self.assertRaises(BackupEncryptionError):
                self.provider.import_backup(
                    backup.archive_path, "reject-plain",
                    expected_sha256=backup.sha256, scope="project-a",
                )
        finally:
            plain.close()


if __name__ == "__main__":
    unittest.main()
