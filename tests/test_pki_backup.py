import tempfile
import unittest
from pathlib import Path

from cryptography import x509

from control_plane.pki import NodeCertificateAuthority
from tests.private_path_assertions import assert_private_path
from control_plane.pki_backup import (
    PKIBackupError,
    create_ca_backup,
    restore_ca_backup,
)


class TestPKIBackupRestore(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ca_passphrase = b"test-ca-passphrase-long-enough"
        self.backup_passphrase = b"separate-backup-passphrase-long"
        self.authority = NodeCertificateAuthority(
            str(self.root / "source-ca"), passphrase=self.ca_passphrase
        )

    def tearDown(self):
        self.authority.close()
        self.temp.cleanup()

    def test_backup_is_encrypted_and_round_trip_preserves_ca_and_revocations(self):
        certificate = self.authority.issue_from_csr(
            "controller", "controller-a",
            self.authority.generate_identity_csr(
                "controller", "controller-a",
                passphrase=b"controller-key-passphrase-long",
            )[1],
        )
        serial = x509.load_pem_x509_certificate(certificate).serial_number
        self.authority.revoke(serial, reason="backup-test")

        backup = create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        )
        self.assertNotIn(b"BEGIN", backup)
        restored_path = restore_ca_backup(
            backup,
            str(self.root / "restored-ca"),
            backup_passphrase=self.backup_passphrase,
            ca_passphrase=self.ca_passphrase,
        )
        restored = NodeCertificateAuthority(
            str(restored_path), passphrase=self.ca_passphrase
        )
        try:
            self.assertEqual(restored.certificate_pem, self.authority.certificate_pem)
            self.assertTrue(restored.is_revoked(serial))
            self.assertFalse(restored.verify_identity(
                certificate, "controller", "controller-a"
            ))
            assert_private_path(self, restored_path / "ca-key.pem")
            assert_private_path(self, restored_path / "revocations.sqlite")
        finally:
            restored.close()

    def test_wrong_backup_passphrase_is_rejected_without_publishing(self):
        backup = create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        )
        destination = self.root / "wrong-password-restore"
        with self.assertRaisesRegex(PKIBackupError, "authentication"):
            restore_ca_backup(
                backup,
                str(destination),
                backup_passphrase=b"incorrect-backup-passphrase",
                ca_passphrase=self.ca_passphrase,
            )
        self.assertFalse(destination.exists())

    def test_tampered_ciphertext_is_rejected(self):
        backup = bytearray(create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        ))
        backup[-1] ^= 0x01
        with self.assertRaises(PKIBackupError):
            restore_ca_backup(
                bytes(backup),
                str(self.root / "tampered-restore"),
                backup_passphrase=self.backup_passphrase,
                ca_passphrase=self.ca_passphrase,
            )
        self.assertFalse((self.root / "tampered-restore").exists())

    def test_restore_refuses_to_overwrite_existing_destination(self):
        backup = create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        )
        destination = self.root / "existing"
        destination.mkdir()
        marker = destination / "keep.txt"
        marker.write_text("untouched", encoding="utf-8")
        with self.assertRaisesRegex(PKIBackupError, "already exists"):
            restore_ca_backup(
                backup,
                str(destination),
                backup_passphrase=self.backup_passphrase,
                ca_passphrase=self.ca_passphrase,
            )
        self.assertEqual(marker.read_text(encoding="utf-8"), "untouched")

    @unittest.skipIf(__import__("os").name == "nt", "creating symbolic links requires Windows Developer Mode or elevated privilege")
    def test_restore_rejects_symbolic_link_destination(self):
        backup = create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        )
        destination = self.root / "linked-destination"
        destination.symlink_to(self.root / "not-created", target_is_directory=True)
        with self.assertRaisesRegex(PKIBackupError, "symbolic link"):
            restore_ca_backup(
                backup,
                str(destination),
                backup_passphrase=self.backup_passphrase,
                ca_passphrase=self.ca_passphrase,
            )
        self.assertTrue(destination.is_symlink())
        self.assertFalse((self.root / "not-created").exists())

    def test_invalid_ca_passphrase_does_not_publish_partial_restore(self):
        backup = create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        )
        destination = self.root / "invalid-ca-passphrase"
        with self.assertRaises(PKIBackupError):
            restore_ca_backup(
                backup,
                str(destination),
                backup_passphrase=self.backup_passphrase,
                ca_passphrase=b"not-the-original-ca-passphrase",
            )
        self.assertFalse(destination.exists())

    def test_short_passphrases_are_rejected(self):
        with self.assertRaises(ValueError):
            create_ca_backup(self.authority, passphrase=b"short")
        backup = create_ca_backup(
            self.authority, passphrase=self.backup_passphrase
        )
        with self.assertRaises(ValueError):
            restore_ca_backup(
                backup,
                str(self.root / "short-passphrase"),
                backup_passphrase=b"short",
                ca_passphrase=self.ca_passphrase,
            )


if __name__ == "__main__":
    unittest.main()
