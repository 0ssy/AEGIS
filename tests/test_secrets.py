import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet

from control_plane.secrets import (
    SecretNotFoundError, SecretStoreError, SQLiteSecretStore,
)


class TestSQLiteSecretStore(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=str(Path(self.temp.name)/"secrets.sqlite")
        self.key=Fernet.generate_key()
        self.store=SQLiteSecretStore(self.path,self.key)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_secret_is_encrypted_at_rest_and_metadata_has_no_value(self):
        value="prod-password-never-store-plaintext"
        metadata=self.store.put("project-a","database.password",value)
        self.assertEqual(metadata.version,1)
        self.assertNotIn(value.encode(),Path(self.path).read_bytes())
        listed=self.store.list_metadata("project-a")
        self.assertEqual(len(listed),1)
        self.assertFalse(hasattr(listed[0],"value"))
        self.assertEqual(self.store.resolve("project-a",metadata.secret_id,1),value)

    def test_rotation_preserves_pinned_secret_versions(self):
        first=self.store.put("project-a","api-key","old-value")
        second=self.store.put("project-a","api-key","new-value")
        self.assertEqual(first.secret_id,second.secret_id)
        self.assertEqual(second.version,2)
        self.assertEqual(
            self.store.resolve("project-a",first.secret_id,1),"old-value"
        )
        self.assertEqual(
            self.store.resolve("project-a",second.secret_id,2),"new-value"
        )

    def test_has_version_validates_pinned_versions_without_decrypting(self):
        first=self.store.put("project-a","api-key","one")
        second=self.store.put("project-a","api-key","two")
        self.assertTrue(self.store.has_version("project-a",first.secret_id,1))
        self.assertTrue(self.store.has_version("project-a",second.secret_id,2))
        self.assertFalse(self.store.has_version("project-a",first.secret_id,3))
        self.assertFalse(self.store.has_version("project-b",first.secret_id,1))

    def test_secret_ids_are_scoped_to_project(self):
        metadata=self.store.put("project-a","token","value")
        with self.assertRaises(SecretNotFoundError):
            self.store.resolve("project-b",metadata.secret_id,1)
        with self.assertRaises(SecretNotFoundError):
            self.store.get_metadata("project-b",metadata.secret_id)

    def test_delete_removes_secret_and_all_versions(self):
        metadata=self.store.put("project-a","token","value")
        self.store.put("project-a","token","rotated")
        self.assertTrue(self.store.delete("project-a",metadata.secret_id))
        with self.assertRaises(SecretNotFoundError):
            self.store.resolve("project-a",metadata.secret_id,1)
        self.assertFalse(self.store.delete("project-a",metadata.secret_id))

    def test_invalid_key_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"Fernet key"):
            SQLiteSecretStore(":memory:","not-a-fernet-key")

    def test_secret_size_and_name_are_validated(self):
        with self.assertRaisesRegex(ValueError,"64 KiB"):
            self.store.put("project-a","too-large","x"*(64*1024+1))
        with self.assertRaisesRegex(ValueError,"secret name"):
            self.store.put("project-a","bad/name","value")

    def test_wrong_scope_does_not_leak_metadata(self):
        self.store.put("project-a","token","secret")
        self.assertEqual(self.store.list_metadata("project-b"),())


if __name__ == "__main__":
    unittest.main()
