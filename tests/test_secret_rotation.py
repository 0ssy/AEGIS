import unittest
from datetime import datetime, timezone
from cryptography.fernet import Fernet

from control_plane.secrets import SQLiteSecretStore, SecretStoreError


class TestSecretRotation(unittest.TestCase):

    def setUp(self):
        self.key1 = Fernet.generate_key()
        self.key2 = Fernet.generate_key()
        self.store = SQLiteSecretStore(":memory:", self.key1)

    def test_rotate_encryption_key_adds_new_key(self):
        self.store.put("project-a", "db-password", "old-secret-value")
        self.store.put("project-a", "api-token", "old-token-value")

        # Rotate to a new key
        self.store.rotate_encryption_key(self.key2)

        # Old secrets should still be decryptable with the new active key
        # (they were encrypted with key1, but key2 is now active)
        # After rotation, new writes use key2
        self.store.put("project-a", "new-secret", "new-value")

        # Verify old secrets can still be resolved
        value = self.store.resolve("project-a", self._get_secret_id("project-a", "db-password"), 1)
        self.assertEqual(value, "old-secret-value")

    def test_rotate_encryption_key_preserves_old_decryption(self):
        self.store.put("project-a", "db-password", "secret-value-1")
        metadata = self.store.get_metadata("project-a", self._get_secret_id("project-a", "db-password"))

        # Rotate key
        self.store.rotate_encryption_key(self.key2)

        # Old ciphertext should still be decryptable with old key
        # We verify by resolving - the store should try old keys
        value = self.store.resolve("project-a", self._get_secret_id("project-a", "db-password"), 1)
        self.assertEqual(value, "secret-value-1")

    def test_rotate_encryption_key_new_writes_use_new_key(self):
        self.store.put("project-a", "db-password", "value-1")

        # Rotate key
        self.store.rotate_encryption_key(self.key2)

        # Write new secret - should use key2
        self.store.put("project-a", "api-token", "value-2")

        # Both should be readable
        v1 = self.store.resolve("project-a", self._get_secret_id("project-a", "db-password"), 1)
        v2 = self.store.resolve("project-a", self._get_secret_id("project-a", "api-token"), 1)
        self.assertEqual(v1, "value-1")
        self.assertEqual(v2, "value-2")

    def test_rotate_encryption_key_with_invalid_key(self):
        with self.assertRaises(ValueError):
            self.store.rotate_encryption_key(b"invalid-key")

    def test_resolve_returns_correct_value_after_rotation(self):
        self.store.put("project-a", "db-password", "secret-value")
        secret_id = self._get_secret_id("project-a", "db-password")

        # Rotate key
        self.store.rotate_encryption_key(self.key2)

        # Add new secret with new key
        self.store.put("project-a", "api-token", "token-value")

        # Both should resolve correctly
        self.assertEqual(
            self.store.resolve("project-a", secret_id, 1),
            "secret-value"
        )
        self.assertEqual(
            self.store.resolve("project-a", self._get_secret_id("project-a", "api-token"), 1),
            "token-value"
        )

    def _get_secret_id(self, scope, name):
        """Helper to get secret_id by listing metadata."""
        for meta in self.store.list_metadata(scope):
            if meta.name == name:
                return meta.secret_id
        raise AssertionError(f"Secret {name} not found in scope {scope}")


if __name__ == "__main__":
    unittest.main()
