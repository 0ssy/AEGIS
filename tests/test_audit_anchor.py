import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from control_plane.audit_anchor import (
    AuditAnchorError,
    create_audit_anchor,
    verify_audit_anchor,
)
from control_plane.authorization import AuthorizationStore


class AuditAnchorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AuthorizationStore(str(Path(self.tmp.name) / "iam.sqlite"))
        self.private_key = Ed25519PrivateKey.generate()
        self.private_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self.public_pem = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_signed_anchor_verifies_and_contains_only_chain_checkpoint(self):
        self.store.bind_role("root", "alice", "viewer", "*")
        self.store.authorize("alice", "telemetry.read", "org/acme")
        anchor = create_audit_anchor(self.store, self.private_pem, "test-key-1")
        self.assertTrue(verify_audit_anchor(anchor, self.public_pem))
        self.assertEqual(anchor["payload"]["event_count"], 2)
        self.assertEqual(anchor["payload"]["last_sequence"], 2)
        self.assertEqual(anchor["payload"]["format"], "aegis.audit-anchor.v1")
        self.assertNotIn("events", anchor)
        self.assertNotIn("private_key", json.dumps(anchor))

    def test_tampered_anchor_payload_is_rejected(self):
        anchor = create_audit_anchor(self.store, self.private_pem, "test-key-1")
        anchor["payload"]["chain_head"] = "f" * 64
        self.assertFalse(verify_audit_anchor(anchor, self.public_pem))

    def test_wrong_public_key_is_rejected(self):
        anchor = create_audit_anchor(self.store, self.private_pem, "test-key-1")
        other = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.assertFalse(verify_audit_anchor(anchor, other))

    def test_anchor_creation_fails_when_audit_chain_is_tampered(self):
        self.store.bind_role("root", "alice", "viewer", "*")
        with self.store._connect() as db:
            db.execute("DROP TRIGGER audit_no_update")
            db.execute(
                "UPDATE audit_events SET details_json=? WHERE sequence=1",
                ('{"tampered":true}',),
            )
        with self.assertRaises(AuditAnchorError):
            create_audit_anchor(self.store, self.private_pem, "test-key-1")

    def test_non_ed25519_key_is_rejected(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with self.assertRaises(AuditAnchorError):
            create_audit_anchor(self.store, pem, "rsa-key")

    def test_malformed_anchor_is_rejected(self):
        self.assertFalse(verify_audit_anchor({}, self.public_pem))
        self.assertFalse(
            verify_audit_anchor(
                {"payload": {}, "signature_algorithm": "Ed25519", "signature": "%%%"},
                self.public_pem,
            )
        )


if __name__ == "__main__":
    unittest.main()
