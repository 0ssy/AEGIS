import unittest
from datetime import datetime, timedelta, timezone

from control_plane import (
    NodeAgentMessage,
    NodeAgentTransportBoundary,
    NodeCapabilities,
    NodeRegistry,
)
from control_plane.secure_transport import (
    HmacEnvelopeSigner,
    InMemoryCredentialProvider,
    ReplayGuard,
    SecureNodeAgentTransport,
    new_credential,
)


class TestSecureNodeAgentTransport(unittest.TestCase):
    def setUp(self):
        self.registry = NodeRegistry()
        self.registry.register("fp-1", NodeCapabilities(operating_system="linux"), node_id="node-1")
        self.registry.approve("node-1")
        self.boundary = NodeAgentTransportBoundary(self.registry, lambda message: True)
        self.credentials = InMemoryCredentialProvider()
        self.credential = new_credential("node-1", clock=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.credentials.put(self.credential)
        self.clock = lambda: datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.transport = SecureNodeAgentTransport(
            self.boundary,
            self.credentials,
            clock=self.clock,
            max_clock_skew_seconds=0,
        )
        self.message = NodeAgentMessage(
            message_id="m-1",
            node_id="node-1",
            identity_fingerprint="fp-1",
            message_type="heartbeat",
            payload={"healthy": True},
            sequence=1,
        )

    def envelope(self, **changes):
        values = {
            "message": self.message,
            "key_id": self.credential.key_id,
            "nonce": "nonce-1",
            "expires_at": "2026-01-01T00:05:00+00:00",
        }
        values.update(changes)
        return HmacEnvelopeSigner().sign(
            values["message"],
            self.credential,
            nonce=values["nonce"],
            expires_at=values["expires_at"],
        )

    def test_accepts_valid_signed_envelope(self):
        accepted = self.transport.receive(self.envelope())
        self.assertEqual(accepted.message.message_id, "m-1")

    def test_rejects_tampering(self):
        envelope = self.envelope()
        with self.assertRaises(PermissionError):
            self.transport.receive(envelope.__class__(envelope.message, envelope.key_id, envelope.nonce, envelope.expires_at, "bad"))

    def test_rejects_replayed_nonce(self):
        self.transport.receive(self.envelope())
        with self.assertRaises(ValueError):
            self.transport.receive(self.envelope(message=self.message.__class__(**{**self.message.__dict__, "message_id": "m-2", "sequence": 2})))

    def test_rejects_expired_envelope(self):
        with self.assertRaises(PermissionError):
            self.transport.receive(self.envelope(expires_at="2025-12-31T23:59:59+00:00"))

    def test_revocation_removes_credential_authority(self):
        self.credentials.revoke("node-1", self.credential.key_id)
        with self.assertRaises(PermissionError):
            self.transport.receive(self.envelope())

    def test_replay_guard_is_bounded(self):
        guard = ReplayGuard(max_entries=1)
        guard.accept("node-1", "a")
        guard.accept("node-1", "b")
        self.assertEqual(len(guard._seen), 1)


if __name__ == "__main__":
    unittest.main()
