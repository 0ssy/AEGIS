import unittest
import tempfile
from pathlib import Path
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
    ReplayCacheFullError,
    ReplayGuard,
    SQLiteReplayGuard,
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

    def test_replay_guard_fails_closed_when_full(self):
        guard = ReplayGuard(max_entries=1)
        expiry = datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc)
        guard.accept("node-1", "a", expires_at=expiry, now=self.clock())
        with self.assertRaises(ReplayCacheFullError):
            guard.accept("node-1", "b", expires_at=expiry, now=self.clock())
        self.assertEqual(len(guard._seen), 1)

    def test_replay_guard_prunes_only_expired_nonces(self):
        guard = ReplayGuard(max_entries=1)
        expired = datetime(2025, 12, 31, 23, 59, tzinfo=timezone.utc)
        current = self.clock()
        guard.accept("node-1", "old", expires_at=expired, now=current)
        guard.accept(
            "node-1", "new",
            expires_at=current + timedelta(minutes=5),
            now=current,
        )
        self.assertEqual(set(guard._seen), {("node-1", "new")})

    def test_sqlite_replay_guard_rejects_nonce_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "replay.sqlite3")
            expiry = self.clock() + timedelta(minutes=5)
            first = SQLiteReplayGuard(path)
            first.accept("node-1", "persisted", expires_at=expiry, now=self.clock())
            first.close()

            reopened = SQLiteReplayGuard(path)
            try:
                with self.assertRaisesRegex(ValueError, "replayed"):
                    reopened.accept(
                        "node-1", "persisted",
                        expires_at=expiry, now=self.clock(),
                    )
            finally:
                reopened.close()

    def test_sqlite_replay_guard_prunes_expired_records(self):
        with tempfile.TemporaryDirectory() as directory:
            guard = SQLiteReplayGuard(str(Path(directory) / "replay.sqlite3"))
            now = self.clock()
            try:
                guard.accept(
                    "node-1", "old",
                    expires_at=now + timedelta(seconds=1), now=now,
                )
                guard.accept(
                    "node-1", "new",
                    expires_at=now + timedelta(minutes=5),
                    now=now + timedelta(seconds=2),
                )
            finally:
                guard.close()

    def test_sqlite_replay_guard_persists_message_sequence_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "replay.sqlite3")
            expiry = self.clock() + timedelta(minutes=5)
            first = SQLiteReplayGuard(path)
            first.accept(
                "node-1", "nonce-5", expires_at=expiry, now=self.clock(),
                message_id="message-5", sequence=5,
            )
            first.close()

            reopened = SQLiteReplayGuard(path)
            try:
                with self.assertRaisesRegex(ValueError, "sequence must increase"):
                    reopened.accept(
                        "node-1", "nonce-4", expires_at=expiry, now=self.clock(),
                        message_id="message-4", sequence=4,
                    )
                with self.assertRaisesRegex(ValueError, "duplicate node-agent message"):
                    reopened.accept(
                        "node-1", "nonce-6", expires_at=expiry, now=self.clock(),
                        message_id="message-5", sequence=6,
                    )
            finally:
                reopened.close()

    def test_rejects_non_increasing_sequence_with_new_nonce(self):
        self.transport.receive(self.envelope())
        older = self.message.__class__(
            **{**self.message.__dict__, "message_id": "m-2", "sequence": 1}
        )
        with self.assertRaisesRegex(ValueError, "sequence must increase"):
            self.transport.receive(self.envelope(message=older, nonce="nonce-2"))

    def test_sqlite_replay_guard_requires_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            guard = SQLiteReplayGuard(str(Path(directory) / "replay.sqlite3"))
            try:
                with self.assertRaisesRegex(ValueError, "require expires_at"):
                    guard.accept("node-1", "nonce", now=self.clock())
            finally:
                guard.close()

    def test_credential_repr_does_not_expose_secret(self):
        self.assertNotIn(self.credential.secret.hex(), repr(self.credential))

    def test_rejects_message_timestamp_too_far_in_future(self):
        future_message = self.message.__class__(
            **{**self.message.__dict__, "sent_at": "2026-01-01T00:01:00+00:00"}
        )
        with self.assertRaisesRegex(PermissionError, "too far in the future"):
            self.transport.receive(self.envelope(message=future_message))

    def test_sqlite_replay_guard_fails_closed_at_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            guard = SQLiteReplayGuard(
                str(Path(directory) / "replay.sqlite3"), max_entries=1
            )
            expiry = self.clock() + timedelta(minutes=5)
            try:
                guard.accept("node-1", "first", expires_at=expiry, now=self.clock())
                with self.assertRaises(ReplayCacheFullError):
                    guard.accept("node-1", "second", expires_at=expiry, now=self.clock())
            finally:
                guard.close()

    def test_expiry_is_strict_at_current_time(self):
        self.assertTrue(self.transport._expired(self.clock().isoformat()))


if __name__ == "__main__":
    unittest.main()
