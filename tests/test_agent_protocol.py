import unittest

from control_plane import (
    NodeAgentMessage,
    NodeAgentTransportBoundary,
    NodeCapabilities,
    NodeRegistry,
)


class TestNodeAgentTransportBoundary(unittest.TestCase):
    def setUp(self):
        self.registry = NodeRegistry()
        self.registry.register(
            "fingerprint-1",
            NodeCapabilities(operating_system="linux", cpu_cores=2),
            node_id="node-1",
        )
        self.registry.approve("node-1")
        self.authenticated = NodeAgentTransportBoundary(
            self.registry,
            lambda message: message.payload.get("proof") == "accepted",
            verifier_name="test-verifier",
        )

    def message(self, **changes):
        values = {
            "message_id": "message-1",
            "node_id": "node-1",
            "identity_fingerprint": "fingerprint-1",
            "message_type": "heartbeat",
            "payload": {"proof": "accepted"},
            "sequence": 1,
        }
        values.update(changes)
        return NodeAgentMessage(**values)

    def test_accepts_authenticated_message_from_trusted_node(self):
        accepted = self.authenticated.accept(self.message())
        self.assertEqual(accepted.message.message_id, "message-1")
        self.assertEqual(accepted.verifier, "test-verifier")
        self.assertTrue(accepted.accepted_at)

    def test_rejects_untrusted_node(self):
        registry = NodeRegistry()
        registry.register("pending-fingerprint", NodeCapabilities(operating_system="linux"), node_id="pending")
        boundary = NodeAgentTransportBoundary(registry, lambda message: True)
        with self.assertRaises(PermissionError):
            boundary.accept(self.message(node_id="pending", identity_fingerprint="pending-fingerprint"))

    def test_rejects_identity_mismatch(self):
        with self.assertRaises(PermissionError):
            self.authenticated.accept(self.message(identity_fingerprint="other"))

    def test_rejects_failed_injected_authentication(self):
        with self.assertRaises(PermissionError):
            self.authenticated.accept(self.message(payload={"proof": "wrong"}))

    def test_rejects_duplicate_and_non_increasing_sequences(self):
        self.authenticated.accept(self.message())
        with self.assertRaises(ValueError):
            self.authenticated.accept(self.message())
        with self.assertRaises(ValueError):
            self.authenticated.accept(self.message(message_id="message-2", sequence=1))

    def test_rejects_unsupported_contract_version(self):
        with self.assertRaises(ValueError):
            self.authenticated.accept(self.message(contract_version="9.9"))


if __name__ == "__main__":
    unittest.main()
