import unittest

from control_plane import (
    NodeCapabilities,
    NodeHealth,
    NodeRegistry,
    NodeTrustState,
    Ownership,
)


class TestNodeRegistry(unittest.TestCase):
    def setUp(self):
        self.capabilities = NodeCapabilities(
            operating_system="linux",
            architecture="x86_64",
            cpu_cores=4,
            memory_mb=8192,
            disk_gb=100,
            runtimes=("python", "container"),
            labels={"zone": "local"},
        )
        self.registry = NodeRegistry()

    def test_registration_is_pending_and_does_not_grant_authority(self):
        node = self.registry.register(
            "fingerprint-1",
            self.capabilities,
            node_id="node-1",
            ownership=Ownership.ADOPTED,
        )

        self.assertEqual(node.trust_state, NodeTrustState.PENDING)
        self.assertEqual(node.health, NodeHealth.UNKNOWN)
        self.assertEqual(node.ownership, Ownership.ADOPTED)
        with self.assertRaises(PermissionError):
            self.registry.heartbeat("node-1", identity_fingerprint="fingerprint-1")

    def test_approved_node_can_publish_matching_heartbeat(self):
        self.registry.register("fingerprint-1", self.capabilities, node_id="node-1")
        self.registry.approve("node-1")

        node = self.registry.heartbeat(
            "node-1",
            identity_fingerprint="fingerprint-1",
        )

        self.assertEqual(node.trust_state, NodeTrustState.TRUSTED)
        self.assertEqual(node.health, NodeHealth.ONLINE)
        self.assertEqual(node.generation, 1)
        self.assertTrue(node.last_heartbeat)

    def test_mismatched_identity_is_rejected(self):
        self.registry.register("fingerprint-1", self.capabilities, node_id="node-1")
        self.registry.approve("node-1")

        with self.assertRaises(PermissionError):
            self.registry.heartbeat("node-1", identity_fingerprint="other")

    def test_revocation_is_terminal_and_marks_node_offline(self):
        self.registry.register("fingerprint-1", self.capabilities, node_id="node-1")
        self.registry.approve("node-1")
        revoked = self.registry.revoke("node-1")

        self.assertEqual(revoked.trust_state, NodeTrustState.REVOKED)
        self.assertEqual(revoked.health, NodeHealth.OFFLINE)
        with self.assertRaises(PermissionError):
            self.registry.approve("node-1")
        with self.assertRaises(PermissionError):
            self.registry.heartbeat("node-1", identity_fingerprint="fingerprint-1")

    def test_negative_capacity_is_rejected(self):
        with self.assertRaises(ValueError):
            self.registry.register(
                "fingerprint-1",
                NodeCapabilities(operating_system="linux", memory_mb=-1),
            )

    def test_registry_listing_is_stable(self):
        self.registry.register("f-2", self.capabilities, node_id="node-2")
        self.registry.register("f-1", self.capabilities, node_id="node-1")

        self.assertEqual([node.node_id for node in self.registry.list()], ["node-1", "node-2"])


if __name__ == "__main__":
    unittest.main()
