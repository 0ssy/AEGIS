import json
import tempfile
import unittest
from pathlib import Path

from control_plane import (
    NodeCapabilities,
    NodeHealth,
    NodeRegistry,
    NodeStateStore,
    NodeTrustState,
    Ownership,
)


class TestNodeStateStore(unittest.TestCase):
    def setUp(self):
        self.capabilities = NodeCapabilities(
            operating_system="linux",
            architecture="arm64",
            cpu_cores=8,
            memory_mb=16384,
            disk_gb=250,
            runtimes=("python", "container"),
            labels={"zone": "edge-a"},
        )

    def test_state_survives_registry_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state" / "nodes.json"
            store = NodeStateStore(path)
            registry = NodeRegistry()
            registry.register(
                "fingerprint-1",
                self.capabilities,
                node_id="node-1",
                ownership=Ownership.ADOPTED,
                metadata={"purpose": "worker"},
            )
            registry.approve("node-1")
            registry.heartbeat("node-1", identity_fingerprint="fingerprint-1")
            store.save(registry)

            restored = NodeStateStore(path).load()
            node = restored.get("node-1")
            self.assertEqual(node.trust_state, NodeTrustState.TRUSTED)
            self.assertEqual(node.health, NodeHealth.OFFLINE)
            self.assertEqual(node.generation, 1)
            self.assertEqual(node.ownership, Ownership.ADOPTED)
            self.assertEqual(node.capabilities, self.capabilities)
            self.assertEqual(dict(node.metadata), {"purpose": "worker"})

    def test_registry_facade_persists_each_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = NodeStateStore(Path(directory) / "nodes.json")
            registry = store.open_registry()
            registry.register(
                "fingerprint-2", self.capabilities, node_id="node-2",
                ownership=Ownership.AEGIS,
            )
            registry.approve("node-2")
            registry.heartbeat("node-2", identity_fingerprint="fingerprint-2")

            restored = store.open_registry()
            node = restored.get("node-2")
            self.assertEqual(node.trust_state, NodeTrustState.TRUSTED)
            self.assertEqual(node.health, NodeHealth.OFFLINE)
            self.assertEqual(node.generation, 1)

            restored.revoke("node-2")
            revoked = store.open_registry().get("node-2")
            self.assertEqual(revoked.trust_state, NodeTrustState.REVOKED)
            self.assertEqual(revoked.health, NodeHealth.OFFLINE)

    def test_failed_persistence_does_not_publish_mutation(self):
        class FailingStore:
            def save(self, registry):
                raise OSError("disk unavailable")

        registry = __import__("control_plane").PersistentNodeRegistry(
            FailingStore(), NodeRegistry()
        )
        with self.assertRaisesRegex(OSError, "disk unavailable"):
            registry.register("fingerprint-3", self.capabilities, node_id="node-3")
        self.assertEqual(registry.list(), ())

    def test_missing_state_starts_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            registry = NodeStateStore(Path(directory) / "missing.json").load()
            self.assertEqual(registry.list(), ())

    def test_malformed_schema_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nodes.json"
            path.write_text(json.dumps({"schema_version": "0.1", "nodes": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                NodeStateStore(path).load()


if __name__ == "__main__":
    unittest.main()
