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
            self.assertEqual(node.health, NodeHealth.ONLINE)
            self.assertEqual(node.generation, 1)
            self.assertEqual(node.ownership, Ownership.ADOPTED)
            self.assertEqual(node.capabilities, self.capabilities)
            self.assertEqual(dict(node.metadata), {"purpose": "worker"})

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
