from concurrent.futures import ThreadPoolExecutor
import unittest

from control_plane.nodes import NodeCapabilities, NodeRegistry
from control_plane.placement import DeterministicScheduler, WorkloadSpec


class TestDeterministicCapacityScheduler(unittest.TestCase):
    def setUp(self):
        self.registry = NodeRegistry()
        self.registry.register(
            "fingerprint-a",
            NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=2, memory_mb=2048, disk_gb=50,
                runtimes=("oci",), labels={"zone": "local"},
            ),
            node_id="node-a",
        )
        self.registry.approve("node-a")
        self.registry.heartbeat("node-a", identity_fingerprint="fingerprint-a")
        self.scheduler = DeterministicScheduler(self.registry)

    def test_placement_reserves_cpu_and_memory_capacity(self):
        first = self.scheduler.placement(
            WorkloadSpec("project-a:web", cpu_cores=1, memory_mb=1024, runtimes=("oci",))
        )
        second = self.scheduler.placement(
            WorkloadSpec("project-b:web", cpu_cores=1, memory_mb=1024, runtimes=("oci",))
        )
        self.assertEqual(first.node_id, "node-a")
        self.assertEqual(second.node_id, "node-a")
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("project-c:web", cpu_cores=1, memory_mb=1, runtimes=("oci",))
            )

    def test_reservation_is_restorable_and_idempotent(self):
        workload = WorkloadSpec(
            "project-a:web", cpu_cores=1, memory_mb=512, runtimes=("oci",)
        )
        self.scheduler.reserve(workload, "node-a")
        self.scheduler.reserve(workload, "node-a")
        self.assertEqual(self.scheduler.assigned_node(workload.workload_id), "node-a")
        self.scheduler.release(workload.workload_id)
        self.assertIsNone(self.scheduler.assigned_node(workload.workload_id))

    def test_concurrent_placements_cannot_overcommit_a_node(self):
        registry = NodeRegistry()
        registry.register(
            "fingerprint-small",
            NodeCapabilities(
                operating_system="linux", cpu_cores=1, memory_mb=512,
                disk_gb=10, runtimes=("oci",),
            ),
            node_id="small",
        )
        registry.approve("small")
        registry.heartbeat("small", identity_fingerprint="fingerprint-small")
        scheduler = DeterministicScheduler(registry)

        def attempt(index):
            try:
                return scheduler.placement(
                    WorkloadSpec(f"scope-{index}:web", cpu_cores=1, memory_mb=512, runtimes=("oci",))
                ).node_id
            except RuntimeError:
                return None

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(attempt, range(12)))
        self.assertEqual(results.count("small"), 1)
        self.assertEqual(results.count(None), 11)

    def test_untrusted_or_offline_nodes_are_never_selected(self):
        self.registry.mark_offline("node-a")
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("project-a:web", cpu_cores=1, memory_mb=512, runtimes=("oci",))
            )


if __name__ == "__main__":
    unittest.main()
