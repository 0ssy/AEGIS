from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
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

    def test_workload_resource_contract_version_is_validated(self):
        workload = WorkloadSpec(
            "project-a:versioned", cpu_cores=1, memory_mb=512,
            ephemeral_storage_mb=256, runtimes=("oci",),
            contract_version="1.0",
        )
        self.assertEqual(workload.contract_version, "1.0")
        with self.assertRaisesRegex(ValueError, "unsupported workload resource contract"):
            WorkloadSpec("project-a:unsupported", contract_version="2.0")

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

    def test_ephemeral_disk_reservations_prevent_overcommit(self):
        first = WorkloadSpec(
            "project-a:disk-a", cpu_cores=1, memory_mb=256,
            ephemeral_storage_mb=40000, runtimes=("oci",),
        )
        second = WorkloadSpec(
            "project-b:disk-b", cpu_cores=1, memory_mb=256,
            ephemeral_storage_mb=20000, runtimes=("oci",),
        )
        self.scheduler.reserve(first, "node-a")
        with self.assertRaisesRegex(RuntimeError, "does not satisfy workload capacity"):
            self.scheduler.reserve(second, "node-a")
        self.scheduler.release(first.workload_id)
        self.scheduler.reserve(second, "node-a")
        self.assertEqual(self.scheduler.assigned_node(second.workload_id), "node-a")

    def test_per_container_pressure_blocks_new_placement_and_recovers(self):
        base = {
            "cpu_count": 2,
            "cpu_load_1m": 0.1,
            "memory_total_mb": 2048,
            "memory_available_mb": 2048,
            "disk_total_gb": 50.0,
            "disk_available_gb": 50.0,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }
        pressured = dict(base)
        pressured["workloads"] = [{
            "node_id": "node-a",
            "workload_id": "database",
            "cpu_percent": 25.0,
            "memory_used_bytes": 980 * 1024 * 1024,
            "memory_limit_bytes": 1024 * 1024 * 1024,
            "pids": 24,
        }]
        self.registry.heartbeat(
            "node-a", identity_fingerprint="fingerprint-a",
            resource_usage=pressured,
        )
        workload = WorkloadSpec(
            "project-a:web", cpu_cores=1, memory_mb=256, runtimes=("oci",)
        )
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(workload)

        recovered = dict(base)
        recovered["workloads"] = [{
            "node_id": "node-a",
            "workload_id": "database",
            "cpu_percent": 25.0,
            "memory_used_bytes": 128 * 1024 * 1024,
            "memory_limit_bytes": 1024 * 1024 * 1024,
            "pids": 24,
        }]
        self.registry.heartbeat(
            "node-a", identity_fingerprint="fingerprint-a",
            resource_usage=recovered,
        )
        self.assertEqual(self.scheduler.placement(workload).node_id, "node-a")

    def test_invalid_per_container_counters_fail_closed(self):
        usage = {
            "cpu_count": 2,
            "cpu_load_1m": 0.1,
            "memory_total_mb": 2048,
            "memory_available_mb": 2048,
            "disk_total_gb": 50.0,
            "disk_available_gb": 50.0,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "workloads": None,
        }
        self.registry.heartbeat(
            "node-a", identity_fingerprint="fingerprint-a",
            resource_usage=usage,
        )
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("project-a:web", cpu_cores=1, memory_mb=256, runtimes=("oci",))
            )

    def test_live_free_disk_must_cover_requested_quota_and_safety_margin(self):
        usage = {
            "cpu_count": 2,
            "cpu_load_1m": 0.1,
            "memory_total_mb": 2048,
            "memory_available_mb": 2048,
            "disk_total_gb": 50.0,
            "disk_available_gb": 2.0,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }
        self.registry.heartbeat(
            "node-a", identity_fingerprint="fingerprint-a", resource_usage=usage
        )
        workload = WorkloadSpec(
            "project-a:disk-heavy", cpu_cores=1, memory_mb=256,
            ephemeral_storage_mb=1536, runtimes=("oci",),
        )
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(workload)

    def test_workload_spec_rejects_invalid_ephemeral_storage_requests(self):
        for value in (True, -1, 1.5):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "ephemeral_storage_mb"):
                WorkloadSpec("invalid:disk", ephemeral_storage_mb=value)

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


    def _set_resource_usage(self, **overrides):
        usage = {
            "cpu_count": 2,
            "cpu_load_1m": 0.1,
            "memory_total_mb": 2048,
            "memory_available_mb": 1536,
            "disk_total_gb": 50.0,
            "disk_available_gb": 20.0,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }
        usage.update(overrides)
        self.registry.heartbeat(
            "node-a",
            identity_fingerprint="fingerprint-a",
            resource_usage=usage,
        )

    def test_live_cpu_pressure_blocks_new_placement(self):
        self._set_resource_usage(cpu_load_1m=4.5)
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("busy-host:web", cpu_cores=1, memory_mb=256, runtimes=("oci",))
            )

    def test_low_available_memory_blocks_new_placement(self):
        self._set_resource_usage(memory_available_mb=512)
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("low-memory:web", cpu_cores=1, memory_mb=512, runtimes=("oci",))
            )

    def test_low_available_disk_blocks_new_placement(self):
        self._set_resource_usage(disk_available_gb=0.5)
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("low-disk:web", cpu_cores=1, memory_mb=256, runtimes=("oci",))
            )

    def test_stale_resource_sample_blocks_new_placement(self):
        self._set_resource_usage(
            observed_at=(datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        )
        with self.assertRaisesRegex(RuntimeError, "no eligible node"):
            self.scheduler.placement(
                WorkloadSpec("stale-host:web", cpu_cores=1, memory_mb=256, runtimes=("oci",))
            )

    def test_existing_reservation_update_does_not_double_count_its_own_usage(self):
        workload = WorkloadSpec("existing:web", cpu_cores=1, memory_mb=512, runtimes=("oci",))
        self.scheduler.reserve(workload, "node-a")
        self._set_resource_usage(memory_available_mb=1, disk_available_gb=0.1)
        self.scheduler.reserve(workload, "node-a")
        self.assertEqual(self.scheduler.assigned_node("existing:web"), "node-a")


if __name__ == "__main__":
    unittest.main()
