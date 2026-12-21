import unittest
from datetime import datetime, timedelta, timezone

from control_plane import (
    DeterministicScheduler,
    MultiNodeOrchestrator,
    NodeCapabilities,
    NodeHealth,
    NodeRegistry,
    ReconcileAction,
    WorkloadSpec,
)


class TestPlacementOrchestration(unittest.TestCase):
    def setUp(self):
        self.registry = NodeRegistry()
        capabilities = NodeCapabilities(
            operating_system="linux",
            cpu_cores=4,
            memory_mb=4096,
            runtimes=("python", "container"),
            labels={"zone": "local"},
        )
        for node_id in ("node-b", "node-a"):
            self.registry.register(f"fp-{node_id}", capabilities, node_id=node_id)
            self.registry.approve(node_id)
            self.registry.heartbeat(node_id, identity_fingerprint=f"fp-{node_id}")

    def test_placement_is_deterministic_and_capability_aware(self):
        scheduler = DeterministicScheduler(self.registry)
        workload = WorkloadSpec("job-1", cpu_cores=1, memory_mb=256, runtimes=("python",))

        decision = scheduler.placement(workload)

        self.assertEqual(decision.node_id, "node-a")
        self.assertEqual(decision.reason, "deterministic-first-fit")

    def test_retry_marks_failed_node_offline_and_uses_next_node(self):
        orchestrator = MultiNodeOrchestrator(self.registry)
        seen = []

        def sender(node_id, workload):
            seen.append(node_id)
            return node_id == "node-b"

        result = orchestrator.dispatch(WorkloadSpec("job-1"), sender, max_attempts=2)

        self.assertTrue(result.accepted)
        self.assertEqual(result.attempts, 2)
        self.assertEqual(seen, ["node-a", "node-b"])
        self.assertEqual(self.registry.get("node-a").health, NodeHealth.OFFLINE)

    def test_duplicate_dispatch_is_suppressed(self):
        orchestrator = MultiNodeOrchestrator(self.registry)
        calls = []
        workload = WorkloadSpec("job-1")

        first = orchestrator.dispatch(workload, lambda node, item: calls.append(node) or True)
        second = orchestrator.dispatch(workload, lambda node, item: calls.append(node) or True)

        self.assertTrue(first.accepted)
        self.assertTrue(second.duplicate)
        self.assertEqual(len(calls), 1)

    def test_dispatch_preserves_other_desired_workloads_on_same_node(self):
        orchestrator = MultiNodeOrchestrator(self.registry)
        first = orchestrator.dispatch(
            WorkloadSpec("job-1", cpu_cores=1),
            lambda node, item: True,
        )
        second = orchestrator.dispatch(
            WorkloadSpec("job-2", cpu_cores=1),
            lambda node, item: True,
        )
        self.assertEqual(first.node_id, "node-a")
        self.assertEqual(second.node_id, "node-a")
        self.assertEqual(
            orchestrator.local_state.snapshot("node-a").desired_workloads,
            {"job-1", "job-2"},
        )

    def test_existing_assignment_updates_its_own_reservation(self):
        scheduler = DeterministicScheduler(self.registry)
        small = WorkloadSpec("job-1", cpu_cores=1, memory_mb=256)
        larger = WorkloadSpec("job-1", cpu_cores=3, memory_mb=1024)
        first = scheduler.placement(small)
        second = scheduler.placement(larger)
        self.assertEqual(first.node_id, second.node_id)
        self.assertEqual(scheduler._reserved_cpu["node-a"], 3)
        self.assertEqual(scheduler._reserved_memory["node-a"], 1024)

    def test_reassignment_releases_old_node_reservation(self):
        scheduler = DeterministicScheduler(self.registry)
        workload = WorkloadSpec("job-1", cpu_cores=4, memory_mb=1024)
        self.assertEqual(scheduler.placement(workload).node_id, "node-a")
        self.registry.mark_offline("node-a")
        reassigned = scheduler.placement(workload)
        self.assertEqual(reassigned.node_id, "node-b")
        self.assertEqual(scheduler._reserved_cpu["node-a"], 0)
        self.assertEqual(scheduler._reserved_memory["node-a"], 0)

    def test_failure_detection_uses_heartbeat_age(self):
        old = datetime.now(timezone.utc) - timedelta(seconds=120)
        node = self.registry.get("node-a")
        self.registry._nodes["node-a"] = node.__class__(
            node_id=node.node_id,
            identity_fingerprint=node.identity_fingerprint,
            capabilities=node.capabilities,
            ownership=node.ownership,
            trust_state=node.trust_state,
            health=node.health,
            last_heartbeat=old.isoformat(),
            generation=node.generation,
            metadata=node.metadata,
            contract_version=node.contract_version,
        )
        orchestrator = MultiNodeOrchestrator(self.registry, clock=lambda: old + timedelta(seconds=61))

        failed = orchestrator.detect_failures(timeout_seconds=60)

        self.assertEqual(failed, ("node-a",))
        self.assertEqual(self.registry.get("node-a").health, NodeHealth.OFFLINE)

    def test_reconnect_returns_only_node_local_delta(self):
        orchestrator = MultiNodeOrchestrator(self.registry)
        orchestrator.local_state.set_desired("node-a", {"job-1", "job-2"})
        orchestrator.local_state.set_desired("node-b", {"job-other"})

        actions = orchestrator.reconnect("node-a", {"job-1", "stray"})

        self.assertEqual(actions, (
            ReconcileAction("node-a", "START", "job-2"),
            ReconcileAction("node-a", "STOP", "stray"),
        ))


if __name__ == "__main__":
    unittest.main()
