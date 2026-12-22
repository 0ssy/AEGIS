import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from control_plane.builds import BuildRequest
from control_plane.contracts import Ownership, ResourceRef
from control_plane.deployment import DeploymentError, DeploymentRequest
from control_plane.ingress import IngressController, IngressRoute, IngressRouteStore
from control_plane.local_runtime import LocalControlPlaneRuntime
from control_plane.nodes import NodeHealth, NodeTrustState
from control_plane.rollouts import RolloutPhase, RolloutStore
from control_plane.state import ResourceState


class FakeClock:
    def __init__(self):
        self.value = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += timedelta(seconds=seconds)


class FakeRepository:
    def __init__(self, desired):
        self.desired = list(desired)
        self.actual = []

    def load_snapshot(self, scope):
        return SimpleNamespace(
            desired=SimpleNamespace(resources=tuple(self.desired)),
            actual=SimpleNamespace(resources=tuple(self.actual)),
        )


class FakeDeploymentService:
    def __init__(self, repository):
        self.repository = repository
        self.requests = []
        self.removals = []

    def deploy(self, request):
        self.requests.append(request)
        resource = ResourceRef(
            request.instance_id or request.workload_id,
            "workload", "local", Ownership.AEGIS,
            {"node_id": request.node_id, "logical_workload_id": request.workload_id},
        )
        self.repository.desired.append(ResourceState(resource, {
            "generation": request.generation,
            "runtime": "oci",
            "readiness_probe": request.readiness_probe,
            "config": dict(request.config),
        }))
        return SimpleNamespace(status=SimpleNamespace(value="DISPATCHED"))

    def remove_workload(self, scope, instance_id, *, expected_generation, expected_node_id):
        self.removals.append((instance_id, expected_generation, expected_node_id))
        self.repository.desired = [
            item for item in self.repository.desired
            if item.resource.resource_id != instance_id
        ]
        self.repository.actual = [
            item for item in self.repository.actual
            if item.resource.resource_id != instance_id
        ]
        return (SimpleNamespace(status="DELIVERED"),)


class FakeProvider:
    def __init__(self):
        self.applied = []

    def apply(self, routes):
        self.applied.append(tuple(routes))


class TestManagedCrossNodeRollouts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.clock = FakeClock()
        previous = ResourceState(
            ResourceRef(
                "web", "workload", "local", Ownership.AEGIS,
                {"node_id": "node-a", "logical_workload_id": "web"},
            ),
            {"generation": 1, "runtime": "oci", "config": {}},
        )
        self.repository = FakeRepository([previous])
        self.deployment = FakeDeploymentService(self.repository)
        self.store = RolloutStore(str(Path(self.temp.name) / "rollouts.sqlite"))
        self.route_store = IngressRouteStore(str(Path(self.temp.name) / "ingress.sqlite"))
        self.provider = FakeProvider()
        resolved = []
        self.ingress = IngressController(
            self.route_store, self.provider,
            endpoint_resolver=lambda scope, instance_id, generation: (
                resolved.append((instance_id, generation)) or
                (("10.0.0.12" if generation == 2 else "10.0.0.11"), 8080)
            ),
            clock=self.clock,
        )
        self.resolved = resolved
        self.ingress.publish(IngressRoute(
            scope="project-a", workload_id="web", hostname="web.example.com",
            target_node_id="node-a", target_generation=1,
            upstream_host="10.0.0.11", upstream_port=8080,
        ))
        trusted_target = SimpleNamespace(
            trust_state=NodeTrustState.TRUSTED, health=NodeHealth.ONLINE,
        )
        self.runtime = object.__new__(LocalControlPlaneRuntime)
        self.runtime._lifecycle_lock = threading.RLock()
        self.runtime._started = False
        self.runtime._closed = False
        self.runtime.node_id = "node-a"
        self.runtime.remote_gateway = SimpleNamespace(
            fleet=SimpleNamespace(get=lambda node_id: trusted_target)
        )
        self.runtime.repository = self.repository
        self.runtime.deployment_service = self.deployment
        self.runtime.rollout_store = self.store
        self.runtime.rollout_coordinator = None
        self.runtime._clock = self.clock
        self.runtime.api = SimpleNamespace(rollout_submitter=None)
        self.runtime.configure_managed_rollouts(
            self.ingress, stabilization_seconds=10, readiness_timeout_seconds=60,
        )

    def tearDown(self):
        self.store.close()
        self.route_store.close()
        self.temp.cleanup()

    def request(self, config=None):
        return DeploymentRequest(
            build=BuildRequest(
                scope="project-a", context_path=self.temp.name,
                build_id="green-build",
            ),
            workload_id="web", node_id="auto", generation=2,
            config=config or {"cpu_millis": 500, "memory_mb": 256},
            readiness_probe="oci_healthcheck",
        )

    def test_runtime_promotes_remote_candidate_and_cleans_previous_node_after_stability(self):
        record = self.runtime.start_progressive_rollout(self.request(), "node-b")
        self.assertEqual(record.phase, RolloutPhase.WAITING_READINESS)
        candidate = self.deployment.requests[0]
        self.assertEqual(candidate.workload_id, "web")
        self.assertEqual(candidate.node_id, "node-b")
        self.assertTrue(candidate.instance_id.startswith("aegis-rollout-"))
        self.assertEqual(self.runtime.api.rollout_submitter, self.runtime.start_progressive_rollout)

        self.assertEqual(
            self.runtime.rollout_coordinator.advance(record.rollout_id).phase,
            RolloutPhase.WAITING_READINESS,
        )
        self.repository.actual = [ResourceState(
            ResourceRef(
                candidate.instance_id, "workload", "local", Ownership.AEGIS,
                {"node_id": "node-b", "logical_workload_id": "web"},
            ),
            {
                "generation": 2, "runtime": "oci", "status": "running",
                "_aegis_health_status": "healthy",
            },
        )]
        promoted = self.runtime.rollout_coordinator.advance(record.rollout_id)
        self.assertEqual(promoted.phase, RolloutPhase.STABILIZING)
        route = self.route_store.get("project-a", "web")
        self.assertEqual((route.target_node_id, route.target_generation), ("node-b", 2))
        self.assertEqual(self.resolved[-1], (candidate.instance_id, 2))

        self.clock.advance(10)
        completed = self.runtime.rollout_coordinator.advance(record.rollout_id)
        self.assertEqual(completed.phase, RolloutPhase.SUCCEEDED)
        self.assertEqual(self.deployment.removals, [("web", 1, "node-a")])
        self.assertEqual(
            {item.resource.resource_id for item in self.repository.desired},
            {candidate.instance_id},
        )

    def test_unhealthy_remote_candidate_restores_old_route_and_removes_only_candidate(self):
        record = self.runtime.start_progressive_rollout(self.request(), "node-b")
        candidate = self.deployment.requests[0]
        self.repository.actual = [ResourceState(
            ResourceRef(
                candidate.instance_id, "workload", "local", Ownership.AEGIS,
                {"node_id": "node-b", "logical_workload_id": "web"},
            ),
            {
                "generation": 2, "runtime": "oci", "status": "running",
                "_aegis_health_status": "unhealthy",
            },
        )]
        result = self.runtime.rollout_coordinator.advance(record.rollout_id)
        self.assertEqual(result.phase, RolloutPhase.ROLLED_BACK)
        route = self.route_store.get("project-a", "web")
        self.assertEqual((route.target_node_id, route.target_generation), ("node-a", 1))
        self.assertEqual(self.deployment.removals, [(candidate.instance_id, 2, "node-b")])
        self.assertEqual(
            {item.resource.resource_id for item in self.repository.desired},
            {"web"},
        )

    def test_untrusted_remote_target_is_rejected_before_deployment(self):
        self.runtime.remote_gateway.fleet.get = lambda node_id: SimpleNamespace(
            trust_state=NodeTrustState.PENDING, health=NodeHealth.ONLINE,
        )
        with self.assertRaisesRegex(DeploymentError, "trusted and ONLINE"):
            self.runtime.start_progressive_rollout(self.request(), "node-b")
        self.assertEqual(self.deployment.requests, [])

    def test_progressive_rollout_rejects_stateful_workload(self):
        request = self.request(config={
            "volumes": [{
                "volume_id": "database", "mount_path": "/var/lib/app",
                "read_only": True,
            }]
        })
        with self.assertRaisesRegex(DeploymentError, "stateful cross-node"):
            self.runtime.start_progressive_rollout(request, "node-b")


if __name__ == "__main__":
    unittest.main()
