import json
import unittest
from types import SimpleNamespace

from control_plane.egress_proxy import EgressRule, ProjectEgressPolicy
from control_plane.egress_proxy_provider import (
    DockerEgressProxyProvider, EgressProxyProvisionError,
)


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.container = None
        self.network_containers = {}
        self.image_id = "sha256:" + "a" * 64
        self.missing_container_message = "No such object"

    def __call__(self, args, **kwargs):
        self.calls.append(args)
        command = args[1:3]
        if command == ["network", "inspect"]:
            value = [{
                "Driver": "overlay", "Internal": True, "Attachable": True,
                "Labels": {"io.aegis.managed": "true", "io.aegis.scope": "project-a"},
                "IPAM": {"Config": [{"Subnet": "10.88.0.0/24"}]},
                "Containers": self.network_containers,
            }]
            return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr="")
        if command == ["image", "inspect"]:
            value = [{"Id": self.image_id}]
            return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr="")
        if command == ["container", "rm"]:
            self.container = None
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command == ["container", "inspect"]:
            if self.container is None:
                return SimpleNamespace(
                    returncode=1, stdout="", stderr=self.missing_container_message,
                )
            return SimpleNamespace(returncode=0, stdout=json.dumps([self.container]), stderr="")
        if command == ["run", "--detach"]:
            self.container = {
                "Id": "proxy-container-id",
                "Image": self.image_id,
                "Config": {"Labels": {
                    "io.aegis.managed": "true", "io.aegis.scope": "project-a",
                    "io.aegis.component": "egress-proxy",
                    "io.aegis.policy-sha256": next(
                        value.split("=", 1)[1] for value in args if value.startswith("io.aegis.policy-sha256=")
                    ),
                }},
                "NetworkSettings": {"Networks": {"aegis-overlay": {}, "bridge": {}}},
                "State": {"Running": True},
            }
            return SimpleNamespace(returncode=0, stdout="container-id", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class FakeOverlay:
    def ensure_project_network(self, scope):
        return "aegis-overlay"

    @staticmethod
    def network_name(scope):
        return "aegis-overlay"


class TestDockerEgressProxyProvider(unittest.TestCase):
    def setUp(self):
        self.runner = FakeRunner()
        self.policy = ProjectEgressPolicy(
            "project-a", (EgressRule("api.example.com", (443,)),)
        )
        self.provider = DockerEgressProxyProvider(
            FakeOverlay(), image="aegis-egress:1.0",
            expected_image_id="sha256:" + "a" * 64,
            executable="/usr/bin/docker", runner=self.runner,
        )

    def test_creates_proxy_only_on_internal_overlay_and_outbound_bridge(self):
        endpoint = self.provider.ensure_project_proxy("project-a", self.policy)
        self.assertEqual(endpoint, "http://aegis-egress-proxy:3128")
        run_call = next(call for call in self.runner.calls if call[1:3] == ["run", "--detach"])
        self.assertIn("--read-only", run_call)
        self.assertIn("--cap-drop=ALL", run_call)
        self.assertIn("--network", run_call)
        self.assertIn("10.88.0.0/24", " ".join(run_call))
        self.assertIn("AEGIS_EGRESS_MAX_CONNECTIONS=48", run_call)
        self.assertEqual(self.runner.calls[-2][1:3], ["network", "connect"])

    def test_missing_container_message_is_treated_as_absent(self):
        self.runner.missing_container_message = (
            "Error response from daemon: No such container: aegis-egress-x"
        )
        endpoint = self.provider.ensure_project_proxy("project-a", self.policy)
        self.assertEqual(endpoint, "http://aegis-egress-proxy:3128")
        self.runner.container = None
        self.assertFalse(self.provider.remove_project_proxy(
            "project-a", confirm_no_workloads=True,
        ))

    def test_project_policy_cannot_be_silently_replaced(self):
        self.provider.ensure_project_proxy("project-a", self.policy)
        changed = ProjectEgressPolicy(
            "project-a", (EgressRule("other.example.com", (443,)),)
        )
        with self.assertRaisesRegex(EgressProxyProvisionError, "already exists with different rules"):
            self.provider.ensure_project_proxy("project-a", changed)

    def test_rejects_unpinned_local_image(self):
        self.runner.image_id = "sha256:" + "a" * 64
        bad = DockerEgressProxyProvider(
            FakeOverlay(), image="aegis-egress:latest",
            expected_image_id="sha256:" + "b" * 64,
            executable="/usr/bin/docker", runner=self.runner,
        )
        with self.assertRaises(EgressProxyProvisionError):
            bad.ensure_project_proxy("project-a", self.policy)

    def test_project_proxy_removal_requires_explicit_drain_confirmation(self):
        self.provider.ensure_project_proxy("project-a", self.policy)
        with self.assertRaisesRegex(ValueError, "confirm_no_workloads=True"):
            self.provider.remove_project_proxy("project-a")
        self.assertIsNotNone(self.runner.container)
        self.assertTrue(self.provider.remove_project_proxy(
            "project-a", confirm_no_workloads=True,
        ))
        self.assertIsNone(self.runner.container)

    def test_project_proxy_removal_refuses_foreign_container(self):
        self.runner.container = {
            "Config": {"Labels": {
                "io.aegis.managed": "true", "io.aegis.scope": "another-project",
                "io.aegis.component": "egress-proxy",
            }},
        }
        with self.assertRaisesRegex(EgressProxyProvisionError, "not owned"):
            self.provider.remove_project_proxy(
                "project-a", confirm_no_workloads=True,
            )
        self.assertIsNotNone(self.runner.container)

    def test_project_proxy_removal_refuses_other_overlay_endpoints(self):
        self.provider.ensure_project_proxy("project-a", self.policy)
        self.runner.network_containers = {"workload-container": {"Name": "web"}}
        with self.assertRaisesRegex(EgressProxyProvisionError, "workload endpoints"):
            self.provider.remove_project_proxy(
                "project-a", confirm_no_workloads=True,
            )
        self.assertIsNotNone(self.runner.container)

    def test_project_proxy_removal_ignores_swarm_network_lb_endpoint(self):
        self.provider.ensure_project_proxy("project-a", self.policy)
        self.runner.network_containers = {
            "proxy-container-id": {"Name": "aegis-egress"},
            "lb-aegis-overlay": {"Name": "aegis-overlay-endpoint"},
        }
        self.assertTrue(self.provider.remove_project_proxy(
            "project-a", confirm_no_workloads=True,
        ))
        self.assertIsNone(self.runner.container)


if __name__ == "__main__":
    unittest.main()
