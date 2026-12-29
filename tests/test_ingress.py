import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from control_plane.ingress import (
    CaddyIngressProvider, IngressConflictError, IngressController,
    IngressError, IngressRoute, IngressRouteStore,
)


class FakeProvider:
    def __init__(self):
        self.applied = []
        self.fail_next = False

    def apply(self, routes):
        self.applied.append(tuple(routes))
        if self.fail_next:
            self.fail_next = False
            raise IngressError("simulated reload failure")


class TestIngressRoutes(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = IngressRouteStore(str(Path(self.temp.name) / "ingress.sqlite"))
        self.provider = FakeProvider()
        self.controller = IngressController(
            self.store, self.provider,
            endpoint_resolver=lambda scope, workload, generation: (
                "10.0.0.12" if generation == 2 else "10.0.0.11", 8080
            ),
        )
        self.route = IngressRoute(
            scope="project-a", workload_id="web",
            hostname="web.example.com", target_node_id="node-a",
            target_generation=1, upstream_host="10.0.0.11",
            upstream_port=8080,
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_publish_persists_and_applies_route(self):
        route = self.controller.publish(self.route)
        self.assertEqual(route.version, 1)
        self.assertEqual(self.store.get("project-a", "web").hostname, "web.example.com")
        self.assertEqual(len(self.provider.applied), 1)

    def test_switch_target_updates_route_and_is_idempotent_by_rollout(self):
        self.controller.publish(self.route)
        switched = self.controller.switch_target(
            "project-a", "web", target_node_id="node-b",
            target_generation=2, upstream_host="10.0.0.12",
            upstream_port=8080, rollout_id="rollout-123",
        )
        self.assertEqual(switched.target_node_id, "node-b")
        self.assertEqual(switched.target_generation, 2)
        same = self.controller.switch_target(
            "project-a", "web", target_node_id="node-b",
            target_generation=2, upstream_host="10.0.0.12",
            upstream_port=8080, rollout_id="rollout-123",
        )
        self.assertEqual(same.version, switched.version)

    def test_provider_reload_failure_restores_previous_route(self):
        self.controller.publish(self.route)
        self.provider.fail_next = True
        with self.assertRaisesRegex(IngressError, "traffic switch failed"):
            self.controller.switch_target(
                "project-a", "web", target_node_id="node-b",
                target_generation=2, upstream_host="10.0.0.12",
                upstream_port=8080, rollout_id="rollout-123",
            )
        restored = self.store.get("project-a", "web")
        self.assertEqual(restored.target_node_id, "node-a")
        self.assertEqual(restored.target_generation, 1)

    def test_caddy_automatic_tls_and_health_aware_upstream_render(self):
        rendered = CaddyIngressProvider.render((self.route,))
        self.assertIn("web.example.com", rendered)
        self.assertIn("reverse_proxy 10.0.0.11:8080", rendered)
        self.assertIn("health_uri /healthz", rendered)
        self.assertNotIn("    tls ", rendered)

    def test_empty_caddy_config_is_still_a_valid_nonempty_file(self):
        rendered = CaddyIngressProvider.render(())
        self.assertTrue(rendered.startswith("# AEGIS managed ingress configuration"))
        self.assertTrue(rendered.endswith("\n"))

    def test_caddy_apply_failure_restores_previous_config_file(self):
        config = Path(self.temp.name) / "Caddyfile"
        config.write_text("# previous configuration\n", encoding="utf-8")
        calls = []

        def runner(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=1, stdout="", stderr="invalid certificate")

        provider = CaddyIngressProvider(
            str(config), executable=sys.executable, runner=runner,
        )
        with self.assertRaisesRegex(IngressError, "invalid certificate"):
            provider.apply((self.route,))
        self.assertEqual(
            config.read_text(encoding="utf-8"), "# previous configuration\n",
        )
        self.assertEqual(calls[0][1:3], ["reload", "--config"])

    def test_disabled_route_fails_closed_with_503(self):
        disabled = self.controller.publish(self.route)
        self.controller.disable("project-a", "web")
        rendered = CaddyIngressProvider.render(self.store.list())
        self.assertIn("respond 503", rendered)

    def test_provided_tls_requires_private_key_permissions(self):
        cert = Path(self.temp.name) / "cert.pem"
        key = Path(self.temp.name) / "key.pem"
        cert.write_text("certificate")
        key.write_text("private key")
        if __import__("os").name != "nt":
            key.chmod(0o600)
        route = IngressRoute(
            scope="project-a", workload_id="web",
            hostname="secure.example.com", target_node_id="node-a",
            target_generation=1, upstream_host="10.0.0.11",
            upstream_port=8080, tls_mode="provided",
            certificate_file=str(cert.resolve()), private_key_file=str(key.resolve()),
        )
        rendered = CaddyIngressProvider.render((route,))
        self.assertIn("tls ", rendered)

    def test_invalid_hostname_and_unsafe_health_path_are_rejected(self):
        with self.assertRaises(ValueError):
            IngressRoute(
                scope="project-a", workload_id="web", hostname="not a host",
                target_node_id="node-a", target_generation=1,
                upstream_host="10.0.0.11", upstream_port=8080,
            )
        with self.assertRaises(ValueError):
            IngressRoute(
                scope="project-a", workload_id="web", hostname="web.example.com",
                target_node_id="node-a", target_generation=1,
                upstream_host="10.0.0.11", upstream_port=8080,
                health_path='/"\nrespond 200',
            )

    def test_route_store_persists_history_across_restart(self):
        self.controller.publish(self.route)
        events = self.store.events("project-a", "web")
        self.assertEqual(len(events), 1)
        self.store.close()
        self.store = IngressRouteStore(str(Path(self.temp.name) / "ingress.sqlite"))
        self.assertEqual(self.store.get("project-a", "web").target_node_id, "node-a")
        self.assertEqual(len(self.store.events("project-a", "web")), 1)

    def test_rollout_switch_resolves_physical_instance_ids_for_each_generation(self):
        self.controller.publish(self.route)
        resolved = []
        self.controller.endpoint_resolver = lambda scope, instance_id, generation: (
            resolved.append((scope, instance_id, generation)) or
            (("10.0.0.12" if generation == 2 else "10.0.0.11"), 8080)
        )
        record = SimpleNamespace(
            scope="project-a", workload_id="web", rollout_id="rollout-456",
            previous_node_id="node-a", previous_generation=1,
            previous_instance_id="web-blue-node-a",
            target_node_id="node-b", target_generation=2,
            target_instance_id="web-green-node-b",
        )
        self.controller.switch_rollout_target(record, "node-b", 2)
        self.controller.switch_rollout_target(record, "node-a", 1)
        self.assertEqual(resolved, [
            ("project-a", "web-green-node-b", 2),
            ("project-a", "web-blue-node-a", 1),
        ])
        restored = self.store.get("project-a", "web")
        self.assertEqual(restored.target_node_id, "node-a")
        self.assertEqual(restored.target_generation, 1)

    def test_first_rollout_rollback_disables_route_without_previous_generation(self):
        self.controller.publish(self.route)
        record = SimpleNamespace(
            scope="project-a", workload_id="web", rollout_id="rollout-first",
            previous_node_id=None, previous_generation=None,
            previous_instance_id=None, target_node_id="node-b",
            target_generation=2, target_instance_id="web-candidate",
        )
        self.controller.switch_rollout_target(record, None, None)
        self.assertFalse(self.store.get("project-a", "web").enabled)

    def test_delete_route_removes_persisted_route_and_reloads_provider(self):
        published = self.controller.publish(self.route)
        self.controller.delete("project-a", "web", expected_version=published.version)
        with self.assertRaises(KeyError):
            self.store.get("project-a", "web")
        self.assertEqual(self.provider.applied[-1], ())

    def test_delete_provider_failure_restores_previous_route_at_new_version(self):
        published = self.controller.publish(self.route)
        self.provider.fail_next = True
        with self.assertRaisesRegex(IngressError, "route deletion failed"):
            self.controller.delete("project-a", "web", expected_version=published.version)
        restored = self.store.get("project-a", "web")
        self.assertEqual(restored.hostname, "web.example.com")
        self.assertEqual(restored.version, published.version + 1)
        self.assertEqual(self.provider.applied[-1][0].hostname, "web.example.com")


if __name__ == "__main__":
    unittest.main()
