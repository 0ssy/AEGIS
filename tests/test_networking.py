import json
import subprocess
import unittest

from control_plane.networking import (
    DockerSwarmOverlayNetworkProvider,
    OverlayNetworkError,
)


class DockerSwarmOverlayNetworkProviderTests(unittest.TestCase):
    def _network(self, scope="project-a"):
        return {
            "Name": DockerSwarmOverlayNetworkProvider.network_name(scope),
            "Driver": "overlay",
            "Scope": "swarm",
            "Internal": True,
            "Attachable": True,
            "Labels": {"io.aegis.managed": "true", "io.aegis.scope": scope},
            "Options": {"encrypted": ""},
        }

    def test_creates_encrypted_internal_attachable_project_overlay(self):
        calls = []
        network = self._network()
        def runner(command, **kwargs):
            calls.append(command)
            args = command[1:]
            if args[:2] == ["info", "--format"]:
                return subprocess.CompletedProcess(command, 0, stdout="active\n", stderr="")
            if args[:2] == ["network", "inspect"]:
                if sum(1 for item in calls if item[1:3] == ["network", "inspect"]) == 1:
                    return subprocess.CompletedProcess(command, 1, stdout="", stderr="network not found")
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps([network]), stderr="")
            if args[:2] == ["network", "create"]:
                return subprocess.CompletedProcess(command, 0, stdout=network["Name"], stderr="")
            raise AssertionError(args)

        provider = DockerSwarmOverlayNetworkProvider(
            executable="/usr/bin/docker", runner=runner
        )
        name = provider.ensure_project_network("project-a")
        self.assertEqual(name, network["Name"])
        create = next(item for item in calls if item[1:3] == ["network", "create"])
        for expected in (
            "--driver", "overlay", "--attachable", "--internal",
            "--opt", "encrypted", "--label", "io.aegis.managed=true",
            "--label", "io.aegis.scope=project-a",
        ):
            self.assertIn(expected, create)

    def test_reuses_existing_valid_project_overlay(self):
        network = self._network()
        def runner(command, **kwargs):
            args = command[1:]
            if args[:2] == ["info", "--format"]:
                return subprocess.CompletedProcess(command, 0, stdout="active", stderr="")
            if args[:2] == ["network", "inspect"]:
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps([network]), stderr="")
            raise AssertionError(args)
        provider = DockerSwarmOverlayNetworkProvider(
            executable="/usr/bin/docker", runner=runner
        )
        self.assertEqual(provider.ensure_project_network("project-a"), network["Name"])

    def test_refuses_overlay_when_swarm_is_not_active(self):
        calls = []
        def runner(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout="inactive", stderr="")
        provider = DockerSwarmOverlayNetworkProvider(
            executable="/usr/bin/docker", runner=runner
        )
        with self.assertRaisesRegex(OverlayNetworkError, "Swarm must be active"):
            provider.ensure_project_network("project-a")
        self.assertEqual(len(calls), 1)

    def test_rejects_existing_network_without_project_isolation(self):
        network = self._network()
        network["Internal"] = False
        def runner(command, **kwargs):
            args = command[1:]
            if args[:2] == ["info", "--format"]:
                return subprocess.CompletedProcess(command, 0, stdout="active", stderr="")
            if args[:2] == ["network", "inspect"]:
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps([network]), stderr="")
            raise AssertionError(args)
        provider = DockerSwarmOverlayNetworkProvider(
            executable="/usr/bin/docker", runner=runner
        )
        with self.assertRaisesRegex(OverlayNetworkError, "isolation policy"):
            provider.ensure_project_network("project-a")

    def test_project_network_names_are_stable_and_scope_separated(self):
        first = DockerSwarmOverlayNetworkProvider.network_name("project-a")
        self.assertEqual(first, DockerSwarmOverlayNetworkProvider.network_name("project-a"))
        self.assertNotEqual(first, DockerSwarmOverlayNetworkProvider.network_name("project-b"))
        with self.assertRaises(ValueError):
            DockerSwarmOverlayNetworkProvider.network_name(" ")


    def test_remove_project_network_requires_drain_confirmation_and_verifies_deletion(self):
        network = self._network()
        present = True
        calls = []
        def runner(command, **kwargs):
            nonlocal present
            calls.append(command)
            args = command[1:]
            if args[:2] == ["network", "inspect"]:
                if not present:
                    return subprocess.CompletedProcess(command, 1, stdout="", stderr="network not found")
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps([network]), stderr="")
            if args[:2] == ["network", "rm"]:
                present = False
                return subprocess.CompletedProcess(command, 0, stdout=network["Name"], stderr="")
            raise AssertionError(args)
        provider = DockerSwarmOverlayNetworkProvider(
            executable="/usr/bin/docker", runner=runner,
        )
        with self.assertRaisesRegex(ValueError, "confirm_no_workloads=True"):
            provider.remove_project_network("project-a")
        self.assertEqual(calls, [])
        self.assertTrue(provider.remove_project_network(
            "project-a", confirm_no_workloads=True,
        ))
        self.assertFalse(present)

    def test_remove_project_network_refuses_attached_network(self):
        network = self._network()
        def runner(command, **kwargs):
            args = command[1:]
            if args[:2] == ["network", "inspect"]:
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps([network]), stderr="")
            if args[:2] == ["network", "rm"]:
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="network has active endpoints")
            raise AssertionError(args)
        provider = DockerSwarmOverlayNetworkProvider(
            executable="/usr/bin/docker", runner=runner,
        )
        with self.assertRaisesRegex(OverlayNetworkError, "active endpoints"):
            provider.remove_project_network("project-a", confirm_no_workloads=True)

