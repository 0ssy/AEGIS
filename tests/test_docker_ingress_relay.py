import json
import subprocess
import unittest
from unittest.mock import Mock

from control_plane.docker_ingress_relay import DockerIngressRelayProvider
from control_plane.node_agent import RuntimeExecutionError


IMAGE_ID = "sha256:" + "a" * 64


def image_inspect():
    return subprocess.CompletedProcess([], 0, stdout=json.dumps([{
        "Id": IMAGE_ID,
        "Config": {"Labels": {
            "io.aegis.managed": "true",
            "io.aegis.component": "ingress-relay-image",
            "io.aegis.image-version": "1",
        }},
    }]), stderr="")


def relay_inspect(*, running=False, networks=None):
    return subprocess.CompletedProcess([], 0, stdout=json.dumps([{
        "Name": "/aegis-ingress-test",
        "Image": IMAGE_ID,
        "Config": {
            "Cmd": ["--target-host", "web", "--target-port", "8000", "--listen-port", "8000"],
            "Labels": {
                "io.aegis.managed": "true", "io.aegis.node": "node-a",
                "io.aegis.scope": "project-a", "io.aegis.workload": "web",
                "io.aegis.generation": "3", "io.aegis.component": "ingress-relay",
                "io.aegis.container-port": "8000",
            },
        },
        "HostConfig": {"PortBindings": {
            "8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18080"}],
        }},
        "NetworkSettings": {"Networks": networks or {"bridge": {}}},
        "State": {"Running": running},
    }]), stderr="")


class DockerIngressRelayProviderTests(unittest.TestCase):
    def provider(self, runner):
        return DockerIngressRelayProvider(
            "docker", context_path="deploy/ingress-relay", runner=runner,
        )

    def test_host_port_conflict_fails_without_leaving_a_relay(self):
        def run(command, **kwargs):
            args = command[1:]
            if args[:2] == ["image", "inspect"]:
                return image_inspect()
            if args[:2] == ["container", "inspect"]:
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="no such container")
            if args and args[0] == "create":
                self.assertIn("127.0.0.1:18080:8000/tcp", args)
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="port is already allocated")
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

        runner = Mock(side_effect=run)
        provider = self.provider(runner)
        with self.assertRaisesRegex(RuntimeExecutionError, "port is already allocated"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [{
                    "container_port": 8000, "host_port": 18080,
                    "host_ip": "127.0.0.1", "protocol": "tcp",
                }],
            )
        self.assertFalse(any(call.args[0][1] == "rm" for call in runner.call_args_list))

    def test_network_attach_failure_removes_partial_relay(self):
        runner = Mock()
        runner.side_effect = [
            image_inspect(),
            subprocess.CompletedProcess([], 1, stdout="", stderr="no such container"),
            subprocess.CompletedProcess([], 0, stdout="created", stderr=""),
            relay_inspect(running=False),
            subprocess.CompletedProcess([], 1, stdout="", stderr="network not found"),
            subprocess.CompletedProcess([], 0, stdout="removed", stderr=""),
        ]
        provider = self.provider(runner)
        with self.assertRaisesRegex(RuntimeExecutionError, "network not found"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "missing-network", [{
                    "container_port": 8000, "host_port": 18080,
                    "host_ip": "127.0.0.1", "protocol": "tcp",
                }],
            )
        self.assertEqual(runner.call_args_list[-1].args[0][1:4], ["rm", "-f", provider._name("node-a", "project-a", "web", 3, 8000)])

    def test_existing_running_relay_is_idempotent(self):
        runner = Mock(side_effect=[
            image_inspect(), relay_inspect(running=True, networks={
                "bridge": {}, "aegis-net-project": {},
            }), relay_inspect(running=True, networks={
                "bridge": {}, "aegis-net-project": {},
            }),
        ])
        self.provider(runner).ensure_workload_relays(
            "node-a", "project-a", "web", 3, "aegis-net-project", [{
                "container_port": 8000, "host_port": 18080,
                "host_ip": "127.0.0.1", "protocol": "tcp",
            }],
        )
        self.assertEqual(len(runner.call_args_list), 3)
        self.assertFalse(any(call.args[0][1] == "create" for call in runner.call_args_list))


if __name__ == "__main__":
    unittest.main()
