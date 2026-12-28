import copy
import json
import subprocess
import unittest
from unittest.mock import Mock

from control_plane.docker_ingress_relay import DockerIngressRelayProvider
from control_plane.node_agent import RuntimeExecutionError


IMAGE_ID = "sha256:" + "a" * 64


def port(container_port=8000, host_port=18080, host_ip="127.0.0.1", protocol="tcp"):
    return {
        "container_port": container_port, "host_port": host_port,
        "host_ip": host_ip, "protocol": protocol,
    }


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


class FakeRelayDocker:
    def __init__(self):
        self.containers = {}
        self.calls = []
        self.failures = {}

    def put(
        self, name, *, labels, mapping, command, image_id=IMAGE_ID,
        running=False, networks=None,
    ):
        self.containers[name] = {
            "Name": "/" + name,
            "Image": image_id,
            "Config": {"Labels": dict(labels), "Cmd": list(command)},
            "HostConfig": {"PortBindings": {
                f"{mapping['container_port']}/{mapping['protocol']}": [{
                    "HostIp": mapping["host_ip"],
                    "HostPort": str(mapping["host_port"]),
                }],
            }},
            "NetworkSettings": {"Networks": copy.deepcopy(
                networks if networks is not None else {"bridge": {}}
            )},
            "State": {"Running": running, "Status": "running" if running else "created"},
        }

    def _failure(self, key, command):
        if key in self.failures:
            return subprocess.CompletedProcess(
                command, 1, stdout="", stderr=self.failures[key]
            )
        return None

    def __call__(self, command, **kwargs):
        args = list(command[1:])
        self.calls.append(args)
        if args[:2] == ["image", "inspect"]:
            return image_inspect()
        if args[:2] == ["container", "inspect"]:
            names = args[2:]
            items = []
            for name in names:
                failure = self._failure(("inspect", name), command)
                if failure is not None:
                    return failure
                if name not in self.containers:
                    return subprocess.CompletedProcess(
                        command, 1, stdout="", stderr=f"No such container: {name}"
                    )
                items.append(copy.deepcopy(self.containers[name]))
            return subprocess.CompletedProcess(
                command, 0, stdout=json.dumps(items), stderr=""
            )
        if args[:2] == ["container", "ls"]:
            filters = []
            for index, value in enumerate(args):
                if value == "--filter" and index + 1 < len(args):
                    key, _, expected = args[index + 1].partition("=")
                    if key.startswith("label="):
                        filters.append((key[len("label="):], expected))
            names = []
            for name, item in self.containers.items():
                labels = item["Config"]["Labels"]
                if all(labels.get(key) == expected for key, expected in filters):
                    names.append(name)
            return subprocess.CompletedProcess(
                command, 0, stdout="\n".join(names), stderr=""
            )
        if args and args[0] == "create":
            name = args[args.index("--name") + 1]
            publish = args[args.index("--publish") + 1]
            host_ip, host_port, target = publish.split(":", 2)
            container_port, protocol = target.split("/", 1)
            failure = self._failure(("create", container_port), command)
            if failure is not None:
                return failure
            labels = {}
            index = 0
            while index < len(args):
                if args[index] == "--label":
                    key, value = args[index + 1].split("=", 1)
                    labels[key] = value
                    index += 2
                else:
                    index += 1
            image_index = args.index(IMAGE_ID)
            self.put(
                name, labels=labels,
                mapping={
                    "container_port": int(container_port),
                    "host_port": int(host_port), "host_ip": host_ip,
                    "protocol": protocol,
                },
                command=args[image_index + 1:],
            )
            return subprocess.CompletedProcess(command, 0, stdout="created", stderr="")
        if args and args[0] == "start":
            name = args[1]
            failure = self._failure(("start", name), command)
            if failure is not None:
                return failure
            if name not in self.containers:
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr=f"No such container: {name}"
                )
            self.containers[name]["State"] = {"Running": True, "Status": "running"}
            return subprocess.CompletedProcess(command, 0, stdout="started", stderr="")
        if args and args[0] == "stop":
            name = args[-1]
            failure = self._failure(("stop", name), command)
            if failure is not None:
                return failure
            if name not in self.containers:
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr=f"No such container: {name}"
                )
            self.containers[name]["State"] = {"Running": False, "Status": "exited"}
            return subprocess.CompletedProcess(command, 0, stdout="stopped", stderr="")
        if args and args[0] == "rm":
            name = args[-1]
            failure = self._failure(("rm", name), command)
            if failure is not None:
                return failure
            if name not in self.containers:
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr=f"No such container: {name}"
                )
            self.containers.pop(name)
            return subprocess.CompletedProcess(command, 0, stdout="removed", stderr="")
        if args[:2] == ["network", "connect"]:
            network, name = args[2], args[3]
            failure = self._failure(("network-connect", name), command)
            if failure is not None:
                return failure
            if name not in self.containers:
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr=f"No such container: {name}"
                )
            self.containers[name]["NetworkSettings"]["Networks"][network] = {}
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        if args[:2] == ["network", "disconnect"]:
            network, name = args[2], args[3]
            failure = self._failure(("network-disconnect", name), command)
            if failure is not None:
                return failure
            self.containers[name]["NetworkSettings"]["Networks"].pop(network, None)
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected Docker command: {args!r}")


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
        mapping = port()
        runner = Mock()
        runner.side_effect = [
            image_inspect(),
            subprocess.CompletedProcess([], 1, stdout="", stderr="no such container"),
            subprocess.CompletedProcess([], 1, stdout="", stderr="no such container"),
            subprocess.CompletedProcess([], 0, stdout="created", stderr=""),
            relay_inspect(running=False),
            subprocess.CompletedProcess([], 1, stdout="", stderr="network not found"),
            subprocess.CompletedProcess([], 0, stdout="removed", stderr=""),
        ]
        provider = self.provider(runner)
        with self.assertRaisesRegex(RuntimeExecutionError, "network not found"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "missing-network", [mapping],
            )
        self.assertEqual(
            runner.call_args_list[-1].args[0][1:4],
            ["rm", "-f", provider._name("node-a", "project-a", "web", 3, mapping)],
        )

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

    def test_multiple_host_ports_targeting_one_container_port_get_distinct_relays(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mappings = [port(8000, 18080), port(8000, 18081)]
        provider.ensure_workload_relays(
            "node-a", "project-a", "web", 3, "aegis-net-project", mappings
        )
        names = {
            provider._name("node-a", "project-a", "web", 3, mapping)
            for mapping in mappings
        }
        self.assertEqual(len(names), 2)
        self.assertEqual(set(docker.containers), names)
        for mapping in mappings:
            name = provider._name("node-a", "project-a", "web", 3, mapping)
            container = docker.containers[name]
            self.assertTrue(container["State"]["Running"])
            self.assertIn("bridge", container["NetworkSettings"]["Networks"])
            self.assertIn("aegis-net-project", container["NetworkSettings"]["Networks"])
            self.assertEqual(
                container["HostConfig"]["PortBindings"][f"{mapping['container_port']}/tcp"],
                [{
                    "HostIp": mapping["host_ip"],
                    "HostPort": str(mapping["host_port"]),
                }],
            )

    def test_legacy_relay_is_adopted_without_recreation(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        legacy_name = provider._legacy_name("node-a", "project-a", "web", 3, 8000)
        docker.put(
            legacy_name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, mapping),
            mapping=mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=True,
            networks={"bridge": {}, "aegis-net-project": {}},
        )
        provider.ensure_workload_relays(
            "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
        )
        self.assertIn(legacy_name, docker.containers)
        self.assertNotIn(
            provider._name("node-a", "project-a", "web", 3, mapping),
            docker.containers,
        )
        self.assertFalse(any(args and args[0] == "create" for args in docker.calls))
        self.assertFalse(any(args and args[0] == "rm" for args in docker.calls))

    def test_legacy_relay_with_different_image_is_rejected(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        legacy_name = provider._legacy_name("node-a", "project-a", "web", 3, 8000)
        docker.put(
            legacy_name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, mapping),
            mapping=mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            image_id="sha256:" + "b" * 64,
            running=True,
            networks={"bridge": {}, "aegis-net-project": {}},
        )
        with self.assertRaisesRegex(
            RuntimeExecutionError, "existing ingress relay uses a different image"
        ):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        self.assertEqual(set(docker.containers), {legacy_name})
        self.assertFalse(any(args and args[0] == "create" for args in docker.calls))

    def test_legacy_relay_can_coexist_with_additional_binding_for_same_port(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        legacy_mapping = port(8000, 18080)
        new_mapping = port(8000, 18081)
        legacy_name = provider._legacy_name("node-a", "project-a", "web", 3, 8000)
        docker.put(
            legacy_name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, legacy_mapping),
            mapping=legacy_mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=True,
            networks={"bridge": {}, "aegis-net-project": {}},
        )
        provider.ensure_workload_relays(
            "node-a", "project-a", "web", 3, "aegis-net-project",
            [legacy_mapping, new_mapping],
        )
        new_name = provider._name("node-a", "project-a", "web", 3, new_mapping)
        self.assertEqual(set(docker.containers), {legacy_name, new_name})
        self.assertTrue(docker.containers[legacy_name]["State"]["Running"])
        self.assertTrue(docker.containers[new_name]["State"]["Running"])

    def test_legacy_relay_belonging_to_another_workload_is_never_adopted(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        legacy_name = provider._legacy_name("node-a", "project-a", "web", 3, 8000)
        foreign_labels = provider._expected_labels(
            "node-a", "project-a", "other", 3, mapping
        )
        docker.put(
            legacy_name, labels=foreign_labels, mapping=mapping,
            command=[
                "--target-host", "other", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=True,
            networks={"bridge": {}, "aegis-net-project": {}},
        )
        with self.assertRaisesRegex(
            RuntimeExecutionError, "legacy ingress relay name belongs to a different resource"
        ):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        self.assertIn(legacy_name, docker.containers)
        self.assertEqual(set(docker.containers), {legacy_name})
        self.assertFalse(any(args and args[0] == "create" for args in docker.calls))

    def test_legacy_relay_for_a_different_binding_does_not_block_second_mapping(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        old_mapping = port(8000, 18080)
        new_mapping = port(8000, 18081)
        legacy_name = provider._legacy_name("node-a", "project-a", "web", 3, 8000)
        docker.put(
            legacy_name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, old_mapping),
            mapping=old_mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=True,
            networks={"bridge": {}, "aegis-net-project": {}},
        )
        provider.ensure_workload_relays(
            "node-a", "project-a", "web", 3, "aegis-net-project", [new_mapping]
        )
        new_name = provider._name("node-a", "project-a", "web", 3, new_mapping)
        self.assertIn(legacy_name, docker.containers)
        self.assertIn(new_name, docker.containers)

    def test_failure_on_second_mapping_rolls_back_first_created_relay(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mappings = [port(8000, 18080), port(9000, 18090)]
        docker.failures[("create", "9000")] = "second relay create failed"
        with self.assertRaisesRegex(RuntimeExecutionError, "second relay create failed"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", mappings
            )
        self.assertEqual(docker.containers, {})
        firstName = provider._name("node-a", "project-a", "web", 3, mappings[0])
        self.assertTrue(any(
            args[:2] == ["rm", "-f"] and args[2] == firstName for args in docker.calls
        ))

    def test_rollback_failure_reports_original_error_and_cleanup_failure(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        name = provider._name("node-a", "project-a", "web", 3, mapping)
        docker.failures[("network-connect", name)] = "network connect denied"
        docker.failures[("rm", name)] = "relay removal denied"
        with self.assertRaises(RuntimeExecutionError) as raised:
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        message = str(raised.exception)
        self.assertIn("network connect denied", message)
        self.assertIn("relay rollback cleanup failed", message)
        self.assertIn("relay removal denied", message)

    def test_failed_start_of_preexisting_relay_does_not_delete_it(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        name = provider._name("node-a", "project-a", "web", 3, mapping)
        docker.put(
            name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, mapping),
            mapping=mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=False,
            networks={"bridge": {}, "aegis-net-project": {}},
        )
        docker.failures[("start", name)] = "temporary start failure"
        with self.assertRaisesRegex(RuntimeExecutionError, "temporary start failure"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        self.assertIn(name, docker.containers)
        self.assertFalse(docker.containers[name]["State"]["Running"])
        self.assertFalse(any(args and args[0] == "rm" for args in docker.calls))

    def test_stopped_existing_relay_is_connected_started_and_verified(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        name = provider._name("node-a", "project-a", "web", 3, mapping)
        docker.put(
            name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, mapping),
            mapping=mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=False,
            networks={"bridge": {}},
        )
        provider.ensure_workload_relays(
            "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
        )
        self.assertTrue(docker.containers[name]["State"]["Running"])
        self.assertIn("aegis-net-project", docker.containers[name]["NetworkSettings"]["Networks"])

    def test_preexisting_relay_connected_before_failed_start_is_disconnected(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        name = provider._name("node-a", "project-a", "web", 3, mapping)
        docker.put(
            name,
            labels=provider._expected_labels("node-a", "project-a", "web", 3, mapping),
            mapping=mapping,
            command=[
                "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
            ],
            running=False,
            networks={"bridge": {}},
        )
        docker.failures[("start", name)] = "temporary start failure"
        with self.assertRaisesRegex(RuntimeExecutionError, "temporary start failure"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        self.assertIn(name, docker.containers)
        self.assertFalse(docker.containers[name]["State"]["Running"])
        self.assertEqual(
            set(docker.containers[name]["NetworkSettings"]["Networks"]),
            {"bridge"},
        )
        self.assertFalse(any(args and args[0] == "rm" for args in docker.calls))

    def test_created_relay_failing_ownership_verification_is_not_removed(self):
        mapping = port()
        provider = self.provider(Mock())
        name = provider._name("node-a", "project-a", "web", 3, mapping)
        foreign = json.loads(relay_inspect().stdout)[0]
        foreign["Name"] = "/" + name
        foreign["Config"]["Labels"]["io.aegis.workload"] = "other"
        runner = Mock(side_effect=[
            image_inspect(),
            subprocess.CompletedProcess([], 1, stdout="", stderr="No such container"),
            subprocess.CompletedProcess([], 1, stdout="", stderr="No such container"),
            subprocess.CompletedProcess([], 0, stdout="created", stderr=""),
            subprocess.CompletedProcess([], 0, stdout=json.dumps([foreign]), stderr=""),
        ])
        provider.runner = runner
        with self.assertRaisesRegex(
            RuntimeExecutionError, "created ingress relay failed ownership verification"
        ):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        self.assertEqual(runner.call_count, 5)
        self.assertFalse(any(
            call.args[0][1] == "rm" for call in runner.call_args_list
        ))

    def test_daemon_inspect_error_is_not_treated_as_missing_container(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        name = provider._name("node-a", "project-a", "web", 3, mapping)
        docker.failures[("inspect", name)] = "Cannot connect to the Docker daemon"
        with self.assertRaisesRegex(RuntimeExecutionError, "Cannot connect to the Docker daemon"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project", [mapping]
            )
        self.assertFalse(any(args and args[0] == "create" for args in docker.calls))

    def test_udp_is_rejected_before_any_docker_command(self):
        runner = Mock()
        provider = self.provider(runner)
        with self.assertRaisesRegex(RuntimeExecutionError, "TCP port mappings only"):
            provider.ensure_workload_relays(
                "node-a", "project-a", "web", 3, "aegis-net-project",
                [port(8000, 18080, protocol="udp")],
            )
        runner.assert_not_called()

    def test_remove_validates_all_ownership_before_deleting_any_relay(self):
        provider = self.provider(Mock())
        owned = {
            "Name": "/relay-a",
            "Config": {"Labels": {
                "io.aegis.managed": "true", "io.aegis.component": "ingress-relay",
                "io.aegis.node": "node-a", "io.aegis.scope": "project-a",
                "io.aegis.workload": "web", "io.aegis.generation": "3",
            }},
        }
        foreign = {
            "Name": "/relay-b",
            "Config": {"Labels": {
                "io.aegis.managed": "true", "io.aegis.component": "ingress-relay",
                "io.aegis.node": "node-a", "io.aegis.scope": "project-a",
                "io.aegis.workload": "other", "io.aegis.generation": "3",
            }},
        }
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, stdout="relay-a\nrelay-b\n", stderr=""),
            subprocess.CompletedProcess([], 0, stdout=json.dumps([owned, foreign]), stderr=""),
        ])
        provider.runner = runner
        with self.assertRaisesRegex(RuntimeExecutionError, "refusing to remove a relay"):
            provider.remove_workload_relays("node-a", "project-a", "web", 3)
        self.assertFalse(any(
            call.args[0][1] == "rm" for call in runner.call_args_list
        ))

    def test_unscoped_removal_refuses_to_claim_scoped_relay(self):
        provider = self.provider(Mock())
        scoped = {
            "Name": "/relay-a",
            "Config": {"Labels": {
                "io.aegis.managed": "true", "io.aegis.component": "ingress-relay",
                "io.aegis.node": "node-a", "io.aegis.scope": "project-a",
                "io.aegis.workload": "web", "io.aegis.generation": "3",
            }},
        }
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, stdout="relay-a\n", stderr=""),
            subprocess.CompletedProcess([], 0, stdout=json.dumps([scoped]), stderr=""),
        ])
        provider.runner = runner
        with self.assertRaisesRegex(
            RuntimeExecutionError, "scoped relay without a scope"
        ):
            provider.remove_workload_relays("node-a", None, "web", 3)
        self.assertFalse(any(
            call.args[0][1] == "rm" for call in runner.call_args_list
        ))

    def test_remove_attempts_all_relays_and_reports_partial_failure(self):
        docker = FakeRelayDocker()
        provider = self.provider(docker)
        mapping = port()
        labels = provider._expected_labels("node-a", "project-a", "web", 3, mapping)
        command = [
            "--target-host", "web", "--target-port", "8000", "--listen-port", "8000",
        ]
        for name in ("relay-a", "relay-b"):
            docker.put(
                name, labels=labels, mapping=mapping, command=command,
                running=True, networks={"bridge": {}, "aegis-net-project": {}},
            )
        docker.failures[("rm", "relay-a")] = "relay-a removal denied"
        with self.assertRaisesRegex(RuntimeExecutionError, "failed to remove ingress relays") as raised:
            provider.remove_workload_relays("node-a", "project-a", "web", 3)
        self.assertIn("relay-a removal denied", str(raised.exception))
        self.assertIn("relay-a", docker.containers)
        self.assertNotIn("relay-b", docker.containers)
        removed = [args[-1] for args in docker.calls if args and args[0] == "rm"]
        self.assertEqual(set(removed), {"relay-a", "relay-b"})


if __name__ == "__main__":
    unittest.main()
