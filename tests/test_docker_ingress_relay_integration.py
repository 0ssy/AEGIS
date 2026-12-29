"""Opt-in real Docker integration checks for the managed ingress relay.

Run only with AEGIS_RUN_DOCKER_INTEGRATION=1. The test creates uniquely
identified disposable containers, a network, and a temporary workload image,
then removes exactly those resources and verifies cleanup.
"""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import uuid

from control_plane.docker_ingress_relay import DockerIngressRelayProvider
from control_plane.node_agent import DockerCLIAdapter, RuntimeExecutionError


RUN_DOCKER_INTEGRATION = os.environ.get("AEGIS_RUN_DOCKER_INTEGRATION") == "1"


@unittest.skipUnless(
    RUN_DOCKER_INTEGRATION,
    "set AEGIS_RUN_DOCKER_INTEGRATION=1 to run real Docker ingress integration",
)
class DockerIngressRelayIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.docker = shutil.which("docker")
        if not self.docker:
            self.fail("Docker prerequisite missing: docker executable not found")
        version = self._run(
            "version", "--format", "{{.Server.Version}}|{{.Server.Os}}/{{.Server.Arch}}",
            check=False,
        )
        if version.returncode:
            self.fail(
                "Docker prerequisite missing: daemon unavailable: "
                + (version.stderr or version.stdout or "docker version failed").strip()
            )
        self.docker_version = version.stdout.strip()
        for image in ("python:3.13-slim", "aegis-ingress-relay:1"):
            inspected = self._run("image", "inspect", image, check=False)
            if inspected.returncode:
                self.fail(
                    f"Docker prerequisite missing: local image {image!r} is unavailable"
                )
        self.relay_image_id = self._run(
            "image", "inspect", "aegis-ingress-relay:1", "--format", "{{.Id}}",
        ).stdout.strip()
        self.run_id = uuid.uuid4().hex[:12]
        self.node_id = f"it-node-{self.run_id}"
        self.scope = f"it-scope-{self.run_id}"
        self.workload_id = f"web-{self.run_id}"
        self.generation = 1
        self.marker = f"aegis-ingress-it-{self.run_id}"
        self.fixture_tag = f"aegis-it-workload:{self.run_id}"
        self._fixture_image_requested = False
        self._fixture_image_id = None
        self._network_name = None
        self._tracked_container_names: set[str] = set()
        self._temporary = tempfile.TemporaryDirectory(
            prefix=f"aegis-ingress-it-{self.run_id}-"
        )
        self._root = Path(self._temporary.name)
        (self._root / "tmp").mkdir()
        self._context_path = (
            Path(__file__).resolve().parent.parent / "deploy" / "ingress-relay"
        )

    def tearDown(self):
        errors = []
        try:
            self._cleanup_resources(errors)
        except Exception as exc:
            errors.append(f"unexpected cleanup exception: {exc}")
        try:
            self._temporary.cleanup()
        except Exception as exc:
            errors.append(f"temporary directory cleanup failed: {exc}")
        if errors:
            raise AssertionError("Docker integration cleanup failed: " + "; ".join(errors))

    def _run(self, *args, check=True, timeout=180):
        result = subprocess.run(
            [self.docker, *args], capture_output=True, text=True,
            timeout=timeout, check=False,
        )
        if check and result.returncode:
            detail = (result.stderr or result.stdout or "Docker command failed").strip()
            raise AssertionError(f"docker {' '.join(args)} failed: {detail}")
        return result

    @staticmethod
    def _is_not_found(result):
        detail = ((result.stderr or "") + " " + (result.stdout or "")).lower()
        return (
            "no such container" in detail
            or "no such object" in detail
            or "no such network" in detail
            or "no such image" in detail
            or ("network " in detail and "not found" in detail)
        )

    def _inspect_container(self, name):
        result = self._run("container", "inspect", name, check=False)
        if result.returncode:
            if self._is_not_found(result):
                return None
            raise AssertionError(
                f"container inspect for {name} failed: "
                + (result.stderr or result.stdout or "unknown error").strip()
            )
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or len(rows) != 1:
            raise AssertionError(f"unexpected inspect shape for container {name}")
        return rows[0]

    def _inspect_network(self, name):
        result = self._run("network", "inspect", name, check=False)
        if result.returncode:
            if self._is_not_found(result):
                return None
            raise AssertionError(
                f"network inspect for {name} failed: "
                + (result.stderr or result.stdout or "unknown error").strip()
            )
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or len(rows) != 1:
            raise AssertionError(f"unexpected inspect shape for network {name}")
        return rows[0]

    def _inspect_image(self, reference):
        result = self._run("image", "inspect", reference, check=False)
        if result.returncode:
            if self._is_not_found(result):
                return None
            return None
        rows = json.loads(result.stdout)
        if not isinstance(rows, list) or len(rows) != 1:
            raise AssertionError(f"unexpected inspect shape for image {reference}")
        return rows[0]

    @staticmethod
    def _free_ports(count):
        sockets = []
        try:
            for _ in range(count):
                sock = socket.socket()
                sock.bind(("127.0.0.1", 0))
                sockets.append(sock)
            return [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets:
                sock.close()

    def _provider(self, runner=subprocess.run):
        return DockerIngressRelayProvider(
            "docker", context_path=str(self._context_path), runner=runner,
        )

    def _adapter(self, provider, runner=subprocess.run):
        return DockerCLIAdapter(
            executable="docker",
            runner=runner,
            secret_tmp_dir=str(self._root / "tmp"),
            ingress_relay_provider=provider,
        )

    def _build_workload_image(self):
        context = self._root / "workload-image"
        context.mkdir()
        (context / "server.py").write_text(
            "import os\n"
            "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
            "class Handler(BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        body = os.environ.get('AEGIS_TEST_RESPONSE', 'missing').encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'text/plain')\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "    def log_message(self, fmt, *args):\n"
            "        pass\n"
            "ThreadingHTTPServer(('0.0.0.0', 8000), Handler).serve_forever()\n",
            encoding="utf-8",
        )
        (context / "Dockerfile").write_text(
            "FROM python:3.13-slim\n"
            f"LABEL io.aegis.integration-test={self.run_id}\n"
            "COPY server.py /server.py\n"
            'CMD ["python", "-u", "/server.py"]\n',
            encoding="utf-8",
        )
        existing = self._inspect_image(self.fixture_tag)
        if existing is not None:
            self.fail(f"unique fixture image tag already exists: {self.fixture_tag}")
        self._fixture_image_requested = True
        built = self._run(
            "build", "--pull=false", "--tag", self.fixture_tag,
            "--file", str(context / "Dockerfile"), str(context), check=False,
        )
        if built.returncode:
            self.fail(
                "fixture image build failed without pulling: "
                + (built.stderr or built.stdout or "docker build failed").strip()
            )
        image = self._inspect_image(self.fixture_tag)
        if image is None:
            self.fail("fixture image build did not produce the expected tag")
        labels = (image.get("Config") or {}).get("Labels") or {}
        self.assertEqual(labels.get("io.aegis.integration-test"), self.run_id)
        image_id = image.get("Id")
        if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
            self.fail("fixture image has no immutable image ID")
        self._fixture_image_id = image_id
        return image_id

    def _payload(self, image_id, ports):
        return {
            "artifact_id": image_id,
            "runtime": "oci",
            "config": {
                "network_mode": "project",
                "cpu_millis": 250,
                "memory_mb": 128,
                "env": {"AEGIS_TEST_RESPONSE": self.marker},
                "ports": ports,
            },
        }

    def _wait_for_http(self, port, expected, timeout=25.0):
        deadline = time.monotonic() + timeout
        last_error = "no response"
        while time.monotonic() < deadline:
            connection = None
            try:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                connection.request("GET", "/")
                response = connection.getresponse()
                body = response.read().decode("utf-8", "replace")
                if response.status == 200 and body == expected:
                    return
                last_error = f"status={response.status} body={body!r}"
            except OSError as exc:
                last_error = str(exc)
            finally:
                if connection is not None:
                    connection.close()
            time.sleep(0.25)
        self.fail(
            f"timed out waiting for HTTP response on 127.0.0.1:{port}: {last_error}"
        )

    def _cleanup_resources(self, errors):
        for name in sorted(self._tracked_container_names):
            try:
                item = self._inspect_container(name)
                if item is None:
                    continue
                labels = (item.get("Config") or {}).get("Labels") or {}
                if labels.get("io.aegis.node") != self.node_id:
                    errors.append(
                        f"refusing to remove unowned container {name} during cleanup"
                    )
                    continue
                removed = self._run("rm", "-f", name, check=False)
                if removed.returncode and not self._is_not_found(removed):
                    errors.append(
                        f"container {name} removal failed: "
                        + (removed.stderr or removed.stdout or "unknown error").strip()
                    )
            except Exception as exc:
                errors.append(f"container {name} cleanup failed: {exc}")

        if self._network_name:
            try:
                network = self._inspect_network(self._network_name)
                if network is not None:
                    labels = network.get("Labels") or {}
                    if (
                        labels.get("io.aegis.node") != self.node_id
                        or labels.get("io.aegis.scope") != self.scope
                    ):
                        errors.append(
                            f"refusing to remove unowned network {self._network_name}"
                        )
                    else:
                        removed = self._run("network", "rm", self._network_name, check=False)
                        if removed.returncode and not self._is_not_found(removed):
                            errors.append(
                                f"network {self._network_name} removal failed: "
                                + (removed.stderr or removed.stdout or "unknown error").strip()
                            )
            except Exception as exc:
                errors.append(f"network {self._network_name} cleanup failed: {exc}")

        if self._fixture_image_requested:
            try:
                image = self._inspect_image(self.fixture_tag)
                if image is not None:
                    labels = (image.get("Config") or {}).get("Labels") or {}
                    if labels.get("io.aegis.integration-test") != self.run_id:
                        errors.append(
                            f"refusing to remove unowned fixture image {self.fixture_tag}"
                        )
                    else:
                        removed = self._run("image", "rm", self.fixture_tag, check=False)
                        if removed.returncode and not self._is_not_found(removed):
                            errors.append(
                                f"fixture image removal failed: "
                                + (removed.stderr or removed.stdout or "unknown error").strip()
                            )
            except Exception as exc:
                errors.append(f"fixture image cleanup failed: {exc}")

        containers = self._run(
            "container", "ls", "--all", "--quiet",
            "--filter", f"label=io.aegis.node={self.node_id}", check=False,
        )
        if containers.returncode:
            errors.append(
                "could not verify container cleanup: "
                + (containers.stderr or containers.stdout or "unknown error").strip()
            )
        elif containers.stdout.strip():
            errors.append(
                "test containers remain after cleanup: "
                + ", ".join(containers.stdout.split())
            )

        networks = self._run(
            "network", "ls", "--quiet",
            "--filter", f"label=io.aegis.node={self.node_id}", check=False,
        )
        if networks.returncode:
            errors.append(
                "could not verify network cleanup: "
                + (networks.stderr or networks.stdout or "unknown error").strip()
            )
        elif networks.stdout.strip():
            errors.append(
                "test networks remain after cleanup: "
                + ", ".join(networks.stdout.split())
            )

        if self._fixture_image_requested or self._fixture_image_id is not None:
            remaining = self._run("image", "inspect", self.fixture_tag, check=False)
            if remaining.returncode == 0:
                errors.append(f"fixture image remains after cleanup: {self.fixture_tag}")

    def test_multi_port_relay_lifecycle_idempotency_and_stop_cleanup(self):
        image_id = self._build_workload_image()
        host_ports = self._free_ports(2)
        port_one, port_two = host_ports
        ports = [
            {
                "container_port": 8000, "host_port": port_one,
                "host_ip": "127.0.0.1", "protocol": "tcp",
            },
            {
                "container_port": 8000, "host_port": port_two,
                "host_ip": "127.0.0.1", "protocol": "tcp",
            },
        ]
        provider = self._provider()
        adapter = self._adapter(provider)
        self._network_name = adapter._network_name(self.node_id, self.scope)
        workload_name = adapter._name(
            self.node_id, self.workload_id, self.generation, self.scope
        )
        relay_names = [
            provider._name(
                self.node_id, self.scope, self.workload_id, self.generation, mapping
            )
            for mapping in ports
        ]
        self._tracked_container_names.update([workload_name, *relay_names])

        payload = self._payload(image_id, ports)
        adapter.start_scoped(
            self.node_id, self.scope, self.workload_id, self.generation, payload
        )
        self._wait_for_http(port_one, self.marker)
        self._wait_for_http(port_two, self.marker)

        workload = self._inspect_container(workload_name)
        self.assertIsNotNone(workload)
        self.assertTrue((workload.get("State") or {}).get("Running"))
        self.assertIn(
            (workload.get("HostConfig") or {}).get("PortBindings"), ({}, None)
        )
        self.assertEqual(
            set(((workload.get("NetworkSettings") or {}).get("Networks") or {})),
            {self._network_name},
        )

        self.assertEqual(len(set(relay_names)), 2)
        relay_items = {}
        for mapping, name in zip(ports, relay_names):
            item = self._inspect_container(name)
            self.assertIsNotNone(item, f"relay {name} was not created")
            relay_items[name] = item
            self.assertTrue((item.get("State") or {}).get("Running"))
            self.assertEqual(item.get("Image"), self.relay_image_id)
            labels = (item.get("Config") or {}).get("Labels") or {}
            for key, value in provider._expected_labels(
                self.node_id, self.scope, self.workload_id,
                self.generation, mapping,
            ).items():
                self.assertEqual(labels.get(key), value, f"{name} label {key}")
            self.assertEqual(
                (item.get("HostConfig") or {}).get("PortBindings"),
                {
                    "8000/tcp": [{
                        "HostIp": mapping["host_ip"],
                        "HostPort": str(mapping["host_port"]),
                    }],
                },
            )
            host_config = item.get("HostConfig") or {}
            self.assertIs(host_config.get("ReadonlyRootfs"), True)
            self.assertEqual(host_config.get("CapDrop"), ["ALL"])
            self.assertIn(
                "no-new-privileges:true", host_config.get("SecurityOpt") or []
            )
            self.assertEqual(host_config.get("PidsLimit"), 64)
            self.assertEqual(host_config.get("Memory"), 64 * 1024 * 1024)
            self.assertEqual(host_config.get("NanoCpus"), 250_000_000)
            networks = set(
                ((item.get("NetworkSettings") or {}).get("Networks") or {})
            )
            self.assertIn("bridge", networks)
            self.assertIn(self._network_name, networks)

        before_ids = {
            name: item.get("Id") for name, item in relay_items.items()
        }
        before_started = {
            name: (item.get("State") or {}).get("StartedAt")
            for name, item in relay_items.items()
        }
        before_workload_id = workload.get("Id")
        adapter.start_scoped(
            self.node_id, self.scope, self.workload_id, self.generation, payload
        )
        for name in relay_names:
            item = self._inspect_container(name)
            self.assertIsNotNone(item)
            self.assertEqual(item.get("Id"), before_ids[name])
            self.assertTrue((item.get("State") or {}).get("Running"))
            self.assertEqual((item.get("State") or {}).get("StartedAt"), before_started[name])
        self.assertEqual(
            (self._inspect_container(workload_name) or {}).get("Id"),
            before_workload_id,
        )

        adapter.stop_scoped(
            self.node_id, self.scope, self.workload_id, self.generation
        )
        for name in relay_names:
            self.assertIsNone(self._inspect_container(name))
        stopped = self._inspect_container(workload_name)
        self.assertIsNotNone(stopped)
        self.assertFalse((stopped.get("State") or {}).get("Running"))

    def test_legacy_named_relay_is_adopted_in_place_and_stopped(self):
        image_id = self._build_workload_image()
        (host_port,) = self._free_ports(1)
        mapping = {
            "container_port": 8000, "host_port": host_port,
            "host_ip": "127.0.0.1", "protocol": "tcp",
        }
        provider = self._provider()
        adapter = self._adapter(provider)
        self._network_name = adapter._network_name(self.node_id, self.scope)
        workload_name = adapter._name(
            self.node_id, self.workload_id, self.generation, self.scope
        )
        legacy_name = provider._legacy_name(
            self.node_id, self.scope, self.workload_id,
            self.generation, mapping["container_port"],
        )
        new_name = provider._name(
            self.node_id, self.scope, self.workload_id, self.generation, mapping
        )
        self._tracked_container_names.update([workload_name, legacy_name, new_name])

        adapter.start_scoped(
            self.node_id, self.scope, self.workload_id, self.generation,
            self._payload(image_id, []),
        )
        relay_image_id = provider.ensure_image()
        expected = provider._expected_labels(
            self.node_id, self.scope, self.workload_id,
            self.generation, mapping,
        )
        args = [
            "create", "--name", legacy_name, "--pull=never", "--network", "bridge",
            "--publish",
            f"{mapping['host_ip']}:{mapping['host_port']}:{mapping['container_port']}/tcp",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--pids-limit=64", "--memory=64m", "--cpus=0.250",
            "--restart=unless-stopped",
        ]
        for key, value in expected.items():
            args.extend(["--label", f"{key}={value}"])
        args.extend([
            relay_image_id,
            "--target-host", self.workload_id,
            "--target-port", str(mapping["container_port"]),
            "--listen-port", str(mapping["container_port"]),
        ])
        created = self._run(*args, check=False)
        if created.returncode:
            self.fail(
                "legacy relay creation failed: "
                + (created.stderr or created.stdout or "docker create failed").strip()
            )
        connected = self._run(
            "network", "connect", self._network_name, legacy_name, check=False
        )
        if connected.returncode:
            self.fail(
                "legacy relay network connection failed: "
                + (connected.stderr or connected.stdout or "unknown error").strip()
            )
        started = self._run("start", legacy_name, check=False)
        if started.returncode:
            self.fail(
                "legacy relay start failed: "
                + (started.stderr or started.stdout or "unknown error").strip()
            )
        before = self._inspect_container(legacy_name)
        self.assertIsNotNone(before)
        before_id = before.get("Id")
        self.assertTrue((before.get("State") or {}).get("Running"))
        self._wait_for_http(host_port, self.marker)

        provider.ensure_workload_relays(
            self.node_id, self.scope, self.workload_id,
            self.generation, self._network_name, [mapping],
        )
        after = self._inspect_container(legacy_name)
        self.assertIsNotNone(after)
        self.assertEqual(after.get("Id"), before_id)
        self.assertTrue((after.get("State") or {}).get("Running"))
        self.assertIsNone(self._inspect_container(new_name))
        self._wait_for_http(host_port, self.marker)

        provider.ensure_workload_relays(
            self.node_id, self.scope, self.workload_id,
            self.generation, self._network_name, [mapping],
        )
        adopted_again = self._inspect_container(legacy_name)
        self.assertIsNotNone(adopted_again)
        self.assertEqual(adopted_again.get("Id"), before_id)
        self.assertIsNone(self._inspect_container(new_name))

        adapter.stop_scoped(
            self.node_id, self.scope, self.workload_id, self.generation
        )
        self.assertIsNone(self._inspect_container(legacy_name))
        self.assertIsNone(self._inspect_container(new_name))
        stopped = self._inspect_container(workload_name)
        self.assertIsNotNone(stopped)
        self.assertFalse((stopped.get("State") or {}).get("Running"))

    def test_udp_mapping_is_rejected_before_docker_side_effects(self):
        (host_port,) = self._free_ports(1)
        calls = []

        def recording_runner(command, **kwargs):
            calls.append(list(command))
            return subprocess.run(command, **kwargs)

        provider = self._provider(runner=recording_runner)
        adapter = self._adapter(provider, runner=recording_runner)
        self._network_name = adapter._network_name(self.node_id, self.scope)
        workload_name = adapter._name(
            self.node_id, self.workload_id, self.generation, self.scope
        )
        udp_mapping = {
            "container_port": 8000, "host_port": host_port,
            "host_ip": "127.0.0.1", "protocol": "udp",
        }
        relay_name = provider._name(
            self.node_id, self.scope, self.workload_id,
            self.generation, udp_mapping,
        )
        self._tracked_container_names.update([workload_name, relay_name])

        payload = self._payload("sha256:" + "a" * 64, [udp_mapping])
        with self.assertRaisesRegex(RuntimeExecutionError, "TCP port mappings only"):
            adapter.start_scoped(
                self.node_id, self.scope, self.workload_id,
                self.generation, payload,
            )
        self.assertEqual(calls, [])
        self.assertIsNone(self._inspect_container(workload_name))
        self.assertIsNone(self._inspect_container(relay_name))
        self.assertIsNone(self._inspect_network(self._network_name))
        containers = self._run(
            "container", "ls", "--all", "--quiet",
            "--filter", f"label=io.aegis.node={self.node_id}",
        )
        self.assertEqual(containers.stdout.strip(), "")
        networks = self._run(
            "network", "ls", "--quiet",
            "--filter", f"label=io.aegis.node={self.node_id}",
        )
        self.assertEqual(networks.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
