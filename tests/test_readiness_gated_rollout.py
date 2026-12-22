import json
import subprocess
import unittest

from control_plane.node_agent import DockerCLIAdapter, RuntimeExecutionError


class FakeClock:
    def __init__(self):
        self.value = 0.0

    def monotonic(self):
        return self.value

    def sleep(self, seconds):
        self.value += seconds


class FakeDocker:
    def __init__(self, health_sequences=None, *, omit_healthcheck=False):
        self.containers = {}
        self.calls = []
        self.health_sequences = {
            name: list(values) for name, values in (health_sequences or {}).items()
        }
        self.omit_healthcheck = omit_healthcheck

    def __call__(self, command, **kwargs):
        self.calls.append(list(command))
        args = command[1:]
        if args[:2] == ["container", "inspect"]:
            names = args[2:]
            items = []
            for name in names:
                if name not in self.containers:
                    return subprocess.CompletedProcess(
                        command, 1, stdout="", stderr="no such object"
                    )
                item = json.loads(json.dumps(self.containers[name]))
                sequence = self.health_sequences.get(name, [])
                if sequence and item["State"].get("Running"):
                    status = sequence.pop(0) if len(sequence) > 1 else sequence[0]
                    item["State"].setdefault("Health", {})["Status"] = status
                    self.containers[name]["State"].setdefault("Health", {})["Status"] = status
                items.append(item)
            return subprocess.CompletedProcess(
                command, 0, stdout=json.dumps(items), stderr=""
            )
        if args[:2] == ["container", "ls"]:
            return subprocess.CompletedProcess(
                command, 0, stdout="\n".join(self.containers), stderr=""
            )
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, stdout="[]", stderr="")
        if args and args[0] == "create":
            name = args[args.index("--name") + 1]
            labels = {}
            index = 0
            while index < len(args):
                if args[index] == "--label":
                    key, value = args[index + 1].split("=", 1)
                    labels[key] = value
                    index += 2
                else:
                    index += 1
            healthcheck = (
                None if self.omit_healthcheck or "io.aegis.readiness_probe" not in labels
                else {"Test": ["CMD", "true"]}
            )
            self.containers[name] = {
                "Config": {
                    "Labels": labels,
                    "Image": args[-1],
                    "Healthcheck": healthcheck,
                    "Env": [],
                },
                "HostConfig": {
                    "NetworkMode": "none",
                    "StorageOpt": {},
                    "NanoCpus": 1_000_000_000,
                    "Memory": 536_870_912,
                    "RestartPolicy": {"Name": "no"},
                    "PortBindings": {},
                },
                "State": {
                    "Running": False,
                    "Status": "created",
                    "ExitCode": 0,
                    "StartedAt": "",
                    "FinishedAt": "",
                    **({"Health": {"Status": "starting"}} if healthcheck else {}),
                },
                "Mounts": [],
            }
            return subprocess.CompletedProcess(command, 0, stdout="created", stderr="")
        if args and args[0] == "start":
            item = self.containers[args[1]]
            item["State"]["Running"] = True
            item["State"]["Status"] = "running"
            return subprocess.CompletedProcess(command, 0, stdout="started", stderr="")
        if args and args[0] == "stop":
            name = args[-1]
            item = self.containers[name]
            item["State"]["Running"] = False
            item["State"]["Status"] = "exited"
            return subprocess.CompletedProcess(command, 0, stdout="stopped", stderr="")
        if args and args[0] == "rm":
            self.containers.pop(args[-1], None)
            return subprocess.CompletedProcess(command, 0, stdout="removed", stderr="")
        raise AssertionError(f"unexpected Docker command: {args!r}")


class ReadinessGatedGenerationPromotionTests(unittest.TestCase):
    def setUp(self):
        self.node_id = "node-a"
        self.scope = "project-a"
        self.workload_id = "web"
        self.old_name = DockerCLIAdapter._name(
            self.node_id, self.workload_id, 1, self.scope
        )
        self.new_name = DockerCLIAdapter._name(
            self.node_id, self.workload_id, 2, self.scope
        )
        self.clock = FakeClock()
        self.docker = FakeDocker()
        self.adapter = DockerCLIAdapter(
            executable="/usr/bin/docker",
            runner=self.docker,
            readiness_timeout_seconds=5,
            readiness_poll_interval_seconds=1,
            monotonic=self.clock.monotonic,
            sleeper=self.clock.sleep,
        )
        self.adapter.start_scoped(
            self.node_id, self.scope, self.workload_id, 1,
            {"artifact_id": "sha256:" + "a" * 64, "config": {}},
        )

    def start_candidate(self, *, readiness="oci_healthcheck"):
        payload = {
            "artifact_id": "sha256:" + "b" * 64,
            "config": {},
        }
        if readiness is not None:
            payload["readiness_probe"] = readiness
        return self.adapter.start_scoped(
            self.node_id, self.scope, self.workload_id, 2, payload
        )

    def test_old_generation_is_retired_only_after_candidate_becomes_healthy(self):
        self.docker.health_sequences[self.new_name] = ["starting", "healthy"]
        self.start_candidate()
        self.assertNotIn(self.old_name, self.docker.containers)
        self.assertIn(self.new_name, self.docker.containers)
        self.assertTrue(self.docker.containers[self.new_name]["State"]["Running"])
        self.assertGreaterEqual(self.clock.value, 1.0)

    def test_unhealthy_candidate_is_removed_and_last_known_good_kept_running(self):
        self.docker.health_sequences[self.new_name] = ["unhealthy"]
        with self.assertRaisesRegex(RuntimeExecutionError, "failed its OCI healthcheck"):
            self.start_candidate()
        self.assertIn(self.old_name, self.docker.containers)
        self.assertTrue(self.docker.containers[self.old_name]["State"]["Running"])
        self.assertNotIn(self.new_name, self.docker.containers)

    def test_candidate_readiness_timeout_preserves_previous_generation(self):
        self.docker.health_sequences[self.new_name] = ["starting"]
        with self.assertRaisesRegex(RuntimeExecutionError, "did not become healthy"):
            self.start_candidate()
        self.assertEqual(self.clock.value, 5.0)
        self.assertIn(self.old_name, self.docker.containers)
        self.assertTrue(self.docker.containers[self.old_name]["State"]["Running"])
        self.assertNotIn(self.new_name, self.docker.containers)

    def test_missing_image_healthcheck_fails_closed_and_preserves_previous_generation(self):
        self.docker.omit_healthcheck = True
        with self.assertRaisesRegex(RuntimeExecutionError, "requires an image healthcheck"):
            self.start_candidate()
        self.assertIn(self.old_name, self.docker.containers)
        self.assertTrue(self.docker.containers[self.old_name]["State"]["Running"])
        self.assertNotIn(self.new_name, self.docker.containers)

    def test_without_declared_readiness_probe_old_generation_is_not_retired(self):
        self.start_candidate(readiness=None)
        self.assertIn(self.old_name, self.docker.containers)
        self.assertIn(self.new_name, self.docker.containers)

    def test_readiness_timeouts_must_be_finite_and_positive(self):
        for value in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                DockerCLIAdapter(
                    executable="/usr/bin/docker",
                    runner=self.docker,
                    readiness_timeout_seconds=value,
                )


if __name__ == "__main__":
    unittest.main()
