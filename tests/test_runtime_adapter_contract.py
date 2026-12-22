import json
import subprocess
import unittest

from control_plane.node_agent import DockerCLIAdapter, WorkloadRuntime


IMAGE_ID = "sha256:" + "e" * 64


class DockerEngineContractRunner:
    def __init__(self):
        self.container = None
        self.calls = []

    def __call__(self, command, **kwargs):
        self.calls.append(command)
        args = command[1:]
        if args[:2] == ["container", "inspect"]:
            if self.container is None:
                return subprocess.CompletedProcess(command, 1, "", "No such container")
            return subprocess.CompletedProcess(
                command, 0, json.dumps([self.container]), ""
            )
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, IMAGE_ID + "\\n", "")
        if args and args[0] == "create":
            labels = {}
            for index, item in enumerate(args[:-1]):
                if item == "--label":
                    key, value = args[index + 1].split("=", 1)
                    labels[key] = value
            name = args[args.index("--name") + 1]
            self.container = {
                "Name": name,
                "Config": {"Labels": labels, "Image": IMAGE_ID, "Healthcheck": None},
                "HostConfig": {"NetworkMode": "none", "StorageOpt": {}},
                "State": {"Running": False, "Status": "created"},
                "Mounts": [],
            }
            return subprocess.CompletedProcess(command, 0, name + "\\n", "")
        if args and args[0] in {"start", "restart"}:
            self.container["State"] = {"Running": True, "Status": "running"}
            return subprocess.CompletedProcess(command, 0, "", "")
        if args and args[0] == "stop":
            self.container["State"] = {"Running": False, "Status": "exited"}
            return subprocess.CompletedProcess(command, 0, "", "")
        if args and args[0] == "rm":
            self.container = None
            return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(command)


class TestWorkloadRuntimeAdapterContract(unittest.TestCase):
    def test_docker_adapter_satisfies_lifecycle_protocol(self):
        runner = DockerEngineContractRunner()
        adapter = DockerCLIAdapter(
            executable="/usr/bin/docker",
            runner=runner,
        )
        for method in ("start", "stop", "restart", "inspect"):
            self.assertTrue(callable(getattr(adapter, method, None)), method)
        self.assertTrue(callable(getattr(WorkloadRuntime, "start", None)))

        payload = {
            "artifact_id": IMAGE_ID,
            "resource_contract_version": "1.0",
            "config": {"cpu_millis": 500, "memory_mb": 256},
        }
        adapter.start("node-a", "web", 1, payload)
        observation = adapter.inspect("node-a", "web", 1)
        self.assertTrue(observation["exists"])
        self.assertTrue(observation["running"])

        adapter.restart("node-a", "web", 1)
        self.assertTrue(adapter.inspect("node-a", "web", 1)["running"])
        adapter.stop("node-a", "web", 1)
        stopped = adapter.inspect("node-a", "web", 1)
        self.assertTrue(stopped["exists"])
        self.assertFalse(stopped["running"])

        create = next(call for call in runner.calls if call[1] == "create")
        self.assertIn("--read-only", create)
        self.assertIn("--cap-drop=ALL", create)
        self.assertIn("--security-opt=no-new-privileges:true", create)
        self.assertIn("--network=none", create)
        self.assertNotIn("sh", create)


if __name__ == "__main__":
    unittest.main()
