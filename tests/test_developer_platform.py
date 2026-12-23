import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from control_plane.developer_platform import (
    DeveloperPlatformError, DeveloperPlatformStore,
)
from control_plane.http_api import AegisHTTPAPI
from control_plane.state_store import SQLiteStateRepository


TOKEN = "developer-platform-test-" + "x" * 40


class FakeDeploymentService:
    def __init__(self):
        self.requests = []

    def deploy(self, request):
        self.requests.append(request)
        return {"status": "DISPATCHED", "workload_id": request.workload_id}


class TestDeveloperPlatformStore(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "developer.sqlite")
        self.store = DeveloperPlatformStore(self.path)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_project_environment_and_service_survive_restart(self):
        self.store.create_project("sample", "Sample application", "demo")
        self.store.create_environment("sample", "staging", "Staging")
        definition = {
            "context_path": "/srv/build/sample",
            "workload_id": "web",
            "node_id": "node-a",
            "generation": 1,
            "config": {"cpu_millis": 500, "memory_mb": 256,
                       "secret_refs": {"DATABASE_URL": {"secret_id": "db-url", "version": 1}}},
        }
        first = self.store.put_service("sample", "staging", "web", definition)
        self.assertEqual(first.revision, 1)
        self.store.close()
        self.store = DeveloperPlatformStore(self.path)
        loaded = self.store.get_service("sample", "staging", "web")
        self.assertEqual(loaded.definition, dict(definition, dockerfile="Dockerfile"))
        self.assertEqual(loaded.revision, 1)
        updated = dict(definition, generation=2)
        self.assertEqual(self.store.put_service("sample", "staging", "web", updated).revision, 2)

    def test_duplicate_project_and_missing_parent_are_rejected(self):
        self.store.create_project("sample", "Sample")
        with self.assertRaises(DeveloperPlatformError):
            self.store.create_project("sample", "Duplicate")
        with self.assertRaises(KeyError):
            self.store.create_environment("missing", "dev", "Development")

    def test_service_definition_rejects_plaintext_environment_values(self):
        self.store.create_project("sample", "Sample")
        self.store.create_environment("sample", "dev", "Development")
        with self.assertRaisesRegex(ValueError, "plaintext environment"):
            self.store.put_service("sample", "dev", "web", {
                "context_path": "/srv/app", "workload_id": "web",
                "node_id": "node-a", "generation": 1,
                "config": {"env": {"PASSWORD": "never-store-this"}},
            })

    def test_service_definition_rejects_parent_path_and_unknown_fields(self):
        base = {
            "context_path": "/srv/app", "workload_id": "web",
            "node_id": "node-a", "generation": 1, "config": {},
        }
        with self.assertRaisesRegex(ValueError, "relative path"):
            self.store.put_service("sample", "dev", "web", dict(base, dockerfile="../Dockerfile"))
        with self.assertRaisesRegex(ValueError, "unsupported fields"):
            self.store.put_service("sample", "dev", "web", dict(base, command="rm -rf /"))


class TestDeveloperPlatformAPI(unittest.TestCase):
    def setUp(self):
        self.repository = SQLiteStateRepository()
        self.store = DeveloperPlatformStore()
        self.deployment = FakeDeploymentService()
        self.api = AegisHTTPAPI(
            repository=self.repository,
            deployment_service=self.deployment,
            developer_platform_store=self.store,
            bearer_token=TOKEN,
            port=0,
        )
        self.thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://%s:%s" % self.api.address

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        self.thread.join(timeout=2)
        self.store.close()
        self.repository.close()

    def request(self, path, *, method="GET", body=None, token=TOKEN):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_authenticated_project_environment_service_and_deploy_flow(self):
        status, body = self.request("/v1/projects", method="POST", body={
            "project_id": "sample", "name": "Sample application",
        })
        self.assertEqual(status, 201)
        self.assertEqual(body["project"]["project_id"], "sample")

        status, body = self.request("/v1/projects/sample/environments", method="POST", body={
            "environment_id": "staging", "name": "Staging",
        })
        self.assertEqual(status, 201)
        self.assertEqual(body["environment"]["environment_id"], "staging")

        definition = {
            "context_path": "/srv/build/sample", "workload_id": "web",
            "node_id": "node-a", "generation": 1,
            "config": {"cpu_millis": 500, "memory_mb": 256},
        }
        status, body = self.request(
            "/v1/projects/sample/environments/staging/services/web",
            method="PUT", body=definition,
        )
        self.assertEqual(status, 201)
        self.assertEqual(body["service"]["revision"], 1)

        status, body = self.request(
            "/v1/projects/sample/environments/staging/services/web/deploy",
            method="POST", body={},
        )
        self.assertEqual(status, 202)
        self.assertEqual(body["deployment"]["status"], "DISPATCHED")
        request = self.deployment.requests[0]
        self.assertEqual(request.build.scope, "sample--staging")
        self.assertEqual(request.workload_id, "web")

    def test_project_catalogue_requires_authentication(self):
        status, body = self.request("/v1/projects", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_unknown_project_returns_not_found(self):
        status, body = self.request("/v1/projects/missing")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "project not found")

    def test_service_endpoint_rejects_plaintext_environment_values(self):
        self.store.create_project("sample", "Sample")
        self.store.create_environment("sample", "dev", "Development")
        status, body = self.request(
            "/v1/projects/sample/environments/dev/services/web",
            method="PUT",
            body={
                "context_path": "/srv/app", "workload_id": "web",
                "node_id": "node-a", "generation": 1,
                "config": {"env": {"PASSWORD": "do-not-persist"}},
            },
        )
        self.assertEqual(status, 400)
        self.assertNotIn("do-not-persist", json.dumps(body))


if __name__ == "__main__":
    unittest.main()
