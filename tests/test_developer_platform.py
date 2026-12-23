import json
import hashlib
from contextlib import contextmanager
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
from control_plane.artifact_registry import LocalArtifactRegistry
from control_plane.state_store import SQLiteStateRepository


TOKEN = "developer-platform-test-" + "x" * 40


class FakeDeploymentService:
    def __init__(self):
        self.requests = []

    def deploy(self, request):
        self.requests.append(request)
        return {"status": "DISPATCHED", "workload_id": request.workload_id}


class FakeGitSourceProvider:
    @contextmanager
    def prepare(self, repository, revision):
        self.repository = repository
        self.revision = revision
        yield "/tmp/aegis-pinned-source"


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

    def test_collection_reads_reject_missing_parent_resources(self):
        with self.assertRaises(KeyError):
            self.store.list_environments("missing")
        with self.assertRaises(KeyError):
            self.store.list_services("missing", "dev")

    def test_service_definition_rejects_plaintext_environment_values(self):
        self.store.create_project("sample", "Sample")
        self.store.create_environment("sample", "dev", "Development")
        with self.assertRaisesRegex(ValueError, "plaintext environment"):
            self.store.put_service("sample", "dev", "web", {
                "context_path": "/srv/app", "workload_id": "web",
                "node_id": "node-a", "generation": 1,
                "config": {"env": {"PASSWORD": "never-store-this"}},
            })

    def test_source_definition_requires_pinned_full_git_revision(self):
        base = {
            "context_path": "/srv/app", "workload_id": "web",
            "node_id": "node-a", "generation": 1, "config": {},
        }
        with self.assertRaisesRegex(ValueError, "full Git commit SHA"):
            self.store.put_service("sample", "dev", "web", dict(base, source={
                "type": "git", "repository": "/srv/repo", "revision": "main",
            }))
        with self.assertRaisesRegex(ValueError, "exactly type"):
            self.store.put_service("sample", "dev", "web", dict(base, source={
                "type": "git", "repository": "/srv/repo", "revision": "a" * 40,
                "token": "should-not-be-accepted",
            }))

    def test_environment_promotion_copies_definition_with_new_generation(self):
        self.store.create_project("sample", "Sample")
        self.store.create_environment("sample", "staging", "Staging")
        self.store.create_environment("sample", "production", "Production")
        definition = {
            "context_path": "/srv/app", "workload_id": "web",
            "node_id": "node-a", "generation": 3, "config": {"memory_mb": 512},
        }
        self.store.put_service("sample", "staging", "web", definition)
        promoted = self.store.promote_service("sample", "staging", "production", "web")
        self.assertEqual(promoted.definition["generation"], 3)
        self.assertEqual(promoted.revision, 1)
        self.store.put_service("sample", "production", "web", dict(definition, generation=4))
        promoted_again = self.store.promote_service("sample", "staging", "production", "web")
        self.assertEqual(promoted_again.definition["generation"], 5)
        self.assertEqual(promoted_again.revision, 3)

    def test_deployment_history_rejects_mismatched_provenance_digest(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.store.record_deployment(
                project_id="sample", environment_id="dev", service_id="web",
                service_revision=1, build_id="build-1", status="FAILED",
                generation=1, target_node_id="node-a",
                manifest={"schema_version": 1}, manifest_sha256="0" * 64,
            )

    def test_deployment_history_is_append_only_and_scoped(self):
        self.store.create_project("sample", "Sample")
        self.store.create_environment("sample", "staging", "Staging")
        self.store.record_deployment(
            project_id="sample", environment_id="staging", service_id="web",
            service_revision=1, build_id="build-1", status="DISPATCHED",
            generation=1, target_node_id="node-a", artifact_id="sha256:" + "a" * 64,
        )
        records = self.store.list_deployments("sample", "staging", "web")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["build_id"], "build-1")
        self.assertEqual(records[0]["status"], "DISPATCHED")
        self.assertEqual(self.store.list_deployments("sample", "staging", "other"), ())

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
        status, history = self.request(
            "/v1/projects/sample/environments/staging/services/web/deployments"
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(history["deployments"]), 1)
        self.assertEqual(history["deployments"][0]["service_revision"], 1)

    def test_git_source_service_deploy_uses_pinned_checkout_context(self):
        self.api.developer_source_provider = FakeGitSourceProvider()
        self.store.create_project("gitapp", "Git application")
        self.store.create_environment("gitapp", "dev", "Development")
        revision = "b" * 40
        self.store.put_service("gitapp", "dev", "web", {
            "context_path": "/unused/fallback",
            "source": {"type": "git", "repository": "/srv/repos/gitapp", "revision": revision},
            "workload_id": "web", "node_id": "node-a", "generation": 1, "config": {},
        })
        status, body = self.request(
            "/v1/projects/gitapp/environments/dev/services/web/deploy",
            method="POST", body={},
        )
        self.assertEqual(status, 202)
        self.assertEqual(self.deployment.requests[-1].build.context_path, "/tmp/aegis-pinned-source")
        history = self.store.list_deployments("gitapp", "dev", "web")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["status"], "UNKNOWN")
        self.assertEqual(history[0]["source_revision"], revision)
        self.assertEqual(len(history[0]["manifest_sha256"]), 64)
        manifest = json.loads(history[0]["manifest_json"])
        self.assertEqual(manifest["source"]["revision"], revision)
        self.assertEqual(manifest["builder_policy"]["network"], "none")
        request = Request(
            self.base + "/v1/projects/gitapp/environments/dev/services/web/events?after_id=0&timeout=1",
            headers={"Authorization": "Bearer " + TOKEN},
        )
        with urlopen(request, timeout=3) as response:
            stream = response.read().decode("utf-8")
        self.assertIn("event: deployment", stream)
        self.assertIn('"build_id"', stream)

    def test_progressive_rollout_endpoint_delegates_to_existing_rollout_engine(self):
        self.store.create_project("rollapp", "Rollout application")
        self.store.create_environment("rollapp", "staging", "Staging")
        self.store.put_service("rollapp", "staging", "web", {
            "context_path": "/srv/app", "workload_id": "web", "node_id": "node-a",
            "generation": 2, "config": {}, "readiness_probe": "oci_healthcheck",
        })
        calls = []
        self.api.rollout_submitter = lambda request, target: (
            calls.append((request, target)) or {"phase": "WAITING_READINESS"}
        )
        status, body = self.request(
            "/v1/projects/rollapp/environments/staging/services/web/rollout",
            method="POST", body={"target_node_id":"node-b"},
        )
        self.assertEqual(status, 202)
        self.assertEqual(body["rollout"]["phase"], "WAITING_READINESS")
        self.assertEqual(calls[0][0].node_id, "auto")
        self.assertEqual(calls[0][1], "node-b")
        history = self.store.list_deployments("rollapp", "staging", "web")
        self.assertEqual(history[0]["status"], "ROLLOUT_UNKNOWN")

    def test_dashboard_is_static_and_openapi_is_authenticated(self):
        with urlopen(self.base + "/dashboard", timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"AEGIS / Developer Console", response.read())
        status, body = self.request("/openapi.json", token=None)
        self.assertEqual(status, 401)
        status, body = self.request("/openapi.json")
        self.assertEqual(status, 200)
        self.assertEqual(body["openapi"], "3.1.0")

    def test_artifact_registry_metadata_is_exposed_without_archive_paths(self):
        folder = tempfile.TemporaryDirectory()
        registry = LocalArtifactRegistry(folder.name)
        artifact_id = "sha256:" + "c" * 64
        def exporter(identifier, destination):
            payload = b"artifact archive"
            Path(destination).write_bytes(payload)
            return {
                "artifact_id": identifier, "archive_path": destination,
                "archive_sha256": hashlib.sha256(payload).hexdigest(),
                "size_bytes": len(payload),
            }
        try:
            registry.publish(artifact_id, exporter, metadata={"build_id":"build-x"})
            self.api.artifact_registry = registry
            status, body = self.request("/v1/artifacts")
            self.assertEqual(status, 200)
            self.assertEqual(body["artifacts"][0]["artifact_id"], artifact_id)
            self.assertNotIn("archive_name", body["artifacts"][0])
            status, detail = self.request("/v1/artifacts/" + artifact_id.replace(":", "%3A"))
            self.assertEqual(status, 200)
            self.assertEqual(detail["artifact"]["archive_sha256"], hashlib.sha256(b"artifact archive").hexdigest())
        finally:
            registry.close()
            folder.cleanup()

    def test_project_catalogue_requires_authentication(self):
        status, body = self.request("/v1/projects", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_missing_parent_collection_routes_return_not_found(self):
        status, body = self.request("/v1/projects/missing/environments")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "project not found")
        status, body = self.request("/v1/projects/missing/environments/dev/services")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "environment not found")

    def test_unknown_project_returns_not_found(self):
        status, body = self.request("/v1/projects/missing")
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "project not found")

    def test_promotion_and_deployment_history_api(self):
        self.request("/v1/projects", method="POST", body={"project_id":"sample","name":"Sample"})
        self.request("/v1/projects/sample/environments", method="POST", body={"environment_id":"staging","name":"Staging"})
        self.request("/v1/projects/sample/environments", method="POST", body={"environment_id":"production","name":"Production"})
        definition = {
            "context_path": "/srv/app", "workload_id": "web",
            "node_id": "node-a", "generation": 1, "config": {},
        }
        status, _ = self.request(
            "/v1/projects/sample/environments/staging/services/web",
            method="PUT", body=definition,
        )
        self.assertEqual(status, 201)
        status, promoted = self.request(
            "/v1/projects/sample/environments/staging/services/web/promote",
            method="POST", body={"target_environment_id":"production"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(promoted["service"]["definition"]["generation"], 1)
        status, deployments = self.request(
            "/v1/projects/sample/environments/staging/services/web/deployments"
        )
        self.assertEqual(status, 200)
        self.assertEqual(deployments["deployments"], [])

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
