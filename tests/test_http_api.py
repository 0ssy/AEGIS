import json
import time
import http.client
from http.cookies import SimpleCookie
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from types import SimpleNamespace

from cryptography.fernet import Fernet
from control_plane.secrets import SQLiteSecretStore

from control_plane.builds import BuildRecord, BuildStatus
from control_plane.contracts import Ownership, ResourceRef
from control_plane.deployment import DeploymentResult, DeploymentStatus
from control_plane.http_api import AegisHTTPAPI
from control_plane.provider_lifecycle import ProviderOperationStore
from control_plane.oidc_browser import SQLiteOIDCBrowserStore
from control_plane.ingress import IngressController, IngressRouteStore
from control_plane.rollouts import RolloutStore, RolloutPhase
from control_plane.volume_replication import VolumeReplicationStore
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)
TOKEN = "test-token-" + "x" * 40


class FakeDeploymentService:
    def __init__(self):
        self.requests = []
        self.result = DeploymentResult(
            build=BuildRecord(
                build_id="build-1",scope="project-a",context_path="/tmp/app",
                dockerfile="Dockerfile",status=BuildStatus.SUCCEEDED,
                artifact_id="sha256:"+"a"*64,error=None,
                created_at=NOW.isoformat(),started_at=NOW.isoformat(),
                completed_at=NOW.isoformat(),fingerprint="fingerprint",
                attempts=1,lease_owner=None,lease_expires_at=None,
            ),
            status=DeploymentStatus.DISPATCHED,
            desired_revision=2,decision=None,deliveries=(),reason=None,
        )
    def deploy(self, request):
        self.requests.append(request)
        return self.result


class FakeIngressProvider:
    def __init__(self):
        self.applied = []

    def apply(self, routes):
        self.applied.append(tuple(routes))


class TestAegisHTTPAPI(unittest.TestCase):
    def setUp(self):
        self.repository = SQLiteStateRepository()
        resource = ResourceRef(
            "web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}
        )
        self.repository.replace_desired(DesiredState(
            resources=(ResourceState(resource,{
                "generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64,
                "config":{"env":{"DATABASE_PASSWORD":"do-not-leak"}}
            }),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
        self.deployment = FakeDeploymentService()
        self.secret_store = SQLiteSecretStore(":memory:",Fernet.generate_key())
        self.rollout_store = RolloutStore()
        self.volume_replication_store = VolumeReplicationStore()
        self.api = AegisHTTPAPI(
            repository=self.repository,deployment_service=self.deployment,
            secret_store=self.secret_store,rollout_store=self.rollout_store,
            volume_replication_store=self.volume_replication_store,
            bearer_token=TOKEN,port=0,
        )
        self.thread = threading.Thread(target=self.api.serve_forever,daemon=True)
        self.thread.start()
        self.base = "http://%s:%s" % self.api.address

    def tearDown(self):
        self.api.shutdown()
        self.api.server_close()
        self.thread.join(timeout=2)
        self.secret_store.close()
        self.volume_replication_store.close()
        self.rollout_store.close()
        self.repository.close()

    def request(self,path,*,method="GET",body=None,token=TOKEN,idempotency_key=None):
        headers={}
        if token is not None:
            headers["Authorization"]="Bearer "+token
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        data=None
        if body is not None:
            data=json.dumps(body).encode()
            headers["Content-Type"]="application/json"
        req=Request(self.base+path,data=data,headers=headers,method=method)
        try:
            with urlopen(req,timeout=3) as response:
                return response.status,json.loads(response.read())
        except HTTPError as exc:
            return exc.code,json.loads(exc.read())

    def test_oidc_browser_routes_issue_csrf_bound_revocable_session(self):
        class FakeFlow:
            def __init__(self, store):
                self.transaction_store = store
                self.redirect_uri = "https://aegis.example.test/auth/oidc/callback"
                self.state_ttl_seconds = 300
                self.state = "s" * 48
            def begin(self):
                return {"state": self.state, "authorization_url": "https://idp.example.test/authorize?state=" + self.state}
            def complete(self, *, code, state, browser_state):
                if code != "test-code" or state != self.state or browser_state != self.state:
                    from control_plane.oidc_browser import OIDCAuthorizationError
                    raise OIDCAuthorizationError("invalid test callback")
                return {"principal_id":"oidc:principal-a","claims":{"exp":time.time()+3600}}

        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteOIDCBrowserStore(str(Path(directory) / "browser.sqlite"))
            flow = FakeFlow(store)
            api = AegisHTTPAPI(
                repository=self.repository, deployment_service=self.deployment,
                bearer_token=TOKEN, port=0, oidc_browser_flow=flow,
                oidc_browser_store=store, oidc_public_origin="https://aegis.example.test",
            )
            thread = threading.Thread(target=api.serve_forever, daemon=True)
            thread.start()
            connection = http.client.HTTPConnection(*api.address, timeout=3)
            try:
                connection.request("GET", "/auth/oidc/start")
                response = connection.getresponse()
                self.assertEqual(response.status, 303)
                self.assertEqual(response.getheader("Location").split("?",1)[0], "https://idp.example.test/authorize")
                cookies = SimpleCookie()
                for value in response.headers.get_all("Set-Cookie") or []:
                    cookies.load(value)
                state = cookies["aegis_oidc_state"].value
                self.assertTrue(cookies["aegis_oidc_state"]["httponly"])
                response.read()

                connection.request("GET", "/auth/oidc/callback?code=test-code&state=" + state,
                                   headers={"Cookie":"aegis_oidc_state=" + state})
                response = connection.getresponse()
                self.assertEqual(response.status, 303)
                self.assertEqual(response.getheader("Location"), "https://aegis.example.test/dashboard")
                session_cookies = SimpleCookie()
                for value in response.headers.get_all("Set-Cookie") or []:
                    session_cookies.load(value)
                session = session_cookies["aegis_session"].value
                csrf = session_cookies["aegis_csrf"].value
                self.assertTrue(session_cookies["aegis_session"]["httponly"])
                self.assertTrue(session_cookies["aegis_session"]["secure"])
                self.assertEqual(store.authenticate_session(session), "oidc:principal-a")
                response.read()

                cookie_header = "aegis_session=" + session + "; aegis_csrf=" + csrf
                connection.request("POST", "/auth/oidc/logout", headers={"Cookie":cookie_header})
                response = connection.getresponse()
                self.assertEqual(response.status, 403)
                response.read()

                connection.request("POST", "/auth/oidc/logout",
                                   headers={"Cookie":cookie_header,"X-AEGIS-CSRF":csrf})
                response = connection.getresponse()
                self.assertEqual(response.status, 303)
                response.read()
                self.assertIsNone(store.authenticate_session(session))
            finally:
                connection.close()
                api.shutdown()
                api.server_close()
                thread.join(timeout=2)

    def test_provider_lifecycle_api_executes_and_lists_scoped_operations(self):
        class Adapter:
            def provision_volume(self, scope, volume_id, capacity_bytes):
                return {"scope": scope, "volume_id": volume_id, "capacity_bytes": capacity_bytes}
        with tempfile.TemporaryDirectory() as directory:
            self.api.provider_operation_store = ProviderOperationStore(
                str(Path(directory) / "provider-ops.sqlite"), {"test-provider": Adapter()}
            )
            status, created = self.request(
                "/v1/providers/test-provider/operations",
                method="POST",
                body={"operation":"provision_volume","idempotency_key":"http-key-1",
                      "scope":"project-a","resource_id":"data","capacity_bytes":4096},
            )
            self.assertEqual(status, 200)
            self.assertEqual(created["operation"]["state"], "SUCCEEDED")
            status, listed = self.request("/v1/providers/operations?scope=project-a")
            self.assertEqual(status, 200)
            self.assertEqual(len(listed["operations"]), 1)
            self.assertEqual(listed["operations"][0]["idempotency_key"], "http-key-1")
            status, other_scope = self.request("/v1/providers/operations?scope=project-b")
            self.assertEqual(status, 200)
            self.assertEqual(other_scope["operations"], [])

    def test_rollout_history_endpoints_list_details_and_events(self):
        record = self.rollout_store.create(
            scope="project-a", workload_id="web",
            previous_generation=1, previous_node_id="node-a",
            target_generation=2, target_node_id="node-b",
            stateful=False, now=NOW,
        )
        self.rollout_store.transition(
            record.rollout_id,
            expected_phase=RolloutPhase.PREPARING,
            phase=RolloutPhase.WAITING_READINESS,
            now=NOW,
            detail="candidate dispatched",
        )
        status, body = self.request("/v1/rollouts?scope=project-a")
        self.assertEqual(status, 200)
        self.assertEqual(body["rollouts"][0]["rollout_id"], record.rollout_id)
        status, detail = self.request("/v1/rollouts/" + record.rollout_id)
        self.assertEqual(status, 200)
        self.assertEqual(detail["rollout"]["phase"], "WAITING_READINESS")
        self.assertEqual(len(detail["events"]), 2)

    def test_volume_replication_history_endpoints_list_and_detail(self):
        policy = self.volume_replication_store.create_policy(
            scope="project-a", volume_id="data",
            source_node_id="node-a", destination_node_id="node-b",
            interval_seconds=10, max_checkpoint_age_seconds=30,
            unreachable_grace_seconds=5, now=NOW,
        )
        status, body = self.request("/v1/volume-replications?scope=project-a")
        self.assertEqual(status, 200)
        self.assertEqual(body["replications"][0]["replication_id"], policy.replication_id)
        status, detail = self.request("/v1/volume-replications/" + policy.replication_id)
        self.assertEqual(status, 200)
        self.assertEqual(detail["replication"]["active_node_id"], "node-a")
        self.assertEqual(detail["checkpoints"], [])
        self.assertEqual(detail["events"][0]["event_type"], "POLICY_CREATED")

    def test_rollout_history_endpoints_require_authentication(self):
        status, body = self.request("/v1/rollouts", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_server_does_not_abandon_inflight_handler_threads_on_close(self):
        self.assertFalse(self.api.server.daemon_threads)
        self.assertTrue(self.api.server.block_on_close)

    def test_health_endpoint_is_available_without_authentication(self):
        status,body=self.request("/healthz",token=None)
        self.assertEqual(status,200)
        self.assertEqual(body["status"],"ok")

    def test_api_requires_bearer_token_for_control_plane_routes(self):
        status,body=self.request("/v1/scopes",token=None)
        self.assertEqual(status,401)
        self.assertEqual(body["error"],"unauthorized")

    def test_scope_endpoint_lists_state_and_redacts_environment_values(self):
        status,body=self.request("/v1/scopes/project-a")
        self.assertEqual(status,200)
        self.assertEqual(body["scope"],"project-a")
        env=body["desired"][0]["spec"]["config"]["env"]
        self.assertEqual(env,{"DATABASE_PASSWORD":"<redacted>"})
        self.assertNotIn("do-not-leak",json.dumps(body))

    def test_scope_list_endpoint(self):
        status,body=self.request("/v1/scopes")
        self.assertEqual(status,200)
        self.assertEqual(body["scopes"],["project-a"])

    def test_deployment_endpoint_builds_validated_request(self):
        payload={
            "scope":"project-a","context_path":"/srv/build/app",
            "dockerfile":"Dockerfile","build_id":"build-api",
            "workload_id":"web","node_id":"node-a","generation":2,
            "config":{"cpu_millis":500,"memory_mb":256},
            "readiness_probe":"oci_healthcheck",
        }
        status,body=self.request("/v1/deployments",method="POST",body=payload)
        self.assertEqual(status,202)
        self.assertEqual(body["status"],"DISPATCHED")
        submitted=self.deployment.requests[0]
        self.assertEqual(submitted.build.build_id,"build-api")
        self.assertEqual(submitted.workload_id,"web")
        self.assertEqual(submitted.generation,2)

    def test_deployment_rejects_plaintext_environment_values(self):
        payload={
            "scope":"project-a","context_path":"/srv/build/app",
            "workload_id":"web","node_id":"node-a","generation":2,
            "config":{"env":{"PASSWORD":"secret"}},
        }
        status,body=self.request("/v1/deployments",method="POST",body=payload)
        self.assertEqual(status,400)
        self.assertIn("plaintext environment",body["error"])
        self.assertEqual(self.deployment.requests,[])

    def test_deployment_rejects_unknown_fields(self):
        status,body=self.request(
            "/v1/deployments",method="POST",
            body={"scope":"project-a","arbitrary_shell":"id"},
        )
        self.assertEqual(status,400)
        self.assertIn("unsupported request fields",body["error"])

    def test_invalid_scope_path_is_rejected(self):
        status,body=self.request("/v1/scopes/a%2Fb")
        self.assertEqual(status,400)
        self.assertIn("scope path",body["error"])

    def test_secret_api_stores_values_but_returns_metadata_only(self):
        value="secret-value-never-return-it"
        status,body=self.request(
            "/v1/secrets",method="POST",
            body={"scope":"project-a","name":"db-password","value":value},
        )
        self.assertEqual(status,201)
        self.assertNotIn(value,json.dumps(body))
        metadata=body["secret"]
        self.assertEqual(metadata["version"],1)
        status,listed=self.request("/v1/secrets?scope=project-a")
        self.assertEqual(status,200)
        self.assertEqual(listed["secrets"][0]["secret_id"],metadata["secret_id"])
        self.assertNotIn(value,json.dumps(listed))
        self.assertEqual(
            self.secret_store.resolve("project-a",metadata["secret_id"],1),value
        )

    def test_secret_api_rotates_versions_and_deletes_by_project(self):
        first=self.secret_store.put("project-a","api-key","first")
        self.secret_store.put("project-a","api-key","second")
        self.assertEqual(
            self.secret_store.resolve("project-a",first.secret_id,1),"first"
        )
        status,body=self.request(
            "/v1/secrets/"+first.secret_id+"?scope=project-a",method="DELETE"
        )
        self.assertEqual(status,200)
        self.assertTrue(body["deleted"])
        self.assertEqual(self.secret_store.list_metadata("project-a"),())

    def test_secret_api_requires_scope_for_metadata_listing(self):
        status,body=self.request("/v1/secrets")
        self.assertEqual(status,400)
        self.assertIn("scope",body["error"])

    def test_remote_storage_endpoint_submits_to_authenticated_node_gateway(self):
        from types import SimpleNamespace
        calls = []
        self.api.remote_gateway = SimpleNamespace(
            manage_remote_storage=lambda node_id, payload, *, idempotency_key=None: (
                calls.append((node_id, payload, idempotency_key)) or {
                    "node_id": node_id, "command_id": "command-remote-1",
                    "accepted": True, "status": "ACCEPTED",
                }
            )
        )
        payload = {
            "action": "provision", "scope": "project-a",
            "volume_id": "database", "capacity_bytes": 8192,
        }
        status, body = self.request(
            "/v1/nodes/node-b/storage", method="POST", body=payload,
            idempotency_key="create-database-1",
        )
        self.assertEqual(status, 202)
        self.assertEqual(body["command"]["command_id"], "command-remote-1")
        self.assertEqual(calls, [("node-b", payload, "create-database-1")])

    def test_remote_storage_endpoint_requires_idempotency_key(self):
        from types import SimpleNamespace
        self.api.remote_gateway = SimpleNamespace(
            manage_remote_storage=lambda *args, **kwargs: self.fail(
                "gateway must not be called without an idempotency key"
            )
        )
        status, body = self.request(
            "/v1/nodes/node-b/storage", method="POST",
            body={"action": "list_volumes", "scope": "project-a"},
        )
        self.assertEqual(status, 400)
        self.assertIn("Idempotency-Key", body["error"])

    def test_remote_storage_command_status_reports_pending_outbox_state(self):
        self.repository.outbox_records = lambda scope: ({
            "command_id": "storage-command-1", "target_node_id": "node-b",
            "status": "DELIVERED", "attempts": 1,
            "last_error": None, "delivered_at": "2026-12-22T00:00:00+00:00",
        },)
        self.repository.agent_acknowledgements = lambda scope: ()
        status, body = self.request(
            "/v1/nodes/node-b/storage/commands/storage-command-1?scope=project-a"
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["command"]["status"], "DELIVERED")

    def test_remote_storage_command_status_returns_terminal_acknowledgement(self):
        self.repository.outbox_records = lambda scope: ({
            "command_id": "storage-command-2", "target_node_id": "node-b",
            "status": "DELIVERED", "attempts": 1,
            "last_error": None, "delivered_at": "2026-12-22T00:00:00+00:00",
        },)
        self.repository.agent_acknowledgements = lambda scope: ({
            "command_id": "storage-command-2", "node_id": "node-b",
            "status": "SUCCEEDED", "acknowledged_at": "2026-12-22T00:00:01+00:00",
            "detail": '{"volume":{"volume_id":"database"}}',
        },)
        status, body = self.request(
            "/v1/nodes/node-b/storage/commands/storage-command-2?scope=project-a"
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["command"]["status"], "SUCCEEDED")
        self.assertEqual(body["command"]["detail"]["volume"]["volume_id"], "database")

    def test_remote_backup_replication_api_dispatches_between_nodes(self):
        calls = []
        receipt = SimpleNamespace(
            backup_id="replicated-backup",
            scope="project-a",
            archive_sha256="a" * 64,
            size_bytes=4096,
            encryption_key_id="backup-key",
            duplicate=False,
        )
        def replicate(*args):
            calls.append(args)
            return receipt
        self.api.remote_gateway = SimpleNamespace(
            replicate_remote_backup=replicate
        )
        status, body = self.request(
            "/v1/nodes/node-a/storage/backups/source-backup/replicate",
            method="POST",
            body={
                "scope": "project-a",
                "destination_node_id": "node-b",
                "destination_backup_id": "replicated-backup",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(calls, [(
            "node-a", "node-b", "source-backup",
            "project-a", "replicated-backup",
        )])
        self.assertEqual(body["destination_node_id"], "node-b")
        self.assertEqual(body["backup_id"], "replicated-backup")
        self.assertFalse(body["duplicate"])

    def test_remote_backup_import_streams_and_verifies_encrypted_archive(self):
        from types import SimpleNamespace
        from control_plane.storage import LocalFilesystemVolumeProvider

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        keyring = {"backup-key": b"k" * 32}
        local = LocalFilesystemVolumeProvider(
            root_dir=str(Path(temp.name) / "controller"),
            node_id="controller",
            backup_keyring=keyring,
            active_backup_key_id="backup-key",
        )
        remote = LocalFilesystemVolumeProvider(
            root_dir=str(Path(temp.name) / "node-b"),
            node_id="node-b",
            backup_keyring=keyring,
            active_backup_key_id="backup-key",
        )
        self.addCleanup(local.close)
        self.addCleanup(remote.close)
        volume = remote.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "records.db").write_bytes(b"remote-api-backup")
        snapshot = remote.create_snapshot("project-a", "database")
        backup = remote.create_backup(snapshot.snapshot_id, "remote-backup")
        def export(node_id, backup_id, scope, destination):
            self.assertEqual((node_id, backup_id, scope), ("node-b", "remote-backup", "project-a"))
            shutil.copyfile(backup.archive_path, destination)
            return SimpleNamespace(
                archive_sha256=backup.sha256,
                size_bytes=backup.size_bytes,
                encryption_key_id=backup.encryption_key_id,
            )
        self.api.volume_provider = local
        self.api.remote_gateway = SimpleNamespace(export_remote_backup=export)
        status, body = self.request(
            "/v1/nodes/node-b/storage/backups/remote-backup/import",
            method="POST",
            body={"scope": "project-a", "backup_id": "imported-backup"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(body["backup"]["backup_id"], "imported-backup")
        self.assertEqual(body["backup"]["encryption_key_id"], "backup-key")
        duplicate_status, duplicate_body = self.request(
            "/v1/nodes/node-b/storage/backups/remote-backup/import",
            method="POST",
            body={"scope": "project-a", "backup_id": "imported-backup"},
        )
        self.assertEqual(duplicate_status, 200)
        self.assertTrue(duplicate_body["duplicate"])
        restored = local.restore_backup("imported-backup", "restored-from-remote")
        self.assertEqual(
            (Path(restored.path) / "records.db").read_bytes(),
            b"remote-api-backup",
        )

    def test_remote_storage_endpoint_requires_bearer_token(self):
        status, body = self.request(
            "/v1/nodes/node-b/storage", method="POST",
            body={"action": "list_volumes", "scope": "project-a"},
            token=None,
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_unknown_route_returns_404(self):
        status,body=self.request("/v1/not-a-route")
        self.assertEqual(status,404)

    def test_non_loopback_binding_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"loopback"):
            AegisHTTPAPI(
                repository=self.repository,deployment_service=self.deployment,
                bearer_token=TOKEN,host="0.0.0.0",port=8765,
            )

    def test_short_bearer_token_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"32 characters"):
            AegisHTTPAPI(
                repository=self.repository,deployment_service=self.deployment,
                bearer_token="short",port=8765,
            )

    def test_post_rollout_endpoint_validates_and_submits_managed_rollout(self):
        calls = []
        def submit(request, target_node_id):
            calls.append((request, target_node_id))
            return self.rollout_store.create(
                scope=request.build.scope, workload_id=request.workload_id,
                previous_generation=1, previous_node_id="node-a",
                previous_instance_id="web-blue",
                target_generation=request.generation, target_node_id=target_node_id,
                target_instance_id="web-green", stateful=False, now=NOW,
            )
        self.api.rollout_submitter = submit
        status, body = self.request("/v1/rollouts", method="POST", body={
            "scope": "project-a", "context_path": "/tmp/app",
            "build_id": "green-build", "workload_id": "web",
            "generation": 2, "target_node_id": "node-b",
            "config": {"cpu_millis": 500, "memory_mb": 256},
            "readiness_probe": "oci_healthcheck",
        })
        self.assertEqual(status, 202)
        self.assertEqual(body["rollout"]["phase"], "PREPARING")
        self.assertEqual(calls[0][0].node_id, "auto")
        self.assertEqual(calls[0][1], "node-b")

    def test_post_rollout_requires_managed_rollout_configuration(self):
        status, body = self.request("/v1/rollouts", method="POST", body={
            "scope": "project-a", "context_path": "/tmp/app",
            "workload_id": "web", "generation": 2,
            "target_node_id": "node-b", "config": {},
        })
        self.assertEqual(status, 503)
        self.assertIn("not configured", body["error"])

    def test_managed_ingress_api_publishes_lists_and_deletes_routes_without_leaking_key_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "certificate.pem"
            key = Path(directory) / "private-key.pem"
            cert.write_text("certificate", encoding="utf-8")
            key.write_text("private key", encoding="utf-8")
            key.chmod(0o600)
            store = IngressRouteStore(":memory:")
            controller = IngressController(
                store, FakeIngressProvider(),
                endpoint_resolver=lambda scope, workload_id, generation: ("10.0.0.11", 8080),
            )
            self.api.ingress_controller = controller
            try:
                status, created = self.request("/v1/ingress/routes", method="POST", body={
                    "scope": "project-a", "workload_id": "web",
                    "hostname": "web.example.com", "target_node_id": "node-a",
                    "target_generation": 1, "upstream_host": "10.0.0.11",
                    "upstream_port": 8080, "tls_mode": "provided",
                    "certificate_file": str(cert.resolve()),
                    "private_key_file": str(key.resolve()),
                })
                self.assertEqual(status, 201)
                self.assertTrue(created["route"]["certificate_configured"])
                self.assertNotIn("private_key_file", created["route"])
                self.assertNotIn(str(key), json.dumps(created))

                status, listing = self.request("/v1/ingress/routes?scope=project-a")
                self.assertEqual(status, 200)
                self.assertEqual(len(listing["routes"]), 1)
                status, detail = self.request("/v1/ingress/routes/project-a/web")
                self.assertEqual(status, 200)
                self.assertEqual(detail["route"]["hostname"], "web.example.com")

                status, deleted = self.request(
                    "/v1/ingress/routes/project-a/web?expected_version=1", method="DELETE"
                )
                self.assertEqual(status, 200)
                self.assertTrue(deleted["deleted"])
                status, missing = self.request("/v1/ingress/routes/project-a/web")
                self.assertEqual(status, 404)
            finally:
                store.close()

    def test_ingress_delete_requires_compare_and_swap_version(self):
        store = IngressRouteStore(":memory:")
        controller = IngressController(
            store, FakeIngressProvider(),
            endpoint_resolver=lambda scope, workload_id, generation: ("10.0.0.11", 8080),
        )
        self.api.ingress_controller = controller
        try:
            self.request("/v1/ingress/routes", method="POST", body={
                "scope": "project-a", "workload_id": "web",
                "hostname": "web.example.com", "target_node_id": "node-a",
                "target_generation": 1, "upstream_host": "10.0.0.11",
                "upstream_port": 8080,
            })
            status, body = self.request(
                "/v1/ingress/routes/project-a/web?expected_version=99", method="DELETE"
            )
            self.assertEqual(status, 409)
            self.assertIn("changed concurrently", body["error"])
        finally:
            store.close()


    def test_rbac_enforces_least_privilege_at_http_boundary(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role("bootstrap", "local-api", "viewer", "*")
            self.api.authorization_store = store
            status, body = self.request("/v1/scopes")
            self.assertEqual(status, 200)
            status, body = self.request(
                "/v1/deployments", method="POST", body={"scope": "project-a"}
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["permission"], "deployments.write")
            self.assertTrue(store.verify_audit_chain())
            self.assertEqual(store.audit_events()[-1]["outcome"], "DENY")

    def test_audit_api_supports_cursor_pagination(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role("bootstrap", "local-api", "organization_admin", "*")
            self.api.authorization_store = store
            status, first = self.request("/v1/audit?limit=1&after_sequence=0")
            self.assertEqual(status, 200)
            self.assertEqual(len(first["events"]), 1)
            self.assertEqual(first["events"][0]["sequence"], 1)
            self.assertEqual(first["next_after_sequence"], 1)
            self.assertTrue(first["chain_valid"])
            status, second = self.request(
                "/v1/audit?limit=1&after_sequence=" + str(first["next_after_sequence"])
            )
            self.assertEqual(status, 200)
            self.assertEqual(len(second["events"]), 1)
            self.assertEqual(second["events"][0]["sequence"], 2)
            self.assertEqual(second["next_after_sequence"], 2)
            status, invalid = self.request("/v1/audit?after_sequence=-1")
            self.assertEqual(status, 400)

    def test_oidc_bearer_authentication_is_still_gated_by_scoped_rbac(self):
        from control_plane.authorization import AuthorizationStore
        from control_plane.oidc import OIDCError

        class FakeOIDCVerifier:
            def verify(self, token):
                if token == "malformed-oidc-result":
                    return None
                if token != "valid-oidc-token":
                    raise OIDCError("invalid token")
                return {"principal_id": "oidc:subject-123"}

        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role(
                "bootstrap", "oidc:subject-123", "viewer", "project/project-a/*"
            )
            self.api.authorization_store = store
            self.api.oidc_verifier = FakeOIDCVerifier()

            status, _ = self.request(
                "/v1/scopes/project-a", token="valid-oidc-token"
            )
            self.assertEqual(status, 200)
            status, denied = self.request(
                "/v1/scopes/project-b", token="valid-oidc-token"
            )
            self.assertEqual(status, 403)
            self.assertEqual(denied["resource"], "project/project-b/api")
            status, _ = self.request(
                "/v1/scopes/project-a", token="invalid-oidc-token"
            )
            self.assertEqual(status, 401)
            status, _ = self.request(
                "/v1/scopes/project-a", token="malformed-oidc-result"
            )
            self.assertEqual(status, 401)

    def test_iam_api_grants_lists_and_revokes_scoped_roles(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role("bootstrap", "local-api", "organization_admin", "*")
            self.api.authorization_store = store
            status, bound = self.request("/v1/iam/roles", method="POST", body={
                "principal_id": "alice", "role": "viewer", "scope": "project/project-a/*",
            })
            self.assertEqual(status, 201)
            status, listing = self.request("/v1/iam/roles?principal_id=alice")
            self.assertEqual(status, 200)
            self.assertEqual(listing["bindings"][0]["role"], "viewer")
            self.assertTrue(store.authorize(
                "alice", "telemetry.read", "project/project-a/api"
            ).allowed)
            status, revoked = self.request("/v1/iam/roles/revoke", method="POST", body={
                "principal_id": "alice", "role": "viewer", "scope": "project/project-a/*",
            })
            self.assertEqual(status, 200)
            self.assertTrue(revoked["revoked"])
            self.assertFalse(store.authorize(
                "alice", "telemetry.read", "project/project-a/api"
            ).allowed)
            self.assertTrue(store.verify_audit_chain())

    def test_rbac_resource_scope_isolated_between_projects(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role("bootstrap", "local-api", "viewer", "project/project-a/*")
            self.api.authorization_store = store
            status, _ = self.request("/v1/projects/project-a")
            self.assertEqual(status, 503)  # Authorized; catalogue intentionally not injected.
            status, body = self.request("/v1/projects/project-b")
            self.assertEqual(status, 403)
            self.assertEqual(body["resource"], "project/project-b/api")
            status, _ = self.request("/v1/scopes/project-a")
            self.assertEqual(status, 200)
            status, body = self.request("/v1/scopes/project-b")
            self.assertEqual(status, 403)
            self.assertEqual(body["resource"], "project/project-b/api")
            status, _ = self.request("/v1/secrets?scope=project-a")
            self.assertEqual(status, 200)
            status, body = self.request("/v1/secrets?scope=project-b")
            self.assertEqual(status, 403)
            status, body = self.request("/v1/rollouts")
            self.assertEqual(status, 400)
            status, _ = self.request("/v1/rollouts?scope=project-a")
            self.assertEqual(status, 200)

    def test_deployment_write_uses_body_scope_for_tenant_authorization(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role("bootstrap", "local-api", "developer", "project/project-a/*")
            self.api.authorization_store = store
            payload = {
                "scope": "project-a", "context_path": "/srv/build/app",
                "dockerfile": "Dockerfile", "build_id": "scoped-build",
                "workload_id": "web", "node_id": "node-a", "generation": 2,
                "config": {"cpu_millis": 500, "memory_mb": 256},
                "readiness_probe": "oci_healthcheck",
            }
            status, _ = self.request("/v1/deployments", method="POST", body=payload)
            self.assertEqual(status, 202)
            other = dict(payload)
            other["scope"] = "project-b"
            status, body = self.request("/v1/deployments", method="POST", body=other)
            self.assertEqual(status, 403)
            self.assertEqual(body["resource"], "project/project-b/api")

    def test_iam_api_issues_principal_tokens_and_revokes_them(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store = AuthorizationStore(str(Path(directory) / "iam.sqlite"))
            store.register_token("bootstrap", "local-api", TOKEN)
            store.bind_role("bootstrap", "local-api", "organization_admin", "*")
            self.api.authorization_store = store
            status, _ = self.request("/v1/iam/roles", method="POST", body={
                "principal_id": "build-agent", "role": "viewer", "scope": "*",
            })
            self.assertEqual(status, 201)
            status, issued = self.request("/v1/iam/tokens", method="POST", body={
                "principal_id": "build-agent", "label": "CI build agent",
                "expires_in_seconds": 3600,
            })
            self.assertEqual(status, 201)
            token_value = issued["token"]["token"]
            token_id = issued["token"]["token_id"]
            self.assertEqual(
                store.authenticate_token(token_value), "build-agent"
            )
            status, _ = self.request("/v1/scopes", token=token_value)
            self.assertEqual(status, 200)
            status, denied = self.request(
                "/v1/deployments", method="POST",
                body={"scope": "project-a"}, token=token_value,
            )
            self.assertEqual(status, 403)
            self.assertEqual(denied["permission"], "deployments.write")
            status, metadata = self.request("/v1/iam/tokens?principal_id=build-agent")
            self.assertEqual(status, 200)
            self.assertNotIn(token_value, json.dumps(metadata))
            status, revoked = self.request(
                "/v1/iam/tokens/revoke", method="POST",
                body={"token_id": token_id},
            )
            self.assertEqual(status, 200)
            self.assertTrue(revoked["revoked"])
            status, unauthorized = self.request("/v1/scopes", token=token_value)
            self.assertEqual(status, 401)
            self.assertTrue(store.verify_audit_chain())

    def test_self_service_api_tokens_are_project_scoped_and_self_revocable(self):
        from control_plane.authorization import AuthorizationStore
        with tempfile.TemporaryDirectory() as directory:
            store=AuthorizationStore(str(Path(directory)/"iam.sqlite"))
            browser_token="alice-browser-token-"+"x"*40
            store.register_token("bootstrap","alice",browser_token)
            store.bind_role("bootstrap","alice","developer","project/project-a/*")
            store.bind_role("bootstrap","alice","developer","project/project-b/*")
            self.api.authorization_store=store
            status,identity=self.request("/v1/iam/me",token=browser_token)
            self.assertEqual(status,200)
            self.assertEqual(identity["principal_id"],"alice")
            status,issued=self.request("/v1/iam/tokens",method="POST",token=browser_token,
                body={"label":"local deploy","scopes":["project-a"],
                      "expires_in_seconds":3600})
            self.assertEqual(status,201)
            scoped_token=issued["token"]["token"]
            status,_=self.request("/v1/scopes/project-a",token=scoped_token)
            self.assertEqual(status,200)
            status,denied=self.request("/v1/scopes/project-b",token=scoped_token)
            self.assertEqual(status,403)
            self.assertEqual(denied["error"],"token_scope_forbidden")
            status,revoked=self.request("/v1/iam/tokens/revoke",method="POST",
                token=browser_token,body={"token_id":issued["token"]["token_id"]})
            self.assertEqual(status,200)
            self.assertTrue(revoked["revoked"])
            status,_=self.request("/v1/scopes/project-a",token=scoped_token)
            self.assertEqual(status,401)
            status,issued=self.request("/v1/iam/tokens",method="POST",token=browser_token,
                body={"label":"rotate me","scopes":["project-a"]})
            self.assertEqual(status,201)
            status,rotated=self.request("/v1/iam/tokens/rotate",method="POST",token=browser_token,
                body={"token_id":issued["token"]["token_id"],"expires_in_seconds":3600})
            self.assertEqual(status,201)
            self.assertNotEqual(rotated["token"]["token"],issued["token"]["token"])
            self.assertIsNone(store.authenticate_token(issued["token"]["token"]))
            self.assertEqual(store.authenticate_token(rotated["token"]["token"]),"alice")

    def test_browser_users_can_create_personal_and_organization_workspaces(self):
        from control_plane.authorization import AuthorizationStore
        from control_plane.developer_platform import DeveloperPlatformStore
        with tempfile.TemporaryDirectory() as directory:
            auth=AuthorizationStore(str(Path(directory)/"iam.sqlite"))
            auth.register_token("bootstrap","alice",TOKEN)
            platform=DeveloperPlatformStore(str(Path(directory)/"projects.sqlite"))
            self.api.authorization_store=auth
            self.api.developer_platform_store=platform
            status,created=self.request("/v1/workspaces",method="POST",body={
                "name":"Alice personal","workspace_type":"individual"})
            self.assertEqual(status,201)
            personal=created["workspace"]
            self.assertEqual(personal["role"],"developer")
            status,created=self.request("/v1/workspaces",method="POST",body={
                "name":"Example team","workspace_type":"organization"})
            self.assertEqual(status,201)
            organization=created["workspace"]
            status,listing=self.request("/v1/workspaces")
            self.assertEqual(status,200)
            self.assertEqual(len(listing["workspaces"]),2)
            status,member=self.request("/v1/workspaces/"+organization["workspace_id"]+"/members",
                method="POST",body={"principal_id":"bob","role":"developer"})
            self.assertEqual(status,201)
            self.assertEqual(member["member"]["principal_id"],"bob")
            status,listing=self.request("/v1/workspaces/"+organization["workspace_id"]+"/members")
            self.assertEqual(status,200)
            self.assertEqual({item["principal_id"] for item in listing["members"]},{"alice","bob"})
            self.assertEqual(platform.get_project(personal["workspace_id"]).name,"Alice personal")
            platform.close()


    def test_provider_and_intelligence_routes_use_persistent_services(self):
        from control_plane.authorization import AuthorizationStore
        from control_plane.providers import ProviderCatalog
        from intelligence.operations_intelligence import OperationalEvidenceStore
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            auth = AuthorizationStore(str(root / "iam.sqlite"))
            auth.register_token("bootstrap", "local-api", TOKEN)
            auth.bind_role("bootstrap", "local-api", "operator", "*")
            self.api.authorization_store = auth
            self.api.provider_catalog = ProviderCatalog(str(root / "providers.sqlite"))
            self.api.operational_evidence_store = OperationalEvidenceStore(
                str(root / "evidence.sqlite")
            )
            status, provider = self.request("/v1/providers", method="POST", body={
                "provider_id": "local-dev", "display_name": "Local Dev",
                "provider_type": "local", "endpoint": "https://localhost",
                "capabilities": {"compute": True, "persistent_storage": True},
            })
            self.assertEqual(status, 201)
            status, listing = self.request("/v1/providers")
            self.assertEqual(status, 200)
            self.assertEqual(listing["providers"][0]["provider_id"], "local-dev")
            status, duplicate = self.request("/v1/providers", method="POST", body={
                "provider_id": "local-dev", "display_name": "Replacement",
                "provider_type": "local", "endpoint": "https://attacker.invalid",
                "capabilities": {"compute": True},
            })
            self.assertEqual(status, 409)
            status, evidence = self.request(
                "/v1/intelligence/evidence", method="POST",
                body={"subject": "node/n1", "evidence_type": "health",
                      "payload": {"status": "offline"}},
            )
            self.assertEqual(status, 201)
            status, assessment = self.request(
                "/v1/intelligence/assessments", method="POST",
                body={"subject": "node/n1"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(assessment["assessment"]["severity"], "HIGH")
            self.assertEqual(assessment["assessment"]["authority"], "ADVISORY_ONLY")
            status, history = self.request("/v1/intelligence/assessments?subject=node%2Fn1")
            self.assertEqual(status, 200)
            self.assertEqual(len(history["assessments"]), 1)
            self.assertEqual(
                history["assessments"][0]["assessment_id"],
                assessment["assessment"]["assessment_id"],
            )
            dependency_ids = {}
            for dependent, dependency in (("api", "database"), ("database", "storage")):
                status, evidence = self.request(
                    "/v1/intelligence/evidence", method="POST",
                    body={
                        "subject": "project/acme",
                        "evidence_type": "dependency",
                        "payload": {"dependent": dependent, "dependency": dependency},
                    },
                )
                self.assertEqual(status, 201)
                dependency_ids[(dependent, dependency)] = evidence["evidence_id"]
                status, created = self.request(
                    "/v1/intelligence/dependencies", method="POST",
                    body={
                        "subject": "project/acme",
                        "dependent": dependent,
                        "dependency": dependency,
                        "evidence_id": evidence["evidence_id"],
                    },
                )
                self.assertEqual(status, 201)
                self.assertTrue(created["created"])

            status, graph = self.request(
                "/v1/intelligence/dependencies?subject=project%2Facme"
            )
            self.assertEqual(status, 200)
            self.assertEqual(len(graph["graph"]["edges"]), 2)

            status, impact = self.request(
                "/v1/intelligence/dependencies/impact", method="POST",
                body={"subject": "project/acme", "failed_nodes": ["storage"]},
            )
            self.assertEqual(status, 200)
            self.assertEqual(
                [item["service"] for item in impact["impact"]["impacted_services"]],
                ["database", "api"],
            )
            self.assertEqual(impact["impact"]["authority"], "ADVISORY_ONLY")

            status, cycle_evidence = self.request(
                "/v1/intelligence/evidence", method="POST",
                body={
                    "subject": "project/acme",
                    "evidence_type": "dependency",
                    "payload": {"dependent": "storage", "dependency": "api"},
                },
            )
            self.assertEqual(status, 201)
            status, cycle = self.request(
                "/v1/intelligence/dependencies", method="POST",
                body={
                    "subject": "project/acme",
                    "dependent": "storage",
                    "dependency": "api",
                    "evidence_id": cycle_evidence["evidence_id"],
                },
            )
            self.assertEqual(status, 409)

            self.assertTrue(auth.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
