from concurrent.futures import ThreadPoolExecutor
import os
import tempfile
import time
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from cryptography.fernet import Fernet
from pathlib import Path
from urllib.request import Request, urlopen

from control_plane.agent_commands import AgentOperation
from control_plane.contracts import Ownership, ResourceRef
from control_plane.nodes import NodeHealth, NodeTrustState
from control_plane.local_runtime import LocalControlPlaneRuntime, LocalRuntimeError
from control_plane.remote_agent_transport import NodeHeartbeat
from control_plane.state import DesiredState, ResourceState


class FakeBuilder:
    timeout_seconds = 1.0
    def build(self, request):
        raise AssertionError("test does not invoke a build")


class FakeRuntime:
    def __init__(self):
        self.calls=[]
    def start(self,*args): self.calls.append(("start",*args))
    def stop(self,*args): self.calls.append(("stop",*args))
    def restart(self,*args): self.calls.append(("restart",*args))
    def inspect(self,*args): return {"exists":True,"running":True}
    def list_managed_workloads(self,node_id): return ()


class TestLocalControlPlaneRuntime(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.runtime=LocalControlPlaneRuntime(
            data_dir=str(self.root/"state"),
            node_id="node-local",
            build_roots=(str(self.root),),
            api_token="test-token-"+"x"*40,
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=FakeRuntime(),
            reconciliation_interval_seconds=0.2,
            poll_interval_seconds=0.05,
            heartbeat_interval_seconds=0.2,
        )

    def tearDown(self):
        self.runtime.close()
        self.temp.cleanup()

    def test_authenticated_remote_heartbeat_records_service_sli_evidence(self):
        heartbeat = NodeHeartbeat(
            node_id="node-remote",
            sent_at="2026-12-23T00:00:00+00:00",
            capabilities=("oci",),
            health={"sli": {"checkout": {"good_events": 990, "total_events": 1000}}},
        )
        receipt = SimpleNamespace(node_id="node-remote", accepted=True, duplicate=False)
        self.runtime._accept_remote_heartbeat(heartbeat, receipt)
        evidence = self.runtime.operational_evidence_store.list_for_subject("project/project-a")
        self.assertEqual(len(evidence), 0)
        self.runtime.repository.replace_desired(DesiredState(scope="project-a", observed_at="2026-12-23T00:00:00+00:00"))
        self.runtime._accept_remote_heartbeat(heartbeat, receipt)
        evidence = self.runtime.operational_evidence_store.list_for_subject("project/project-a")
        sli = [item for item in evidence if item["evidence_type"] == "sli"]
        self.assertEqual(len(sli), 1)
        self.assertEqual(sli[0]["payload"]["service_id"], "checkout")
        self.assertEqual(sli[0]["payload"]["total_events"], 1000)

    def test_oidc_verifier_is_wired_into_local_api(self):
        verifier = SimpleNamespace(
            verify=lambda token: {"principal_id": "oidc:test-principal"}
        )
        runtime = LocalControlPlaneRuntime(
            data_dir=str(self.root / "oidc-state"),
            node_id="node-oidc",
            build_roots=(str(self.root),),
            api_token="test-token-" + "o" * 40,
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=FakeRuntime(),
            oidc_verifier=verifier,
        )
        try:
            self.assertIs(runtime.api.oidc_verifier, verifier)
            self.assertIsNotNone(runtime.api.authorization_store)
        finally:
            runtime.close()

    def test_storage_encryption_keyring_is_wired_into_default_provider(self):
        runtime = LocalControlPlaneRuntime(
            data_dir=str(self.root / "encrypted-storage-state"),
            node_id="node-encrypted",
            build_roots=(str(self.root),),
            api_token="test-token-" + "z" * 40,
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=FakeRuntime(),
            storage_keyring={"volume-key": b"v" * 32},
            active_storage_key_id="volume-key",
        )
        try:
            self.assertEqual(
                runtime.volume_provider.backup_keyring, {"volume-key": b"v" * 32}
            )
            self.assertEqual(
                runtime.volume_provider.active_backup_key_id, "volume-key"
            )
        finally:
            runtime.close()

    def test_required_live_volume_encryption_is_wired_into_local_runtime(self):
        verifier = SimpleNamespace(verify=lambda path: True)
        runtime = LocalControlPlaneRuntime(
            data_dir=str(self.root / "luks-enforced-state"),
            node_id="node-luks",
            build_roots=(str(self.root),),
            api_token="test-token-" + "l" * 40,
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=FakeRuntime(),
            require_encrypted_storage=True,
            encryption_verifier=verifier,
        )
        try:
            volume = runtime.volume_provider.provision(
                "project-a", "database", 1024 * 1024
            )
            self.assertTrue(volume.at_rest_encryption_enforced)
        finally:
            runtime.close()

    def test_overlay_provider_is_wired_from_runtime_into_deployment_service(self):
        workload_runtime = FakeRuntime()
        provider = Mock()
        workload_runtime.overlay_network_provider = provider
        runtime = LocalControlPlaneRuntime(
            data_dir=str(self.root / "overlay-state"),
            node_id="node-overlay",
            build_roots=(str(self.root),),
            api_token="test-token-" + "y" * 40,
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=workload_runtime,
        )
        try:
            self.assertIs(runtime.overlay_network_provider, provider)
            self.assertIs(runtime.deployment_service.overlay_network_provider, provider)
        finally:
            runtime.close()

    def test_runtime_accepts_native_incremental_replication_provider(self):
        class NativeProvider:
            def create_checkpoint(self, policy):
                return {}
            def replicate_checkpoint(self, policy, checkpoint):
                return {}
            def verify_checkpoint(self, policy, checkpoint, receipt):
                return True
            def promote_replica(self, policy, checkpoint, proof):
                return {}

        provider = NativeProvider()
        coordinator = self.runtime.configure_volume_replication(
            source_online=lambda policy: True,
            replication_provider=provider,
            fence_source=lambda policy: None,
            verify_fence=lambda proof: True,
        )
        self.assertIs(coordinator.create_checkpoint.__self__, provider)
        self.assertIs(coordinator.replicate_checkpoint.__self__, provider)
        self.assertIs(coordinator.verify_checkpoint.__self__, provider)
        self.assertIs(coordinator.promote_replica.__self__, provider)

    def test_runtime_starts_api_and_acquires_controller_lease(self):
        self.runtime.start()
        self.assertIn("aegis-build-recovery", {thread.name for thread in self.runtime._threads})
        self.assertEqual(self.runtime.address[0],"127.0.0.1")
        lease=self.runtime.reconciliation_service.current_lease()
        self.assertEqual(lease[0],self.runtime.controller_id)
        self.assertTrue(self.runtime.provider_conformance["healthy"])
        self.assertEqual(
            self.runtime.provider_catalog.get("local-node-local").provider_type,
            "aegis-local",
        )
        request=Request("http://%s:%s/healthz"%self.runtime.address)
        with urlopen(request,timeout=3) as response:
            self.assertEqual(response.status,200)
            self.assertIn(b'"status":"ok"',response.read())
        provider_request = Request(
            "http://%s:%s/v1/providers/local-node-local/health" % self.runtime.address,
            headers={"Authorization": "Bearer " + "test-token-" + "x" * 40},
        )
        with urlopen(provider_request,timeout=3) as response:
            self.assertEqual(response.status,200)
            self.assertIn(b'"healthy":true',response.read())

    def test_two_local_runtimes_cannot_share_one_controller_identity(self):
        self.runtime.start()
        registered_endpoint = self.runtime.provider_catalog.get(
            "local-node-local"
        ).endpoint
        second=LocalControlPlaneRuntime(
            data_dir=str(self.root/"state"),
            node_id="node-local",
            build_roots=(str(self.root),),
            api_token="test-token-"+"x"*40,
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=FakeRuntime(),
        )
        try:
            self.assertNotEqual(self.runtime.controller_id,second.controller_id)
            self.assertEqual(
                self.runtime.provider_catalog.get("local-node-local").endpoint,
                registered_endpoint,
            )
            with self.assertRaises(Exception):
                second.start()
            self.assertEqual(
                self.runtime.provider_catalog.get("local-node-local").endpoint,
                registered_endpoint,
            )
        finally:
            second.close()
        self.assertEqual(
            self.runtime.reconciliation_service.current_lease()[0],
            self.runtime.controller_id,
        )

    def test_scope_aware_generation_resolver_reads_only_requested_project(self):
        self.runtime.start()
        for scope,generation in (("project-a",2),("project-b",7)):
            resource=ResourceRef(
                "web","workload","local",Ownership.AEGIS,{"node_id":"node-local"}
            )
            self.runtime.repository.replace_desired(DesiredState(
                resources=(ResourceState(resource,{"generation":generation}),),
                scope=scope,
            ))
        resolver=self.runtime.node_agent.desired_generation_for_scope
        self.assertEqual(resolver("web","project-a"),2)
        self.assertEqual(resolver("web","project-b"),7)
        self.assertIsNone(resolver("missing","project-a"))

    def test_optional_encrypted_secret_store_is_wired_to_node_agent(self):
        runtime=LocalControlPlaneRuntime(
            data_dir=str(self.root/"secret-runtime"),
            node_id="node-secrets",
            build_roots=(str(self.root),),
            api_token="test-token-"+"x"*40,
            secret_key=Fernet.generate_key().decode("ascii"),
            api_port=0,
            builder=FakeBuilder(),
            workload_runtime=FakeRuntime(),
        )
        try:
            metadata=runtime.secret_store.put("project-a","db-password","encrypted-value")
            self.assertEqual(
                runtime.node_agent.secret_resolver(
                    "project-a",{"DB_PASSWORD":{
                        "secret_id":metadata.secret_id,"version":metadata.version
                    }}
                ),
                {"DB_PASSWORD":"encrypted-value"},
            )
            self.assertIs(runtime.api.secret_store,runtime.secret_store)
        finally:
            runtime.close()

    def test_startup_cleanup_removes_only_old_secret_temp_files(self):
        temp_dir=Path(self.runtime.secret_tmp_dir)
        temp_dir.mkdir(parents=True,exist_ok=True)
        stale=temp_dir/"aegis-env-stale"
        fresh=temp_dir/"aegis-env-fresh"
        unrelated=temp_dir/"notes.txt"
        for path in (stale,fresh,unrelated):
            path.write_text("temporary",encoding="utf-8")
        old=time.time()-7200
        os.utime(stale,(old,old))
        self.runtime._cleanup_stale_secret_env_files()
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())
        self.assertTrue(unrelated.exists())

    def test_runtime_refuses_remote_command_delivery(self):
        with self.assertRaisesRegex(LocalRuntimeError,"remote node"):
            self.runtime._inbox_for_node("node-remote")

    def test_local_heartbeat_merges_actual_state_for_node(self):
        from control_plane.state import ActualState
        resource=ResourceRef(
            "web","workload","local",Ownership.AEGIS,{"node_id":"node-local"}
        )
        heartbeat=type("Heartbeat",(),{
            "node_id":"node-local",
            "sent_at":"2026-12-21T12:00:00+00:00",
            "actual_states":(ActualState(
                resources=(ResourceState(resource,{"generation":1}),),
                scope="project-a",
                observed_at="2026-12-21T12:00:00+00:00",
            ),),
        })()
        self.runtime._accept_local_heartbeat(heartbeat)
        snapshot=self.runtime.repository.load_snapshot("project-a")
        self.assertEqual(snapshot.actual.resources[0].resource.resource_id,"web")

    def test_close_is_idempotent(self):
        self.runtime.start()
        self.runtime.close()
        self.runtime.close()
        self.assertTrue(self.runtime._closed)

    def test_scheduler_lease_access_is_serialized_across_runtime_threads(self):
        self.runtime.start()

        def renew():
            for _ in range(40):
                self.runtime.reconciliation_service.run_once()

        def read():
            for _ in range(120):
                lease = self.runtime.scheduler.current_controller_lease()
                self.assertIsNotNone(lease)
                self.assertGreater(lease.epoch, 0)

        with ThreadPoolExecutor(max_workers=2) as pool:
            renew_future = pool.submit(renew)
            read_future = pool.submit(read)
            renew_future.result(timeout=10)
            read_future.result(timeout=10)


    def test_remote_gateway_routes_only_trusted_online_nodes(self):
        remote_inbox = object()
        record = SimpleNamespace(
            trust_state=NodeTrustState.TRUSTED,
            health=NodeHealth.ONLINE,
        )
        lease = SimpleNamespace(
            controller_id="controller-a",
            epoch=7,
            lease_until="2026-12-22T12:00:00+00:00",
        )
        self.runtime.scheduler.current_controller_lease = Mock(return_value=lease)
        gateway = SimpleNamespace(
            repository=self.runtime.repository,
            heartbeat_server=SimpleNamespace(controller_lease_provider=None),
            remote_inboxes={"node-remote": remote_inbox},
            fleet=SimpleNamespace(get=lambda node_id: record, placement_registry=Mock()),
            inbox_for_node=lambda node_id: remote_inbox,
            start=Mock(),
            close=Mock(),
        )
        self.runtime.attach_remote_gateway(gateway)
        self.assertIs(gateway.controller_lease_provider("node-remote"), lease)
        self.assertIs(gateway.heartbeat_server.controller_lease_provider, gateway.controller_lease_provider)
        self.runtime.scheduler.current_controller_lease.assert_called_once_with()
        self.assertIs(self.runtime._inbox_for_node("node-remote"), remote_inbox)
        resource = ResourceRef(
            "remote-web", "workload", "local", Ownership.AEGIS,
            {"node_id": "node-remote"},
        )
        self.assertTrue(self.runtime.reconciliation_controller.authorize(
            resource, AgentOperation.START_WORKLOAD, "MISSING"
        ))
        record.health = NodeHealth.OFFLINE
        self.assertFalse(self.runtime.reconciliation_controller.authorize(
            resource, AgentOperation.START_WORKLOAD, "MISSING"
        ))
        record.trust_state = NodeTrustState.PENDING
        record.health = NodeHealth.ONLINE
        self.assertFalse(self.runtime.reconciliation_controller.authorize(
            resource, AgentOperation.START_WORKLOAD, "MISSING"
        ))

    def test_remote_gateway_starts_before_first_reconciliation(self):
        gateway = SimpleNamespace(
            repository=self.runtime.repository,
            heartbeat_server=SimpleNamespace(controller_lease_provider=None),
            remote_inboxes={},
            fleet=SimpleNamespace(get=lambda node_id: None, placement_registry=Mock()),
            inbox_for_node=Mock(),
            start=Mock(),
            close=Mock(),
        )
        self.runtime.attach_remote_gateway(gateway)
        self.runtime.reconciliation_service.run_once = Mock(
            side_effect=lambda: self.assertTrue(gateway.start.called)
        )
        self.runtime.start()
        self.assertTrue(gateway.start.called)
        gateway.close.assert_not_called()

    def test_remote_gateway_must_be_attached_before_runtime_start(self):
        self.runtime.start()
        gateway = SimpleNamespace(
            repository=self.runtime.repository,
            heartbeat_server=SimpleNamespace(controller_lease_provider=None),
            remote_inboxes={},
            fleet=SimpleNamespace(placement_registry=Mock()),
            inbox_for_node=Mock(),
            start=Mock(),
            close=Mock(),
        )
        with self.assertRaises(LocalRuntimeError):
            self.runtime.attach_remote_gateway(gateway)


    def test_local_heartbeat_persists_evidence_for_operational_intelligence(self):
        from control_plane.state import ActualState
        resource = ResourceRef(
            "web", "workload", "local", Ownership.AEGIS, {"node_id": "node-local"}
        )
        heartbeat = type("Heartbeat", (), {
            "node_id": "node-local",
            "sent_at": "2026-12-23T10:00:00+00:00",
            "health": {"resource_usage": {
                "cpu_count": 4, "cpu_load_1m": 9.0,
                "memory_total_mb": 8192, "memory_available_mb": 256,
                "disk_total_gb": 100.0, "disk_available_gb": 50.0,
                "observed_at": "2026-12-23T10:00:00+00:00",
            }},
            "actual_states": (ActualState(
                resources=(ResourceState(resource, {"generation": 1, "status": "running"}),),
                scope="project-a",
                observed_at="2026-12-23T10:00:00+00:00",
            ),),
        })()
        self.runtime._accept_local_heartbeat(heartbeat)
        node_evidence = self.runtime.operational_evidence_store.list_for_subject("node/node-local")
        project_evidence = self.runtime.operational_evidence_store.list_for_subject("project/project-a")
        node_health = next(item for item in node_evidence if item["evidence_type"] == "health")
        self.assertEqual(node_health["payload"]["source"], "authenticated-local-node-heartbeat")
        self.assertEqual(node_health["payload"]["status"], "healthy")
        self.assertEqual(project_evidence[-1]["evidence_type"], "deployment")
        capacity_evidence = self.runtime.operational_evidence_store.list_for_subject("node/node-local")
        capacity = next(item for item in capacity_evidence if item["evidence_type"] == "capacity")
        self.assertEqual(capacity["payload"]["pressure"], "critical")
        self.assertEqual(capacity["payload"]["source"], "authenticated-local-node-heartbeat")
        self.assertEqual(self.runtime.api.authorization_store.authorize(
            "local-api", "deployments.write", "project/project-a/api"
        ).allowed, True)


if __name__ == "__main__":
    unittest.main()
