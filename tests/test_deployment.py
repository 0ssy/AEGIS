import subprocess
import hashlib
import os
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock
from datetime import datetime, timezone
from pathlib import Path

from control_plane.agent_commands import AgentCommandInbox, AcknowledgementStatus
from control_plane.builds import BuildRepository, BuildRequest, BuildService, LocalOCIBuilder
from control_plane import (
    DeploymentConflictError, DeploymentError, DeploymentRequest,
    DeploymentService, DeploymentStatus,
)
from control_plane.node_agent import NodeAgent
from control_plane.reconciliation_controller import ReconciliationController
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository
from control_plane.contracts import Ownership, ResourceRef
from control_plane.nodes import NodeCapabilities, NodeRegistry
from control_plane.placement import DeterministicScheduler, WorkloadSpec
from control_plane.storage import LocalFilesystemVolumeProvider

NOW = datetime(2026, 12, 21, 21, 0, tzinfo=timezone.utc)
IMAGE_ID = "sha256:" + "b" * 64


class BuildRunner:
    def __init__(self, returncode=0):
        self.returncode = returncode
        self.calls = []
    def __call__(self, command, **kwargs):
        self.calls.append(command)
        if self.returncode == 0:
            Path(command[command.index("--iidfile") + 1]).write_text(
                IMAGE_ID, encoding="utf-8"
            )
        return subprocess.CompletedProcess(command, self.returncode, stdout="", stderr="failed")


class FakeOverlayNetworkProvider:
    def ensure_project_network(self, scope):
        return "aegis-overlay-test"


class FakeEgressProxyProvider:
    def __init__(self):
        self.policies = []

    def ensure_project_proxy(self, scope, policy):
        self.policies.append((scope, policy))
        return "http://aegis-egress-proxy:3128"


class TestLocalDeploymentOrchestration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.context = self.root / "app"
        self.context.mkdir()
        (self.context / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        self.build_repository = BuildRepository()
        self.state_repository = SQLiteStateRepository()
        self.inbox = AgentCommandInbox(local_node_id="node-a")
        self.runner = BuildRunner()
        self.builder = LocalOCIBuilder(
            allowed_roots=(str(self.root),),
            executable="/usr/bin/docker",
            runner=self.runner,
        )
        self.build_service = BuildService(
            self.build_repository, self.builder, clock=lambda: NOW
        )
        self.controller = ReconciliationController(
            self.state_repository,
            authorize=lambda resource, operation, drift_kind: True,
            clock=lambda: NOW,
        )
        self.service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: self.inbox,
            clock=lambda: NOW,
        )

    def tearDown(self):
        self.inbox.close()
        self.state_repository.close()
        self.build_repository.close()
        self.temp.cleanup()

    def request(self, *, build_id="build-001", generation=1, node_id="node-a",
                config=None, readiness_probe="oci_healthcheck",
                resource_contract_version="1.0", instance_id=None):
        return DeploymentRequest(
            build=BuildRequest(
                scope="project-a", context_path=str(self.context),
                dockerfile="Dockerfile", build_id=build_id,
            ),
            workload_id="web",
            node_id=node_id,
            generation=generation,
            config=config or {"cpu_millis": 500, "memory_mb": 256},
            readiness_probe=readiness_probe,
            resource_contract_version=resource_contract_version,
            instance_id=instance_id,
        )

    def test_project_egress_policy_injects_managed_proxy_environment(self):
        proxy = FakeEgressProxyProvider()
        self.service.overlay_network_provider = FakeOverlayNetworkProvider()
        self.service.egress_proxy_provider = proxy
        request = self.request(config={
            "network_mode": "overlay",
            "egress_policy": {
                "allow": [{"host": "api.example.com", "ports": [443]}],
            },
        })
        result = self.service.deploy(request)
        self.assertEqual(result.status, DeploymentStatus.DISPATCHED)
        self.assertEqual(len(proxy.policies), 1)
        desired = self.state_repository.load_snapshot("project-a").desired.resources[0]
        config = desired.spec["config"]
        self.assertEqual(config["env"]["HTTP_PROXY"], "http://aegis-egress-proxy:3128")
        self.assertEqual(config["env"]["HTTPS_PROXY"], "http://aegis-egress-proxy:3128")
        self.assertNotIn("egress_policy", config)

    def test_egress_policy_reserves_proxy_environment_variables(self):
        with self.assertRaisesRegex(ValueError, "proxy environment names are reserved"):
            self.request(config={
                "network_mode": "overlay",
                "egress_policy": {
                    "allow": [{"host": "api.example.com", "ports": [443]}],
                },
                "env": {"HTTP_PROXY": "http://attacker.invalid:3128"},
            })

    def test_egress_policy_requires_overlay_networking(self):
        with self.assertRaisesRegex(ValueError, "requires overlay networking"):
            self.request(config={
                "egress_policy": {
                    "allow": [{"host": "api.example.com", "ports": [443]}],
                },
            })

    def test_invalid_unhashable_readiness_and_restart_values_are_rejected(self):
        build = BuildRequest(
            scope="project-a",context_path=str(self.context),build_id="invalid-contract"
        )
        with self.assertRaisesRegex(ValueError,"readiness_probe"):
            DeploymentRequest(
                build=build,workload_id="web",node_id="node-a",generation=1,
                config={},readiness_probe=[],
            )
        with self.assertRaisesRegex(ValueError,"restart_policy"):
            DeploymentRequest(
                build=build,workload_id="web",node_id="node-a",generation=1,
                config={"restart_policy":[]},
            )

    def test_persistent_volume_mount_contract_is_normalized(self):
        request = self.request(config={
            "volumes": [{
                "volume_id": "database",
                "mount_path": "/var/lib/app",
                "read_only": True,
            }]
        })
        self.assertEqual(request.config["volumes"], [{
            "volume_id": "database",
            "mount_path": "/var/lib/app",
            "read_only": True,
        }])

    def test_invalid_persistent_volume_mounts_are_rejected(self):
        invalid = [
            [{"volume_id": "../escape", "mount_path": "/data"}],
            [{"volume_id": "db", "mount_path": "/"}],
            [{"volume_id": "db", "mount_path": "/data/../escape"}],
            [{"volume_id": "db", "mount_path": "/data", "read_only": "yes"}],
            [
                {"volume_id": "db-a", "mount_path": "/data"},
                {"volume_id": "db-b", "mount_path": "/data/nested"},
            ],
            [
                {"volume_id": "db-a", "mount_path": "/data"},
                {"volume_id": "db-a", "mount_path": "/cache"},
            ],
        ]
        for mounts in invalid:
            with self.subTest(mounts=mounts), self.assertRaises(ValueError):
                self.request(config={"volumes": mounts})

    def test_persistent_volume_deployment_is_pinned_to_volume_node(self):
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "volume-provider"), node_id="node-a"
        )
        try:
            provider.provision("project-a", "database", 1024 * 1024)
            service = DeploymentService(
                build_service=self.build_service,
                repository=self.state_repository,
                reconciliation=self.controller,
                local_node_id="node-a",
                current_controller=lambda: ("controller-a", 3),
                inbox_for_node=lambda node_id: self.inbox,
                clock=lambda: NOW,
                volume_provider=provider,
            )
            result = service.deploy(self.request(
                build_id="volume-build",
                node_id="auto",
                config={"volumes": [{
                    "volume_id": "database", "mount_path": "/var/lib/app"
                }]},
            ))
            self.assertEqual(
                result.status, DeploymentStatus.DISPATCHED,
                f"reason={result.reason!r}; deliveries={result.deliveries!r}; decision={result.decision!r}",
            )
            self.assertEqual(result.target_node_id, "node-a")
            desired = self.state_repository.load_snapshot("project-a").desired.resources
            self.assertEqual(desired[0].resource.metadata["node_id"], "node-a")
            self.assertEqual(desired[0].spec["config"]["volumes"][0]["read_only"], False)
        finally:
            provider.close()

    def test_persistent_volume_deployment_fails_closed_without_provider(self):
        request = self.request(config={"volumes": [{
            "volume_id": "database", "mount_path": "/var/lib/app"
        }]})
        with self.assertRaisesRegex(DeploymentError, "volume provider"):
            self.service.deploy(request)
        self.assertEqual(self.runner.calls, [])

    def test_persistent_volume_node_affinity_rejects_remote_target(self):
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "volume-provider"), node_id="node-a"
        )
        try:
            provider.provision("project-a", "database", 1024 * 1024)
            service = DeploymentService(
                build_service=self.build_service,
                repository=self.state_repository,
                reconciliation=self.controller,
                local_node_id="node-a",
                current_controller=lambda: ("controller-a", 3),
                inbox_for_node=lambda node_id: self.inbox,
                clock=lambda: NOW,
                volume_provider=provider,
            )
            request = self.request(
                build_id="remote-volume-build",
                node_id="node-b",
                config={"volumes": [{
                    "volume_id": "database", "mount_path": "/var/lib/app"
                }]},
            )
            with self.assertRaisesRegex(DeploymentError, "requested node"):
                service.deploy(request)
            self.assertEqual(self.runner.calls, [])
        finally:
            provider.close()

    def test_overlay_network_request_is_normalized_and_provider_runs_before_build(self):
        provider = SimpleNamespace(ensure_project_network=Mock())
        service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: self.inbox,
            clock=lambda: NOW,
            overlay_network_provider=provider,
        )
        request = self.request(config={
            "network_mode": "overlay",
            "ports": [{
                "container_port": 8080,
                "host_port": 8080,
                "host_ip": "0.0.0.0",
            }],
        })
        self.assertEqual(request.config["network_mode"], "overlay")
        self.assertEqual(request.config["ports"][0]["host_ip"], "0.0.0.0")
        service.deploy(request)
        provider.ensure_project_network.assert_called_once_with("project-a")
        self.assertTrue(self.runner.calls)

    def test_overlay_network_requires_provider_before_build(self):
        request = self.request(config={"network_mode": "overlay"})
        with self.assertRaisesRegex(DeploymentError, "overlay network provider"):
            self.service.deploy(request)
        self.assertEqual(self.runner.calls, [])

    def test_ephemeral_storage_request_is_normalized_and_validated(self):
        request = self.request(config={"ephemeral_storage_mb": 512})
        self.assertEqual(request.config["ephemeral_storage_mb"], 512)
        for value in (True, -1, 1.5, "512"):
            with self.subTest(value=value), self.assertRaisesRegex(
                ValueError, "ephemeral_storage_mb"
            ):
                self.request(config={"ephemeral_storage_mb": value})

    def test_deployment_rejects_secret_refs_without_a_secret_store_before_build(self):
        request=self.request(config={
            "secret_refs":{"DATABASE_PASSWORD":{"secret_id":"secret-1","version":1}}
        })
        with self.assertRaisesRegex(DeploymentError,"no secret store"):
            self.service.deploy(request)
        self.assertEqual(self.runner.calls,[])
        self.assertEqual(self.state_repository.load_snapshot("project-a").desired.resources,())

    def test_deployment_validates_secret_refs_before_build(self):
        calls=[]
        service=DeploymentService(
            build_service=self.build_service,repository=self.state_repository,
            reconciliation=self.controller,local_node_id="node-a",
            current_controller=lambda:("controller-a",3),
            inbox_for_node=lambda node:self.inbox,clock=lambda:NOW,
            secret_validator=lambda scope,refs:calls.append((scope,dict(refs))),
        )
        result=service.deploy(self.request(config={
            "secret_refs":{"DATABASE_PASSWORD":{"secret_id":"secret-1","version":2}}
        }))
        self.assertEqual(result.status,DeploymentStatus.DISPATCHED)
        self.assertEqual(calls[0][0],"project-a")
        self.assertEqual(calls[0][1]["DATABASE_PASSWORD"]["version"],2)

    def test_deployment_accepts_version_pinned_secret_references(self):
        request=self.request(config={
            "secret_refs":{
                "DATABASE_PASSWORD":{"secret_id":"secret-123","version":2}
            }
        })
        self.assertEqual(request.config["secret_refs"],{
            "DATABASE_PASSWORD":{"secret_id":"secret-123","version":2}
        })
        self.assertNotIn("DATABASE_PASSWORD",request.config["env"])

    def test_deployment_rejects_invalid_or_conflicting_secret_references(self):
        invalid=[
            {"secret_refs":{"bad/name":{"secret_id":"secret-1","version":1}}},
            {"secret_refs":{"PASSWORD":{"secret_id":"secret-1","version":0}}},
            {"secret_refs":{"PASSWORD":{"secret_id":"secret-1","version":True}}},
            {
                "env":{"PASSWORD":"plaintext"},
                "secret_refs":{"PASSWORD":{"secret_id":"secret-1","version":1}},
            },
        ]
        for config in invalid:
            with self.subTest(config=config), self.assertRaises(ValueError):
                self.request(config=config)

    def test_deployment_rejects_unsupported_resource_contract_version(self):
        with self.assertRaisesRegex(ValueError, "unsupported workload resource contract"):
            self.request(resource_contract_version="2.0")

    def test_deployment_normalizes_isolated_network_defaults(self):
        request = self.request(config={"memory_mb":256})
        self.assertEqual(request.config["network_mode"],"isolated")
        self.assertEqual(request.config["ports"],[])
        self.assertEqual(request.config["cpu_millis"],1000)
        self.assertEqual(request.config["memory_mb"],256)

    def test_project_network_and_loopback_port_mapping_are_validated(self):
        request = self.request(config={
            "network_mode":"project",
            "ports":[{"container_port":8080,"host_port":18080,"protocol":"tcp"}],
        })
        self.assertEqual(request.config["network_mode"],"project")
        self.assertEqual(request.config["ports"],[
            {"container_port":8080,"host_port":18080,"protocol":"tcp","host_ip":"127.0.0.1"}
        ])

    def test_port_mappings_are_rejected_for_isolated_networks(self):
        with self.assertRaisesRegex(ValueError,"requires project or overlay networking"):
            self.request(config={
                "ports":[{"container_port":8080,"host_port":18080}]
            })

    def test_invalid_and_duplicate_port_mappings_are_rejected(self):
        invalid = [
            [{"container_port":0,"host_port":18080}],
            [{"container_port":8080,"host_port":70000}],
            [{"container_port":8080,"host_port":18080,"protocol":"icmp"}],
            [{"container_port":8080,"host_port":18080,"host_ip":"192.168.1.5"}],
            [{"container_port":8080,"host_port":18080,"host_ip":[]}],
            [
                {"container_port":8080,"host_port":18080},
                {"container_port":8081,"host_port":18080},
            ],
        ]
        for ports in invalid:
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                self.request(config={"network_mode":"project","ports":ports})

    def test_build_to_desired_state_to_node_command_is_integrated(self):
        result = self.service.deploy(self.request())
        self.assertEqual(result.status, DeploymentStatus.DISPATCHED)
        self.assertEqual(result.build.artifact_id, IMAGE_ID)
        self.assertEqual(result.decision.action, "START_WORKLOAD")
        self.assertEqual(result.decision.command.payload["artifact_id"], IMAGE_ID)
        self.assertEqual(
            result.decision.command.payload["readiness_probe"], "oci_healthcheck"
        )
        desired = self.state_repository.load_snapshot("project-a").desired.resources
        self.assertEqual(len(desired), 1)
        self.assertEqual(desired[0].spec["artifact_id"], IMAGE_ID)
        self.assertEqual(desired[0].spec["generation"], 1)
        self.assertEqual(len(self.inbox.pending()), 1)

    def test_node_agent_executes_deployment_command_after_dispatch(self):
        self.service.deploy(self.request())
        class Runtime:
            def __init__(self): self.calls=[]
            def start(self,*args): self.calls.append(("start",*args))
            def stop(self,*args): self.calls.append(("stop",*args))
            def restart(self,*args): self.calls.append(("restart",*args))
            def inspect(self,*args): return {}
        runtime=Runtime()
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=runtime,
            current_controller=lambda:("controller-a",3),
            desired_generation=lambda workload_id:1,
            clock=lambda:NOW,
        )
        results=agent.run_once()
        self.assertEqual(len(results),1)
        self.assertEqual(results[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(runtime.calls[0][0],"start")
        self.assertEqual(runtime.calls[0][-1]["artifact_id"],IMAGE_ID)

    def test_build_failure_does_not_mutate_desired_state_or_dispatch(self):
        self.runner.returncode = 17
        result = self.service.deploy(self.request())
        self.assertEqual(result.status, DeploymentStatus.BUILD_FAILED)
        self.assertEqual(self.state_repository.load_snapshot("project-a").desired.resources,())
        self.assertEqual(self.inbox.pending(),())

    def test_policy_denial_keeps_desired_state_but_does_not_dispatch(self):
        denied = ReconciliationController(
            self.state_repository, authorize=lambda *args: False, clock=lambda: NOW
        )
        service = DeploymentService(
            build_service=self.build_service, repository=self.state_repository,
            reconciliation=denied, local_node_id="node-a",
            current_controller=lambda:("controller-a",3),
            inbox_for_node=lambda node:self.inbox, clock=lambda:NOW,
        )
        result = service.deploy(self.request())
        self.assertEqual(result.status, DeploymentStatus.POLICY_BLOCKED)
        self.assertEqual(result.decision.action, "BLOCKED_POLICY")
        self.assertEqual(len(self.state_repository.load_snapshot("project-a").desired.resources),1)
        self.assertEqual(self.inbox.pending(),())

    def test_invalid_controller_identity_is_rejected_before_build(self):
        service = DeploymentService(
            build_service=self.build_service, repository=self.state_repository,
            reconciliation=self.controller, local_node_id="node-a",
            current_controller=lambda:("",0),
            inbox_for_node=lambda node:self.inbox, clock=lambda:NOW,
        )
        with self.assertRaisesRegex(DeploymentError,"active controller"):
            service.deploy(self.request())
        self.assertEqual(self.runner.calls,[])
        self.assertEqual(self.state_repository.load_snapshot("project-a").desired.resources,())

    def test_remote_target_is_rejected_before_local_build(self):
        with self.assertRaisesRegex(DeploymentError,"remote nodes"):
            self.service.deploy(self.request(node_id="node-b"))
        self.assertEqual(self.runner.calls,[])

    def test_deployment_generation_must_exceed_observed_only_generation(self):
        resource = ResourceRef(
            "web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}
        )
        self.state_repository.record_actual(ActualState(
            resources=(ResourceState(resource,{
                "generation":3,"runtime":"oci","artifact_id":IMAGE_ID,
                "config":{"cpu_millis":500,"memory_mb":256},
            }),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
        with self.assertRaisesRegex(DeploymentConflictError,"observed generation"):
            self.service.deploy(self.request(generation=3))
        self.assertEqual(self.runner.calls,[])

    def test_deployment_does_not_implicitly_adopt_external_workload(self):
        external = ResourceRef(
            "web","workload","local",Ownership.EXTERNAL,{"node_id":"node-a"}
        )
        self.state_repository.record_actual(ActualState(
            resources=(ResourceState(external,{"generation":1,"runtime":"oci"}),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
        with self.assertRaisesRegex(DeploymentConflictError,"cannot take ownership"):
            self.service.deploy(self.request(generation=2))
        self.assertEqual(self.runner.calls,[])

    def test_workload_id_collision_with_other_resource_type_is_rejected(self):
        collision = ResourceRef(
            "web","database","local",Ownership.AEGIS,{"node_id":"node-a"}
        )
        self.state_repository.replace_desired(DesiredState(
            resources=(ResourceState(collision,{"generation":1}),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
        with self.assertRaisesRegex(DeploymentConflictError,"collides"):
            self.service.deploy(self.request())
        self.assertEqual(self.runner.calls,[])

    def test_generation_cannot_move_backwards(self):
        self.service.deploy(self.request(generation=2))
        with self.assertRaisesRegex(DeploymentConflictError,"move backwards"):
            self.service.deploy(self.request(build_id="build-old",generation=1))
        self.assertEqual(len(self.runner.calls),1)

    def test_same_generation_cannot_change_workload_spec(self):
        self.service.deploy(self.request(generation=1))
        with self.assertRaisesRegex(DeploymentConflictError,"higher generation"):
            self.service.deploy(self.request(
                build_id="build-changed",generation=1,
                config={"cpu_millis":1000,"memory_mb":256},
            ))
        self.assertEqual(len(self.runner.calls),1)

    def test_deployment_preserves_other_desired_resources_in_scope(self):
        other = ResourceRef(
            "database","workload","local",Ownership.AEGIS,{"node_id":"node-a"}
        )
        self.state_repository.replace_desired(DesiredState(
            resources=(ResourceState(other,{"generation":1,"runtime":"oci"}),),
            scope="project-a",observed_at=NOW.isoformat(),
        ))
        result = self.service.deploy(self.request())
        self.assertEqual(result.status,DeploymentStatus.DISPATCHED)
        resources=self.state_repository.load_snapshot("project-a").desired.resources
        self.assertEqual({item.resource.resource_id for item in resources},{"database","web"})


    def test_remote_deployment_transfers_and_verifies_artifact_before_desired_state(self):
        remote_inbox = AgentCommandInbox(local_node_id="node-b")
        try:
            exports = []
            transfers = []

            def export_artifact(artifact_id, destination):
                Path(destination).write_bytes(b"verified-oci-archive")
                result = {
                    "artifact_id": artifact_id,
                    "archive_path": destination,
                    "size_bytes": len(b"verified-oci-archive"),
                    "archive_sha256": hashlib.sha256(b"verified-oci-archive").hexdigest(),
                }
                exports.append(result)
                return result

            def distribute(node_id, artifact_id, archive_path):
                transfers.append((node_id, artifact_id, Path(archive_path).read_bytes()))
                return SimpleNamespace(
                    node_id=node_id, artifact_id=artifact_id, imported=True
                )

            service = DeploymentService(
                build_service=self.build_service,
                repository=self.state_repository,
                reconciliation=self.controller,
                local_node_id="node-a",
                current_controller=lambda: ("controller-a", 3),
                inbox_for_node=lambda node_id: remote_inbox,
                clock=lambda: NOW,
                artifact_exporter=export_artifact,
                artifact_distributor=distribute,
            )
            result = service.deploy(self.request(node_id="node-b"))
            self.assertEqual(result.status, DeploymentStatus.DISPATCHED)
            self.assertEqual(len(exports), 1)
            self.assertEqual(
                transfers,
                [("node-b", IMAGE_ID, b"verified-oci-archive")],
            )
            self.assertEqual(len(remote_inbox.pending()), 1)
            desired = self.state_repository.load_snapshot("project-a").desired.resources
            self.assertEqual(desired[0].resource.metadata["node_id"], "node-b")
        finally:
            remote_inbox.close()

    def test_remote_deployment_does_not_change_desired_state_when_transfer_fails(self):
        remote_inbox = AgentCommandInbox(local_node_id="node-b")
        try:
            def export_artifact(artifact_id, destination):
                Path(destination).write_bytes(b"archive")
                return {
                    "artifact_id": artifact_id,
                    "archive_path": destination,
                    "size_bytes": 7,
                    "archive_sha256": hashlib.sha256(b"archive").hexdigest(),
                }

            def fail_distribution(node_id, artifact_id, archive_path):
                raise RuntimeError("remote node unavailable")

            service = DeploymentService(
                build_service=self.build_service,
                repository=self.state_repository,
                reconciliation=self.controller,
                local_node_id="node-a",
                current_controller=lambda: ("controller-a", 3),
                inbox_for_node=lambda node_id: remote_inbox,
                clock=lambda: NOW,
                artifact_exporter=export_artifact,
                artifact_distributor=fail_distribution,
            )
            result = service.deploy(self.request(node_id="node-b"))
            self.assertEqual(
                result.status, DeploymentStatus.ARTIFACT_DISTRIBUTION_FAILED
            )
            self.assertIsNone(result.desired_revision)
            self.assertEqual(
                self.state_repository.load_snapshot("project-a").desired.resources, ()
            )
            self.assertEqual(remote_inbox.pending(), ())
        finally:
            remote_inbox.close()

    def test_remote_deployment_requires_export_and_distribution_capabilities(self):
        with self.assertRaisesRegex(DeploymentError, "artifact export"):
            self.service.deploy(self.request(node_id="node-b"))
        self.assertEqual(self.runner.calls, [])


    def test_remote_deployment_rejects_unavailable_gateway_before_build(self):
        service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: self.inbox,
            clock=lambda: NOW,
            artifact_exporter=lambda artifact_id, destination: {},
            artifact_distributor=lambda node_id, artifact_id, path: None,
            artifact_distribution_available=lambda: False,
        )
        with self.assertRaisesRegex(DeploymentError, "artifact export"):
            service.deploy(self.request(node_id="node-b"))
        self.assertEqual(self.runner.calls, [])


    def test_automatic_placement_selects_trusted_online_node_with_capacity(self):
        registry = NodeRegistry()
        fingerprint = "node-b-fingerprint"
        registry.register(
            fingerprint,
            NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=4096, disk_gb=100, runtimes=("oci",),
            ),
            node_id="node-b",
        )
        registry.approve("node-b")
        registry.heartbeat("node-b", identity_fingerprint=fingerprint)
        scheduler = DeterministicScheduler(registry)
        remote_inbox = AgentCommandInbox(local_node_id="node-b")

        def export_artifact(artifact_id, destination):
            archive_bytes = b"auto-placement-image"
            Path(destination).write_bytes(archive_bytes)
            return {
                "artifact_id": artifact_id,
                "archive_path": destination,
                "size_bytes": len(archive_bytes),
                "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
            }

        service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: remote_inbox,
            clock=lambda: NOW,
            artifact_exporter=export_artifact,
            artifact_distributor=lambda node_id, artifact_id, path: SimpleNamespace(
                node_id=node_id, artifact_id=artifact_id, imported=True
            ),
            placement_scheduler=scheduler,
        )
        try:
            result = service.deploy(self.request(node_id="auto"))
            self.assertEqual(result.status, DeploymentStatus.DISPATCHED)
            self.assertEqual(result.target_node_id, "node-b")
            self.assertEqual(scheduler.assigned_node("project-a:web"), "node-b")
            desired = self.state_repository.load_snapshot("project-a").desired.resources
            self.assertEqual(desired[0].resource.metadata["node_id"], "node-b")
        finally:
            remote_inbox.close()

    def test_placement_reservations_rehydrate_from_durable_desired_state_after_restart(self):
        registry = NodeRegistry()
        fingerprint = "node-b-restart-fingerprint"
        registry.register(
            fingerprint,
            NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=4096, disk_gb=100, runtimes=("oci",),
            ),
            node_id="node-b",
        )
        registry.approve("node-b")
        registry.heartbeat("node-b", identity_fingerprint=fingerprint)
        remote_inbox = AgentCommandInbox(local_node_id="node-b")
        state_path = self.root / "durable-placement-state.sqlite"
        repository = SQLiteStateRepository(str(state_path))

        def export_artifact(artifact_id, destination):
            archive_bytes = b"restart-placement-image"
            Path(destination).write_bytes(archive_bytes)
            return {
                "artifact_id": artifact_id,
                "archive_path": destination,
                "size_bytes": len(archive_bytes),
                "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
            }

        try:
            first_scheduler = DeterministicScheduler(registry)
            first_controller = ReconciliationController(
                repository,
                authorize=lambda resource, operation, kind: True,
                clock=lambda: NOW,
            )
            first_service = DeploymentService(
                build_service=self.build_service,
                repository=repository,
                reconciliation=first_controller,
                local_node_id="node-a",
                current_controller=lambda: ("controller-a", 3),
                inbox_for_node=lambda node_id: remote_inbox,
                clock=lambda: NOW,
                artifact_exporter=export_artifact,
                artifact_distributor=lambda node_id, artifact_id, path: SimpleNamespace(
                    node_id=node_id, artifact_id=artifact_id, imported=True
                ),
                placement_scheduler=first_scheduler,
            )
            first = first_service.deploy(self.request(node_id="auto"))
            self.assertEqual(first.target_node_id, "node-b")
            self.assertEqual(first_scheduler.assigned_node("project-a:web"), "node-b")

            # Simulate a controller process restart: close and reopen the durable
            # desired-state database, then construct a fresh empty placement scheduler.
            repository.close()
            repository = SQLiteStateRepository(str(state_path))
            restarted_scheduler = DeterministicScheduler(registry)
            restarted_service = DeploymentService(
                build_service=self.build_service,
                repository=repository,
                reconciliation=ReconciliationController(
                    repository,
                    authorize=lambda resource, operation, kind: True,
                    clock=lambda: NOW,
                ),
                local_node_id="node-a",
                current_controller=lambda: ("controller-a", 4),
                inbox_for_node=lambda node_id: remote_inbox,
                clock=lambda: NOW,
                artifact_exporter=export_artifact,
                artifact_distributor=lambda node_id, artifact_id, path: SimpleNamespace(
                    node_id=node_id, artifact_id=artifact_id, imported=True
                ),
                placement_scheduler=restarted_scheduler,
            )
            restarted_service._restore_placement_reservations()
            self.assertEqual(
                restarted_scheduler.assigned_node("project-a:web"), "node-b"
            )
            with self.assertRaisesRegex(RuntimeError, "no eligible node"):
                restarted_scheduler.placement(WorkloadSpec(
                    "project-a:oversized",
                    cpu_cores=4,
                    memory_mb=4096,
                    runtimes=("oci",),
                ))
        finally:
            repository.close()
            remote_inbox.close()

    def test_startup_removes_only_stale_controller_artifact_export_workspaces(self):
        workspace = self.root / "artifact-exports"
        workspace.mkdir()
        stale = workspace / "aegis-artifact-transfer-stale"
        fresh = workspace / "aegis-artifact-transfer-fresh"
        unrelated = workspace / "operator-data"
        stale.mkdir()
        fresh.mkdir()
        unrelated.mkdir()
        (stale / "artifact.tar").write_bytes(b"abandoned")
        (fresh / "artifact.tar").write_bytes(b"active")
        old = NOW.timestamp() - 7200
        os.utime(stale, (old, old))

        service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: self.inbox,
            clock=lambda: NOW,
            artifact_workspace_dir=str(workspace),
            artifact_workspace_max_age_seconds=3600,
        )
        self.assertEqual(service.artifact_workspace_dir, str(workspace.resolve()))
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())
        self.assertTrue(unrelated.exists())
        self.assertEqual(
            service.cleanup_stale_artifact_exports(), ()
        )

    def test_automatic_placement_fails_before_build_when_capacity_is_insufficient(self):
        registry = NodeRegistry()
        registry.register(
            "small-node",
            NodeCapabilities(
                operating_system="linux", cpu_cores=1, memory_mb=128,
                disk_gb=10, runtimes=("oci",),
            ),
            node_id="small-node",
        )
        registry.approve("small-node")
        registry.heartbeat("small-node", identity_fingerprint="small-node")
        service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: self.inbox,
            clock=lambda: NOW,
            artifact_exporter=lambda artifact_id, destination: {},
            artifact_distributor=lambda node_id, artifact_id, path: None,
            placement_scheduler=DeterministicScheduler(registry),
        )
        with self.assertRaisesRegex(DeploymentError, "no trusted ONLINE node"):
            service.deploy(self.request(
                node_id="auto",
                config={"cpu_millis": 2500, "memory_mb": 1024},
            ))
        self.assertEqual(self.runner.calls, [])


    def test_existing_workload_is_not_automatically_migrated_from_offline_node(self):
        registry = NodeRegistry()
        registry.register(
            "node-b-fingerprint",
            NodeCapabilities(
                operating_system="linux", architecture="x86_64",
                cpu_cores=4, memory_mb=4096, disk_gb=100, runtimes=("oci",),
            ),
            node_id="node-b",
        )
        registry.approve("node-b")
        registry.heartbeat("node-b", identity_fingerprint="node-b-fingerprint")
        scheduler = DeterministicScheduler(registry)
        remote_inbox = AgentCommandInbox(local_node_id="node-b")

        def export_artifact(artifact_id, destination):
            data = b"image"
            Path(destination).write_bytes(data)
            return {
                "artifact_id": artifact_id, "archive_path": destination,
                "size_bytes": len(data),
                "archive_sha256": hashlib.sha256(data).hexdigest(),
            }

        service = DeploymentService(
            build_service=self.build_service,
            repository=self.state_repository,
            reconciliation=self.controller,
            local_node_id="node-a",
            current_controller=lambda: ("controller-a", 3),
            inbox_for_node=lambda node_id: remote_inbox,
            clock=lambda: NOW,
            artifact_exporter=export_artifact,
            artifact_distributor=lambda node_id, artifact_id, path: SimpleNamespace(
                node_id=node_id, artifact_id=artifact_id, imported=True
            ),
            placement_scheduler=scheduler,
        )
        try:
            first = service.deploy(self.request(node_id="auto"))
            self.assertEqual(first.target_node_id, "node-b")
            registry.mark_offline("node-b")
            self.runner.calls.clear()
            with self.assertRaisesRegex(DeploymentError, "automatic node-loss failover is disabled"):
                service.deploy(self.request(
                    build_id="build-after-node-loss", generation=2, node_id="auto"
                ))
            self.assertEqual(self.runner.calls, [])
        finally:
            remote_inbox.close()

    def test_distinct_instance_ids_allow_blue_green_desired_state_for_one_logical_workload(self):
        first = self.service.deploy(self.request(build_id="blue-build", generation=1))
        candidate = self.service.deploy(self.request(
            build_id="green-build", generation=2,
            instance_id="web-rollout-green-node-b",
        ))
        self.assertEqual(first.status, DeploymentStatus.DISPATCHED)
        self.assertEqual(candidate.status, DeploymentStatus.DISPATCHED)
        desired = self.state_repository.load_snapshot("project-a").desired.resources
        by_id = {item.resource.resource_id: item for item in desired}
        self.assertEqual(set(by_id), {"web", "web-rollout-green-node-b"})
        self.assertEqual(
            by_id["web-rollout-green-node-b"].resource.metadata["logical_workload_id"],
            "web",
        )

    def test_remove_workload_removes_exact_instance_and_dispatches_stop(self):
        self.service.deploy(self.request(build_id="blue-build", generation=1))
        self.service.deploy(self.request(
            build_id="green-build", generation=2,
            instance_id="web-rollout-green-node-b",
        ))
        candidate_ref = ResourceRef(
            "web-rollout-green-node-b", "workload", "local", Ownership.AEGIS,
            {"node_id": "node-a", "logical_workload_id": "web"},
        )
        self.state_repository.record_actual(ActualState(
            resources=(ResourceState(candidate_ref, {
                "generation": 2, "runtime": "oci", "status": "running",
            }),), scope="project-a", observed_at=NOW.isoformat(),
        ))
        deliveries = self.service.remove_workload(
            "project-a", "web-rollout-green-node-b",
            expected_generation=2, expected_node_id="node-a",
        )
        desired_ids = {
            item.resource.resource_id
            for item in self.state_repository.load_snapshot("project-a").desired.resources
        }
        self.assertEqual(desired_ids, {"web"})
        self.assertEqual(len(deliveries), 1)
        self.assertEqual(deliveries[0].status, "DELIVERED")

    def test_instance_id_rejects_unsafe_values(self):
        with self.assertRaisesRegex(ValueError, "instance_id"):
            self.request(instance_id="../escape")


if __name__ == "__main__":
    unittest.main()
