import json
import unittest
from datetime import datetime, timedelta, timezone
from subprocess import CompletedProcess

from control_plane.agent_commands import AgentCommandInbox
from control_plane.contracts import Ownership, ResourceRef
from control_plane.node_agent import DockerCLIAdapter, NodeAgent
from control_plane.remote_agent_transport import (
    HeartbeatEnvelopeSigner, NodeHeartbeat, NodeHeartbeatReceiver,
)
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider, ReplayGuard
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository

NOW=datetime(2026,12,21,18,0,tzinfo=timezone.utc)

def actual(resource_id,node_id,generation=1):
    return ResourceState(
        ResourceRef(resource_id,"workload","local",Ownership.AEGIS,{"node_id":node_id}),
        {"generation":generation,"runtime":"oci","status":"running"},
    )

class TestNodeHeartbeatAndActualState(unittest.TestCase):
    def setUp(self):
        self.repository=SQLiteStateRepository()
        self.repository.replace_desired(DesiredState(scope="project-a",observed_at=NOW.isoformat()))
    def tearDown(self): self.repository.close()

    def test_merge_actual_for_node_preserves_other_nodes_and_removes_retired_workloads(self):
        self.repository.record_actual(ActualState((actual("worker-b","node-b"),),
            scope="project-a",observed_at=NOW.isoformat()))
        self.repository.merge_actual_for_node(
            "project-a","node-a",(actual("web-a","node-a"),),
            observed_at=NOW.isoformat(),
        )
        snapshot=self.repository.load_snapshot("project-a")
        self.assertEqual({r.resource.resource_id for r in snapshot.actual.resources},{"worker-b","web-a"})
        self.repository.merge_actual_for_node(
            "project-a","node-a",(),observed_at=(NOW+timedelta(seconds=5)).isoformat(),
        )
        snapshot=self.repository.load_snapshot("project-a")
        self.assertEqual({r.resource.resource_id for r in snapshot.actual.resources},{"worker-b"})

    def test_signed_heartbeat_updates_actual_state_and_persists_node_sequence(self):
        self.repository.record_actual(ActualState((actual("worker-b","node-b"),),
            scope="project-a",observed_at=NOW.isoformat()))
        credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(credential)
        receiver=NodeHeartbeatReceiver(
            repository=self.repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        signer=HeartbeatEnvelopeSigner()
        heartbeat=NodeHeartbeat(
            node_id="node-a",sent_at=NOW.isoformat(),
            capabilities=("oci","python"),health={
                "cpu_percent":12.5,
                "resource_usage": {
                    "cpu_count": 4,
                    "cpu_load_1m": 0.25,
                    "memory_total_mb": 8192,
                    "memory_available_mb": 4096,
                    "disk_total_gb": 100.0,
                    "disk_available_gb": 60.0,
                    "observed_at": NOW.isoformat(),
                    "workloads": [{
                        "container_id": "container-1",
                        "node_id": "node-a",
                        "scope": "project-a",
                        "workload_id": "web",
                        "generation": 3,
                        "cpu_percent": 12.5,
                        "memory_used_bytes": 64 * 1024**2,
                        "memory_limit_bytes": 512 * 1024**2,
                        "pids": 4,
                        "block_read_bytes": 1024,
                        "block_write_bytes": 2048,
                    }],
                },
            },
            actual_states=(ActualState((actual("web-a","node-a"),),
                scope="project-a",observed_at=NOW.isoformat()),),
        )
        envelope=signer.sign(
            heartbeat,credential,nonce="nonce-1",message_id="message-1",sequence=1
        )
        receipt=receiver.receive(envelope)
        self.assertTrue(receipt.accepted)
        self.assertEqual(receipt.sequence,1)
        resources=self.repository.load_snapshot("project-a").actual.resources
        self.assertEqual({r.resource.resource_id for r in resources},{"worker-b","web-a"})
        record=self.repository.node_heartbeats()[0]
        self.assertEqual(record["sequence"],1)
        self.assertEqual(record["health"]["cpu_percent"],12.5)
        self.assertEqual(record["health"]["resource_usage"]["memory_available_mb"],4096)
        self.assertEqual(record["health"]["resource_usage"]["workloads"][0]["workload_id"],"web")

    def test_malformed_resource_usage_is_rejected(self):
        credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(credential)
        receiver=NodeHeartbeatReceiver(
            repository=self.repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        heartbeat=NodeHeartbeat(
            node_id="node-a",
            sent_at=NOW.isoformat(),
            health={"resource_usage": {
                "cpu_count": 0,
                "cpu_load_1m": 0.1,
                "memory_total_mb": 4096,
                "memory_available_mb": 1024,
                "disk_total_gb": 100.0,
                "disk_available_gb": 50.0,
                "observed_at": NOW.isoformat(),
            }},
        )
        envelope=HeartbeatEnvelopeSigner().sign(
            heartbeat,credential,nonce="bad-resource",message_id="bad-resource",sequence=1
        )
        with self.assertRaisesRegex(ValueError,"cpu_count"):
            receiver.receive(envelope)

    def test_malformed_per_workload_resource_usage_is_rejected(self):
        credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(credential)
        receiver=NodeHeartbeatReceiver(
            repository=self.repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        heartbeat=NodeHeartbeat(
            node_id="node-a",
            sent_at=NOW.isoformat(),
            health={"resource_usage": {
                "cpu_count": 4,
                "cpu_load_1m": 0.1,
                "memory_total_mb": 4096,
                "memory_available_mb": 1024,
                "disk_total_gb": 100.0,
                "disk_available_gb": 50.0,
                "observed_at": NOW.isoformat(),
                "workloads": [{
                    "container_id": "container-1",
                    "node_id": "node-a",
                    "scope": "project-a",
                    "workload_id": "web",
                    "generation": 1,
                    "cpu_percent": float("nan"),
                    "memory_used_bytes": 2048,
                    "memory_limit_bytes": 1024,
                    "pids": 1,
                    "block_read_bytes": 0,
                    "block_write_bytes": 0,
                }],
            }},
        )
        envelope=HeartbeatEnvelopeSigner().sign(
            heartbeat,credential,nonce="bad-workload-resource",message_id="bad-workload-resource",sequence=1
        )
        with self.assertRaisesRegex(ValueError,"cpu_percent"):
            receiver.receive(envelope)

    def test_per_workload_resource_identity_must_match_authenticated_node(self):
        credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(credential)
        receiver=NodeHeartbeatReceiver(
            repository=self.repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        workload = {
            "container_id": "container-1",
            "node_id": "node-b",
            "scope": "project-a",
            "workload_id": "web",
            "generation": 1,
            "cpu_percent": 1.0,
            "memory_used_bytes": 1024,
            "memory_limit_bytes": 4096,
            "pids": 1,
            "block_read_bytes": 0,
            "block_write_bytes": 0,
        }
        heartbeat=NodeHeartbeat(
            node_id="node-a",
            sent_at=NOW.isoformat(),
            health={"resource_usage": {
                "cpu_count": 4,
                "cpu_load_1m": 0.1,
                "memory_total_mb": 4096,
                "memory_available_mb": 1024,
                "disk_total_gb": 100.0,
                "disk_available_gb": 50.0,
                "observed_at": NOW.isoformat(),
                "workloads": [workload],
            }},
        )
        envelope=HeartbeatEnvelopeSigner().sign(
            heartbeat,credential,nonce="mismatched-node",message_id="mismatched-node",sequence=1
        )
        with self.assertRaisesRegex(ValueError,"does not match heartbeat identity"):
            receiver.receive(envelope)

    def test_next_heartbeat_removes_node_workload_missing_from_observation(self):
        credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(credential)
        receiver=NodeHeartbeatReceiver(
            repository=self.repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        signer=HeartbeatEnvelopeSigner()
        first=NodeHeartbeat(
            "node-a",NOW.isoformat(),actual_states=(
                ActualState((actual("web-a","node-a"),),scope="project-a",observed_at=NOW.isoformat()),
            ),
        )
        receiver.receive(signer.sign(first,credential,nonce="n1",message_id="m1",sequence=1))
        second=NodeHeartbeat(
            "node-a",(NOW+timedelta(seconds=5)).isoformat(),actual_states=(),
        )
        receiver.clock=lambda:NOW+timedelta(seconds=5)
        receiver.receive(signer.sign(second,credential,nonce="n2",message_id="m2",sequence=2))
        self.assertEqual(self.repository.load_snapshot("project-a").actual.resources,())

    def test_heartbeat_sequence_and_timestamp_must_advance_monotonically(self):
        self.assertTrue(self.repository.record_node_heartbeat(
            "node-a",sequence=2,sent_at=NOW.isoformat(),now=NOW
        ))
        self.assertFalse(self.repository.record_node_heartbeat(
            "node-a",sequence=2,sent_at=NOW.isoformat(),now=NOW
        ))
        with self.assertRaisesRegex(ValueError,"timestamp did not advance"):
            self.repository.record_node_heartbeat(
                "node-a",sequence=3,
                sent_at=(NOW-timedelta(seconds=1)).isoformat(),now=NOW,
            )
        with self.assertRaisesRegex(ValueError,"stale heartbeat sequence"):
            self.repository.record_node_heartbeat(
                "node-a",sequence=1,sent_at=NOW.isoformat(),now=NOW,
            )

    def test_heartbeat_cannot_report_another_nodes_workload(self):
        credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(credential)
        receiver=NodeHeartbeatReceiver(
            repository=self.repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        heartbeat=NodeHeartbeat(
            node_id="node-a",sent_at=NOW.isoformat(),
            actual_states=(ActualState((actual("workload-b","node-b"),),
                scope="project-a",observed_at=NOW.isoformat()),),
        )
        envelope=HeartbeatEnvelopeSigner().sign(
            heartbeat,credential,nonce="nonce",message_id="message",sequence=1
        )
        with self.assertRaisesRegex(PermissionError,"reporting node"):
            receiver.receive(envelope)

    def test_node_agent_builds_heartbeat_from_runtime_observations(self):
        class Runtime:
            def list_managed_workloads(self,node_id):
                return ({
                    "scope":"project-a","resource":actual("web-a",node_id).resource,
                    "spec":{"generation":1,"status":"running"},
                },)
            def start(self,*args): pass
            def stop(self,*args): pass
            def restart(self,*args): pass
            def inspect(self,*args): return {}
        inbox=AgentCommandInbox(local_node_id="node-a")
        try:
            agent=NodeAgent(
                node_id="node-a",inbox=inbox,runtime=Runtime(),
                current_controller=lambda:("controller-a",1),
                desired_generation=lambda workload:1,clock=lambda:NOW,
            )
            heartbeat=agent.build_heartbeat(capabilities=("oci",),health={"memory_mb":512})
            self.assertEqual(heartbeat.node_id,"node-a")
            self.assertEqual(heartbeat.actual_states[0].scope,"project-a")
            self.assertEqual(heartbeat.actual_states[0].resources[0].resource.resource_id,"web-a")
        finally:
            inbox.close()

    def test_docker_restart_starts_a_stopped_owned_container(self):
        name=DockerCLIAdapter._name("node-a","web",1)
        item={
            "Config":{"Labels":{
                "io.aegis.managed":"true","io.aegis.node":"node-a",
                "io.aegis.workload":"web","io.aegis.generation":"1",
            }},
            "State":{"Running":False},
        }
        calls=[]
        def runner(args,**kwargs):
            calls.append(args[1:])
            return CompletedProcess(args,0,stdout=json.dumps([item]) if args[1:3]==["container","inspect"] else "",stderr="")
        adapter=DockerCLIAdapter(executable="/fake/docker",runner=runner)
        adapter.restart("node-a","web",1)
        self.assertEqual(calls[1],["start",name])

    def test_docker_adapter_observes_only_owned_scoped_containers(self):
        inspected=[
            {
                "Config":{"Labels":{
                    "io.aegis.managed":"true","io.aegis.node":"node-a",
                    "io.aegis.scope":"project-a","io.aegis.workload":"web",
                    "io.aegis.generation":"2",
                    "io.aegis.readiness_probe":"oci_healthcheck",
                },"Image":"sha256:"+"a"*64,"Env":["APP_MODE=production"],
                    "Healthcheck":{"Test":["CMD","/health"]}},
                "Image":"sha256:"+"a"*64,
                "HostConfig":{"NanoCpus":500000000,"Memory":268435456,"RestartPolicy":{"Name":"always"}},
                "State":{"Status":"running","Running":True,"ExitCode":0,
                    "Health":{"Status":"healthy"},
                    "StartedAt":"2026-12-21T17:00:00Z","FinishedAt":""},
            },
            {
                "Config":{"Labels":{
                    "io.aegis.managed":"true","io.aegis.node":"node-b",
                    "io.aegis.scope":"project-a","io.aegis.workload":"other",
                    "io.aegis.generation":"1",
                }},
                "Image":"sha256:"+"b"*64,"State":{"Status":"running","Running":True},
            },
        ]
        def runner(args,**kwargs):
            if args[1:3]==["container","ls"]:
                return CompletedProcess(args,0,stdout="id-a\nid-b\n",stderr="")
            return CompletedProcess(args,0,stdout=json.dumps(inspected),stderr="")
        adapter=DockerCLIAdapter(executable="/fake/docker",runner=runner)
        observed=adapter.list_managed_workloads("node-a")
        self.assertEqual(len(observed),1)
        self.assertEqual(observed[0]["scope"],"project-a")
        self.assertEqual(observed[0]["resource"].resource_id,"web")
        self.assertEqual(observed[0]["spec"]["generation"],2)
        self.assertTrue(observed[0]["spec"]["_aegis_healthcheck_configured"])
        self.assertEqual(observed[0]["spec"]["_aegis_health_status"],"healthy")
        self.assertEqual(observed[0]["spec"]["readiness_probe"],"oci_healthcheck")
        self.assertEqual(observed[0]["spec"]["artifact_id"],"sha256:"+"a"*64)
        self.assertEqual(observed[0]["spec"]["config"]["cpu_millis"],500)
        self.assertEqual(observed[0]["spec"]["config"]["memory_mb"],256)
        self.assertEqual(observed[0]["spec"]["config"]["env"],{"APP_MODE":"production"})
        self.assertTrue(observed[0]["spec"]["_aegis_running"])

if __name__=="__main__": unittest.main()
