import json
import os
import stat
import tempfile
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

from control_plane.agent_commands import (
    AcknowledgementStatus, AgentCommand, AgentCommandInbox, AgentOperation,
)
from control_plane.docker_ingress_relay import DockerIngressRelayProvider
from control_plane.node_agent import DockerCLIAdapter, NodeAgent, NodeAgentService, RuntimeExecutionError
from tests.private_path_assertions import assert_private_path

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)

class FakeRuntime:
    def __init__(self): self.calls = []
    def start(self, *args): self.calls.append(("start", *args))
    def stop(self, *args): self.calls.append(("stop", *args))
    def restart(self, *args): self.calls.append(("restart", *args))
    def inspect(self, *args):
        self.calls.append(("inspect", *args))
        return {"exists": True, "running": True}

class TestNodeAgent(unittest.TestCase):
    def setUp(self):
        self.inbox = AgentCommandInbox(local_node_id="node-a")
        self.runtime = FakeRuntime()
        self.agent = NodeAgent(
            node_id="node-a", inbox=self.inbox, runtime=self.runtime,
            current_controller=lambda: ("controller-a", 4),
            desired_generation=lambda workload: 3, clock=lambda: NOW,
        )
    def tearDown(self): self.inbox.close()
    def enqueue(self, operation=AgentOperation.START_WORKLOAD, **overrides):
        values = dict(
            target_node_id="node-a", workload_id="web", workload_generation=3,
            operation=operation, controller_id="controller-a", controller_epoch=4,
            idempotency_key="idem-"+operation.value, correlation_id="trace-"+operation.value,
            issued_at=(NOW-timedelta(seconds=2)).isoformat(),
            deadline=(NOW+timedelta(minutes=1)).isoformat(),
            payload={"artifact_id":"sha256:"+"a"*64,"runtime":"oci"} if operation == AgentOperation.START_WORKLOAD else {},
            command_id="cmd-"+operation.value,
        )
        values.update(overrides)
        return self.inbox.accept(
            AgentCommand(**values), current_controller_id="controller-a",
            current_controller_epoch=4, now=NOW,
        )
    def test_executes_start_and_persists_success(self):
        self.enqueue()
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(self.runtime.calls[0][0],"start")
        self.assertEqual(self.inbox.pending(),())
    def test_rechecks_controller_fence(self):
        self.enqueue()
        self.agent.current_controller=lambda:("controller-a",5)
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.REJECTED)
        self.assertEqual(self.runtime.calls,[])
    def test_scoped_generation_lookup_is_used_for_same_workload_id(self):
        calls=[]
        self.enqueue(payload={
            "scope":"project-b","artifact_id":"sha256:"+"a"*64,"runtime":"oci"
        })
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload: (_ for _ in ()).throw(
                AssertionError("unscoped lookup must not be used")
            ),
            desired_generation_for_scope=lambda workload,scope: (
                calls.append((workload,scope)) or 3
            ),
            clock=lambda:NOW,
        )
        result=agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(calls,[("web","project-b")])

    def test_stale_generation_in_one_scope_does_not_use_another_scope(self):
        self.enqueue(payload={
            "scope":"project-b","artifact_id":"sha256:"+"a"*64,"runtime":"oci"
        })
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:3,
            desired_generation_for_scope=lambda workload,scope: (
                2 if scope=="project-b" else 3
            ),
            clock=lambda:NOW,
        )
        result=agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.REJECTED)
        self.assertEqual(self.runtime.calls,[])

    def test_node_resolves_project_secret_refs_only_at_execution_time(self):
        refs={"DB_PASSWORD":{"secret_id":"secret-1","version":2}}
        self.enqueue(payload={
            "scope":"project-a",
            "artifact_id":"sha256:"+"a"*64,
            "runtime":"oci",
            "config":{"secret_refs":refs},
        })
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:3,
            desired_generation_for_scope=lambda workload,scope:3,
            secret_resolver=lambda scope,requested: {
                "DB_PASSWORD":"resolved-secret"
            },
            clock=lambda:NOW,
        )
        result=agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        execution_payload=self.runtime.calls[0][-1]
        self.assertEqual(execution_payload["secret_values"],{
            "DB_PASSWORD":"resolved-secret"
        })
        persisted=self.inbox.get("cmd-START_WORKLOAD")["payload"]
        self.assertNotIn("secret_values",persisted)
        self.assertNotIn("resolved-secret",json.dumps(persisted))

    def test_secret_refs_fail_closed_without_node_secret_resolver(self):
        self.enqueue(payload={
            "scope":"project-a",
            "artifact_id":"sha256:"+"a"*64,
            "runtime":"oci",
            "config":{"secret_refs":{
                "DB_PASSWORD":{"secret_id":"secret-1","version":1}
            }},
        })
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.FAILED)
        self.assertEqual(self.runtime.calls,[])

    def test_secret_resolver_rejects_multiline_environment_values(self):
        self.enqueue(payload={
            "scope":"project-a",
            "artifact_id":"sha256:"+"a"*64,
            "runtime":"oci",
            "config":{"secret_refs":{
                "DB_PASSWORD":{"secret_id":"secret-1","version":1}
            }},
        })
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:3,
            secret_resolver=lambda scope,refs:{"DB_PASSWORD":"first\nsecond"},
            clock=lambda:NOW,
        )
        result=agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.FAILED)
        self.assertEqual(self.runtime.calls,[])

    def test_rechecks_desired_generation(self):
        self.enqueue()
        self.agent.desired_generation=lambda workload:4
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.REJECTED)
        self.assertEqual(self.runtime.calls,[])
    def test_rejects_expired_command_before_execution(self):
        self.enqueue()
        self.agent.clock=lambda:NOW+timedelta(minutes=2)
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.REJECTED)
        self.assertEqual(self.runtime.calls,[])
    def test_runtime_failure_is_acknowledged(self):
        class Broken(FakeRuntime):
            def start(self,*args): raise RuntimeError("runtime unavailable")
        self.agent.runtime=Broken()
        self.enqueue()
        self.assertEqual(self.agent.run_once()[0].status,AcknowledgementStatus.FAILED)
    def test_dispatches_all_allowlisted_operations(self):
        self.enqueue(AgentOperation.STOP_WORKLOAD, workload_generation=2)
        for op in (AgentOperation.RESTART_WORKLOAD,AgentOperation.INSPECT_WORKLOAD):
            self.enqueue(op)
        results=self.agent.run_once()
        self.assertEqual(len(results),3)
        self.assertEqual({x[0] for x in self.runtime.calls},{"stop","restart","inspect"})
    def test_stop_cannot_terminate_current_desired_generation(self):
        self.enqueue(AgentOperation.STOP_WORKLOAD)
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.REJECTED)
        self.assertEqual(self.runtime.calls,[])

    def test_stop_is_allowed_for_future_candidate_when_previous_generation_is_desired(self):
        self.enqueue(AgentOperation.STOP_WORKLOAD, workload_generation=4)
        self.agent.desired_generation=lambda workload:3
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(self.runtime.calls[0][0],"stop")

    def test_stop_is_allowed_after_workload_is_removed_from_desired_state(self):
        self.enqueue(AgentOperation.STOP_WORKLOAD)
        self.agent.desired_generation=lambda workload:None
        result=self.agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(self.runtime.calls[0][0],"stop")

    def test_agent_recovers_command_after_previous_worker_lease_expires(self):
        self.enqueue()
        self.inbox.claim_pending("crashed-worker",lease_seconds=5,now=NOW)
        recovered=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:3,
            clock=lambda:NOW+timedelta(seconds=6),
            worker_id="recovery-worker",claim_lease_seconds=5,
        )
        result=recovered.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(self.runtime.calls[0][0],"start")
        self.assertEqual(self.inbox.pending(),())

    def test_node_agent_reports_terminal_acknowledgement_to_sink(self):
        self.enqueue()
        sent=[]
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:3,clock=lambda:NOW,
            acknowledgement_sink=sent.append,
        )
        result=agent.run_once()
        self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(len(sent),1)
        self.assertEqual(sent[0].command_id,"cmd-START_WORKLOAD")
        self.assertEqual(self.inbox.unreported_acknowledgements(now=NOW),())

    def test_failed_ack_delivery_is_retried_after_persisted_backoff(self):
        self.enqueue()
        current=[NOW]
        attempts=[]
        def sink(ack):
            attempts.append(ack)
            if len(attempts)==1:
                raise RuntimeError("control plane offline")
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=self.runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:3,clock=lambda:current[0],
            acknowledgement_sink=sink,
        )
        agent.run_once()
        self.assertEqual(len(attempts),1)
        current[0]=NOW+timedelta(milliseconds=500)
        self.assertEqual(agent.flush_acknowledgements(),0)
        current[0]=NOW+timedelta(seconds=2)
        self.assertEqual(agent.flush_acknowledgements(),1)
        self.assertEqual(len(attempts),2)
        self.assertEqual(self.inbox.unreported_acknowledgements(now=current[0]),())

    def test_reentrant_worker_does_not_duplicate_batch(self):
        self.enqueue()
        self.agent._lock.acquire()
        try: self.assertEqual(self.agent.run_once(),())
        finally: self.agent._lock.release()

    def test_remote_agent_uses_inbox_generation_fence_by_default(self):
        payload_v1 = {
            "scope": "project-a",
            "artifact_id": "sha256:" + "a" * 64,
            "runtime": "oci",
        }
        payload_v2 = {
            "scope": "project-a",
            "artifact_id": "sha256:" + "b" * 64,
            "runtime": "oci",
        }
        self.enqueue(
            workload_generation=1, payload=payload_v1,
            command_id="remote-old", idempotency_key="remote-old",
        )
        self.enqueue(
            workload_generation=2, payload=payload_v2,
            command_id="remote-new", idempotency_key="remote-new",
        )
        agent = NodeAgent(
            node_id="node-a", inbox=self.inbox, runtime=self.runtime,
            current_controller=lambda: ("controller-a", 4),
            desired_generation=lambda workload: None,
            clock=lambda: NOW,
        )
        results = {item.command_id: item.status for item in agent.run_once(limit=10)}
        self.assertEqual(results["remote-old"], AcknowledgementStatus.REJECTED)
        self.assertEqual(results["remote-new"], AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(len(self.runtime.calls), 1)

class TestDockerCLIAdapter(unittest.TestCase):
    def setUp(self):
        self.runner=Mock()
        self.runner.return_value=subprocess.CompletedProcess([],0,stdout="id",stderr="")
        self.adapter=DockerCLIAdapter(executable="/usr/bin/docker",runner=self.runner)
    def test_resource_usage_reports_only_aegis_owned_container_counters(self):
        full_id = "abcdef1234567890"
        labels = {
            "io.aegis.managed": "true",
            "io.aegis.node": "node-a",
            "io.aegis.scope": "project-a",
            "io.aegis.workload": "web",
            "io.aegis.generation": "3",
        }
        inspected = {
            "Name": "/" + DockerCLIAdapter._name("node-a", "web", 3, "project-a"),
            "Config": {"Labels": labels},
            "State": {"Running": True},
        }
        stats = {
            "ID": full_id[:12],
            "Container": "aegis-web",
            "CPUPerc": "12.50%",
            "MemUsage": "64MiB / 512MiB",
            "BlockIO": "1.5MB / 2MiB",
            "PIDs": "5",
        }
        def runner(command, **kwargs):
            args = command[1:]
            if args[:3] == ["ps", "--quiet", "--filter"]:
                return subprocess.CompletedProcess(command, 0, stdout=full_id + "\n", stderr="")
            if args and args[0] == "stats":
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps(stats) + "\n", stderr="")
            if args[:2] == ["container", "inspect"]:
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps([inspected]), stderr="")
            raise AssertionError(f"unexpected Docker command: {args!r}")

        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        samples = adapter.resource_usage()
        self.assertEqual(len(samples), 1)
        sample = samples[0]
        self.assertEqual(sample["node_id"], "node-a")
        self.assertEqual(sample["scope"], "project-a")
        self.assertEqual(sample["workload_id"], "web")
        self.assertEqual(sample["generation"], 3)
        self.assertEqual(sample["cpu_percent"], 12.5)
        self.assertEqual(sample["memory_used_bytes"], 64 * 1024**2)
        self.assertEqual(sample["memory_limit_bytes"], 512 * 1024**2)
        self.assertEqual(sample["pids"], 5)
        self.assertEqual(sample["block_read_bytes"], 1_500_000)
        self.assertEqual(sample["block_write_bytes"], 2 * 1024**2)

    def test_resource_usage_rejects_container_with_forged_ownership_labels(self):
        full_id = "abcdef1234567890"
        labels = {
            "io.aegis.managed": "true",
            "io.aegis.node": "node-a",
            "io.aegis.scope": "project-a",
            "io.aegis.workload": "web",
            "io.aegis.generation": "3",
        }
        stats = {
            "ID": full_id[:12], "CPUPerc": "1%", "MemUsage": "1MiB / 512MiB",
            "BlockIO": "0B / 0B", "PIDs": "1",
        }
        def runner(command, **kwargs):
            args = command[1:]
            if args[0] == "ps":
                return subprocess.CompletedProcess(command, 0, stdout=full_id + "\n", stderr="")
            if args[0] == "stats":
                return subprocess.CompletedProcess(command, 0, stdout=json.dumps(stats) + "\n", stderr="")
            if args[:2] == ["container", "inspect"]:
                return subprocess.CompletedProcess(
                    command, 0,
                    stdout=json.dumps([{"Name": "/foreign-container", "Config": {"Labels": labels}, "State": {"Running": True}}]),
                    stderr="",
                )
            raise AssertionError(args)
        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        with self.assertRaisesRegex(RuntimeExecutionError, "deterministic identity"):
            adapter.resource_usage()

    def test_resource_usage_returns_empty_when_no_managed_containers_exist(self):
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        self.assertEqual(adapter.resource_usage(), [])

    def test_storage_root_is_discovered_once_and_cached(self):
        calls = []
        def runner(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(
                command, 0, stdout="/var/lib/docker\n", stderr=""
            )
        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        self.assertEqual(adapter.storage_root(), "/var/lib/docker")
        self.assertEqual(adapter.storage_root(), "/var/lib/docker")
        self.assertEqual(len(calls), 1)

    def test_resource_size_parser_rejects_unknown_units(self):
        with self.assertRaisesRegex(RuntimeExecutionError, "Unsupported OCI resource size unit"):
            DockerCLIAdapter._parse_size_bytes("10XB")

    def test_start_rejects_unsupported_resource_contract_version(self):
        with self.assertRaisesRegex(ValueError, "unsupported workload resource contract"):
            self.adapter.start(
                "node-a", "web", 3,
                {
                    "artifact_id": "sha256:" + "a" * 64,
                    "runtime": "oci",
                    "resource_contract_version": "2.0",
                    "config": {"cpu_millis": 500, "memory_mb": 256},
                },
            )

    def test_create_uses_hardened_flags_without_shell(self):
        missing=subprocess.CompletedProcess([],1,stdout="",stderr="no such object")
        image=subprocess.CompletedProcess([],0,stdout="[]",stderr="")
        self.runner.side_effect=[missing,image,subprocess.CompletedProcess([],0,stdout="id",stderr=""),subprocess.CompletedProcess([],0,stdout="id",stderr="")]
        self.adapter.start("node-a","web",3,{"artifact_id":"sha256:"+"a"*64,"runtime":"oci","config":{"cpu_millis":500,"memory_mb":256}})
        commands=[call.args[0] for call in self.runner.call_args_list]
        args=commands[2]
        for flag in ("--network=none","--read-only","--cap-drop=ALL","--pids-limit=128","--pull=never"):
            self.assertIn(flag,args)
        self.assertTrue(all(call.kwargs.get("shell") is None for call in self.runner.call_args_list))
    def test_overlay_mode_attaches_to_shared_project_network_and_explicit_ingress(self):
        provider = Mock()
        provider.ensure_project_network.return_value = "aegis-overlay-project-a"
        runner = Mock(side_effect=[
            subprocess.CompletedProcess([],1,stdout="",stderr="no such object"),
            subprocess.CompletedProcess([],0,stdout="[]",stderr=""),
            subprocess.CompletedProcess([],0,stdout="created",stderr=""),
            subprocess.CompletedProcess([],0,stdout="started",stderr=""),
        ])
        adapter = DockerCLIAdapter(
            executable="/usr/bin/docker",
            runner=runner,
            overlay_network_provider=provider,
        )
        adapter.start_scoped(
            "node-a", "project-a", "web", 3,
            {
                "artifact_id":"sha256:"+"a"*64,
                "runtime":"oci",
                "config":{
                    "network_mode":"overlay",
                    "ports":[{
                        "container_port":8080,
                        "host_port":8080,
                        "host_ip":"0.0.0.0",
                    }],
                },
            },
        )
        provider.ensure_project_network.assert_called_once_with("project-a")
        create_args = runner.call_args_list[2].args[0]
        self.assertIn("--network", create_args)
        self.assertIn("aegis-overlay-project-a", create_args)
        self.assertIn("--network-alias", create_args)
        self.assertIn("web", create_args)
        self.assertIn("0.0.0.0:8080:8080/tcp", create_args)

    def test_overlay_mode_without_provider_fails_closed(self):
        adapter = DockerCLIAdapter(
            executable="/usr/bin/docker",
            runner=Mock(),
            overlay_network_provider=None,
        )
        adapter.overlay_network_provider = None
        with self.assertRaisesRegex(RuntimeExecutionError, "overlay network"):
            adapter.start_scoped(
                "node-a", "project-a", "web", 3,
                {
                    "artifact_id":"sha256:"+"a"*64,
                    "runtime":"oci",
                    "config":{"network_mode":"overlay"},
                },
            )

    def test_create_enforces_ephemeral_storage_quota_or_fails_closed(self):
        missing=subprocess.CompletedProcess([],1,stdout="",stderr="no such object")
        image=subprocess.CompletedProcess([],0,stdout="[]",stderr="")
        self.runner.side_effect=[
            missing,
            image,
            subprocess.CompletedProcess([],0,stdout="created",stderr=""),
            subprocess.CompletedProcess([],0,stdout="started",stderr=""),
        ]
        self.adapter.start(
            "node-a","web",3,
            {
                "artifact_id":"sha256:"+"a"*64,
                "runtime":"oci",
                "config":{"ephemeral_storage_mb":256},
            },
        )
        create_args=self.runner.call_args_list[2].args[0]
        self.assertIn("--storage-opt",create_args)
        self.assertIn("size=256m",create_args)

    def test_existing_container_must_match_requested_ephemeral_storage_quota(self):
        existing={
            "Config":{
                "Image":"sha256:"+"a"*64,
                "Labels":{
                    "io.aegis.managed":"true","io.aegis.node":"node-a",
                    "io.aegis.workload":"web","io.aegis.generation":"3",
                },
            },
            "HostConfig":{"NetworkMode":"none","StorageOpt":{}},
            "State":{"Running":True},
        }
        self.runner.side_effect=[
            subprocess.CompletedProcess([],0,stdout=json.dumps([existing]),stderr="")
        ]
        with self.assertRaisesRegex(RuntimeExecutionError,"different ephemeral storage quota"):
            self.adapter.start(
                "node-a","web",3,
                {
                    "artifact_id":"sha256:"+"a"*64,
                    "runtime":"oci",
                    "config":{"ephemeral_storage_mb":256},
                },
            )
        self.assertEqual(self.runner.call_count,1)

    def test_ephemeral_storage_quota_rejects_invalid_values(self):
        for value in (True, -1, 1.5, "256"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError,"ephemeral_storage_mb"):
                self.adapter.start(
                    "node-a","web",3,
                    {
                        "artifact_id":"sha256:"+"a"*64,
                        "runtime":"oci",
                        "config":{"ephemeral_storage_mb":value},
                    },
                )
        self.runner.assert_not_called()

    def test_scoped_start_writes_project_label(self):
        missing=subprocess.CompletedProcess([],1,stdout="",stderr="no such object")
        self.runner.side_effect=[
            missing,
            subprocess.CompletedProcess([],0,stdout="[]",stderr=""),
            subprocess.CompletedProcess([],0,stdout="id",stderr=""),
            subprocess.CompletedProcess([],0,stdout="id",stderr=""),
        ]
        self.adapter.start_scoped(
            "node-a","project-a","web",3,
            {"artifact_id":"sha256:"+"a"*64,"runtime":"oci"},
        )
        create_args=self.runner.call_args_list[2].args[0]
        self.assertIn("io.aegis.scope=project-a"," ".join(create_args))

    def test_project_network_is_internal_and_owned_by_node_and_scope(self):
        network={
            "Driver":"bridge","Internal":True,
            "Labels":{
                "io.aegis.managed":"true","io.aegis.node":"node-a",
                "io.aegis.scope":"project-a",
            },
        }
        missing=subprocess.CompletedProcess([],1,stdout="",stderr="no such network")
        self.runner.side_effect=[
            missing,
            subprocess.CompletedProcess([],0,stdout="created",stderr=""),
            subprocess.CompletedProcess([],0,stdout=json.dumps([network]),stderr=""),
        ]
        name=self.adapter._ensure_project_network("node-a","project-a")
        self.assertTrue(name.startswith("aegis-net-"))
        args=self.runner.call_args_list[1].args[0]
        self.assertIn("network",args)
        self.assertIn("--internal",args)

    def test_project_network_refuses_foreign_or_non_internal_network(self):
        self.adapter._inspect_network=Mock(return_value={
            "Driver":"bridge","Internal":False,
            "Labels":{"io.aegis.managed":"false"},
        })
        with self.assertRaisesRegex(RuntimeExecutionError,"outside AEGIS ownership"):
            self.adapter._ensure_project_network("node-a","project-a")
        self.runner.assert_not_called()

    def test_project_network_start_uses_alias_and_loopback_only_publish(self):
        network={
            "Driver":"bridge","Internal":True,
            "Labels":{
                "io.aegis.managed":"true","io.aegis.node":"node-a",
                "io.aegis.scope":"project-a",
            },
        }
        missing=subprocess.CompletedProcess([],1,stdout="",stderr="no such object")
        self.runner.side_effect=[
            subprocess.CompletedProcess([],0,stdout=json.dumps([network]),stderr=""),
            missing,
            subprocess.CompletedProcess([],0,stdout="[]",stderr=""),
            subprocess.CompletedProcess([],0,stdout="created",stderr=""),
            subprocess.CompletedProcess([],0,stdout="started",stderr=""),
        ]
        self.adapter.start_scoped(
            "node-a","project-a","web",3,
            {
                "artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                "config":{
                    "network_mode":"project",
                    "ports":[{"container_port":8080,"host_port":18080,"protocol":"tcp"}],
                },
            },
        )
        create_args=self.runner.call_args_list[3].args[0]
        self.assertIn("--network",create_args)
        self.assertIn(self.adapter._network_name("node-a","project-a"),create_args)
        self.assertIn("--network-alias",create_args)
        self.assertIn("web",create_args)
        self.assertIn("127.0.0.1:18080:8080/tcp",create_args)
        self.assertNotIn("--network=none",create_args)

    def test_local_ingress_relay_keeps_host_publish_off_workload(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        network_name=adapter._network_name("node-a","project-a")
        adapter._ensure_project_network=Mock(return_value=network_name)
        adapter._inspect=Mock(return_value=None)
        adapter.start_scoped(
            "node-a","project-a","web",3,
            {"artifact_id":"sha256:"+"a"*64,"runtime":"oci",
             "config":{"network_mode":"project","ports":[
                 {"container_port":8080,"host_port":18080,"protocol":"tcp"}
             ]}},
        )
        commands=[call.args[0] for call in self.runner.call_args_list]
        create=next(command for command in commands if "create" in command)
        self.assertIn(network_name,create)
        self.assertNotIn("--publish",create)
        relay.ensure_workload_relays.assert_called_once()
        self.assertEqual(relay.ensure_workload_relays.call_args.args[4],network_name)

    def test_ingress_relay_start_failure_removes_candidate_and_partial_relays(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        adapter._ensure_project_network=Mock(return_value="aegis-net-test")
        adapter._inspect=Mock(return_value=None)
        with self.assertRaisesRegex(RuntimeExecutionError,"relay failed"):
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                 "config":{"network_mode":"project","ports":[
                     {"container_port":8080,"host_port":18080,"protocol":"tcp"}
                 ]}},
            )
        relay.remove_workload_relays.assert_called_once_with(
            "node-a","project-a","web",3
        )
        self.assertEqual(self.runner.call_args_list[-1].args[0][-3:],
                         ["rm","-f",adapter._name("node-a","web",3,"project-a")])

    def test_stop_removes_ingress_relay_before_stopping_workload(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        adapter._owned=Mock(return_value=("aegis-workload",{"State":{"Running":True}}))
        adapter.stop_scoped("node-a","project-a","web",3)
        relay.remove_workload_relays.assert_called_once_with(
            "node-a","project-a","web",3
        )
        self.assertEqual(self.runner.call_args.args[0][-3:],
                         ["--time","10","aegis-workload"])

    def test_restart_recreates_ingress_relay_from_persisted_workload_config(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        item={
            "State":{"Running":True},
            "Config":{"Labels":{"io.aegis.ports":json.dumps(ports)}},
            "HostConfig":{"NetworkMode":"aegis-net-project"},
        }
        adapter._owned=Mock(return_value=("aegis-workload",item))
        adapter.restart_scoped("node-a","project-a","web",3)
        relay.ensure_workload_relays.assert_called_once_with(
            "node-a","project-a","web",3,"aegis-net-project",ports
        )
        self.assertEqual(self.runner.call_args.args[0][-3:],
                         ["--time","10","aegis-workload"])

    def test_multiple_host_ports_for_one_container_port_are_forwarded_to_relay(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        network_name=adapter._network_name("node-a","project-a")
        adapter._ensure_project_network=Mock(return_value=network_name)
        adapter._inspect=Mock(return_value=None)
        ports=[
            {"container_port":8080,"host_port":18080,"protocol":"tcp"},
            {"container_port":8080,"host_port":18081,"protocol":"tcp"},
        ]
        adapter.start_scoped(
            "node-a","project-a","web",3,
            {"artifact_id":"sha256:"+"a"*64,"runtime":"oci",
             "config":{"network_mode":"project","ports":ports}},
        )
        self.assertEqual(relay.ensure_workload_relays.call_args.args[5], [
            {"container_port":8080,"host_port":18080,"protocol":"tcp","host_ip":"127.0.0.1"},
            {"container_port":8080,"host_port":18081,"protocol":"tcp","host_ip":"127.0.0.1"},
        ])
        commands=[call.args[0] for call in self.runner.call_args_list]
        create=next(command for command in commands if "create" in command)
        self.assertNotIn("--publish",create)

    def test_udp_mapping_is_rejected_before_workload_creation_or_restart(self):
        provider=DockerIngressRelayProvider(
            "/usr/bin/docker",context_path="deploy/ingress-relay",runner=self.runner,
        )
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=provider,
        )
        adapter._ensure_project_network=Mock(return_value="aegis-net-test")
        with self.assertRaisesRegex(RuntimeExecutionError,"TCP port mappings only"):
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                 "config":{"network_mode":"project","ports":[
                     {"container_port":8080,"host_port":18080,"protocol":"udp"}
                 ]}},
            )
        self.runner.assert_not_called()
        adapter._ensure_project_network.assert_not_called()

        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"udp"}]
        item={
            "State":{"Running":True},
            "Config":{"Labels":{"io.aegis.ports":json.dumps(ports)}},
            "HostConfig":{"NetworkMode":"aegis-net-test"},
        }
        adapter._owned=Mock(return_value=("aegis-workload",item))
        with self.assertRaisesRegex(RuntimeExecutionError,"TCP port mappings only"):
            adapter.restart_scoped("node-a","project-a","web",3)
        self.runner.assert_not_called()

    def test_existing_generation_readiness_failure_removes_relays(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        network=adapter._network_name("node-a","project-a")
        adapter._ensure_project_network=Mock(return_value=network)
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        image="sha256:"+"a"*64
        labels={
            "io.aegis.managed":"true","io.aegis.node":"node-a",
            "io.aegis.scope":"project-a","io.aegis.workload":"web",
            "io.aegis.generation":"3","io.aegis.resource-contract":"1.0",
            "io.aegis.ports":json.dumps(ports,sort_keys=True,separators=(",",":")),
            "io.aegis.readiness_probe":"oci_healthcheck",
        }
        item={
            "Config":{"Labels":labels,"Image":image,"Healthcheck":{"Test":["CMD","true"]}},
            "HostConfig":{"NetworkMode":network,"PortBindings":{},
                          "StorageOpt":{},"RestartPolicy":{"Name":"no"},
                          "NanoCpus":1_000_000_000,"Memory":536_870_912},
            "Mounts":[],
            "State":{"Running":True,"Status":"running","Health":{"Status":"unhealthy"}},
        }
        adapter._inspect=Mock(return_value=item)
        with self.assertRaisesRegex(RuntimeExecutionError,"failed its OCI healthcheck"):
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":image,"runtime":"oci",
                 "readiness_probe":"oci_healthcheck",
                 "config":{"network_mode":"project","ports":ports}},
            )
        relay.ensure_workload_relays.assert_called_once()
        relay.remove_workload_relays.assert_called_once_with(
            "node-a","project-a","web",3
        )
        self.assertEqual(self.runner.call_args_list[-1].args[0][-3:],
                         ["rm","-f",adapter._name("node-a","web",3,"project-a")])

    def test_failed_relay_cleanup_is_reported_without_skipping_workload_removal(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        relay.remove_workload_relays.side_effect=RuntimeExecutionError("relay cleanup exploded")
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        adapter._ensure_project_network=Mock(return_value="aegis-net-test")
        adapter._inspect=Mock(return_value=None)
        with self.assertRaises(RuntimeExecutionError) as raised:
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                 "config":{"network_mode":"project","ports":[
                     {"container_port":8080,"host_port":18080,"protocol":"tcp"}
                 ]}},
            )
        message=str(raised.exception)
        self.assertIn("relay failed",message)
        self.assertIn("cleanup failed",message)
        self.assertIn("relay cleanup exploded",message)
        self.assertEqual(self.runner.call_args_list[-1].args[0][-3:],
                         ["rm","-f",adapter._name("node-a","web",3,"project-a")])

    def test_udp_mapping_is_rejected_before_side_effects_with_generic_provider(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        adapter._ensure_project_network=Mock(return_value="aegis-net-test")
        with self.assertRaisesRegex(RuntimeExecutionError,"TCP port mappings only"):
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                 "config":{"network_mode":"project","ports":[
                     {"container_port":8080,"host_port":18080,"protocol":"udp"}
                 ]}},
            )
        self.runner.assert_not_called()
        adapter._ensure_project_network.assert_not_called()
        relay.ensure_workload_relays.assert_not_called()

    def test_existing_stopped_generation_relay_failure_restores_stopped_state(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        network=adapter._network_name("node-a","project-a")
        adapter._ensure_project_network=Mock(return_value=network)
        image="sha256:"+"a"*64
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        labels={
            "io.aegis.managed":"true","io.aegis.node":"node-a",
            "io.aegis.scope":"project-a","io.aegis.workload":"web",
            "io.aegis.generation":"3","io.aegis.resource-contract":"1.0",
            "io.aegis.ports":json.dumps(ports,sort_keys=True,separators=(",",":")),
        }
        item={
            "Config":{"Labels":labels,"Image":image},
            "HostConfig":{"NetworkMode":network,"PortBindings":{},
                          "StorageOpt":{},"RestartPolicy":{"Name":"no"},
                          "NanoCpus":1_000_000_000,"Memory":536_870_912},
            "Mounts":[],
            "State":{"Running":False,"Status":"exited"},
        }
        adapter._inspect=Mock(return_value=item)
        with self.assertRaisesRegex(RuntimeExecutionError,"relay failed"):
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":image,"runtime":"oci",
                 "config":{"network_mode":"project","ports":ports}},
            )
        commands=[call.args[0][1:] for call in self.runner.call_args_list]
        self.assertEqual(commands[0][0],"start")
        self.assertEqual(commands[1][:2],["stop","--time"])
        relay.remove_workload_relays.assert_not_called()

    def test_existing_running_generation_relay_failure_leaves_workload_running(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        network=adapter._network_name("node-a","project-a")
        adapter._ensure_project_network=Mock(return_value=network)
        image="sha256:"+"a"*64
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        labels={
            "io.aegis.managed":"true","io.aegis.node":"node-a",
            "io.aegis.scope":"project-a","io.aegis.workload":"web",
            "io.aegis.generation":"3","io.aegis.resource-contract":"1.0",
            "io.aegis.ports":json.dumps(ports,sort_keys=True,separators=(",",":")),
        }
        item={
            "Config":{"Labels":labels,"Image":image},
            "HostConfig":{"NetworkMode":network,"PortBindings":{},
                          "StorageOpt":{},"RestartPolicy":{"Name":"no"},
                          "NanoCpus":1_000_000_000,"Memory":536_870_912},
            "Mounts":[],
            "State":{"Running":True,"Status":"running"},
        }
        adapter._inspect=Mock(return_value=item)
        with self.assertRaisesRegex(RuntimeExecutionError,"relay failed"):
            adapter.start_scoped(
                "node-a","project-a","web",3,
                {"artifact_id":image,"runtime":"oci",
                 "config":{"network_mode":"project","ports":ports}},
            )
        self.runner.assert_not_called()
        relay.remove_workload_relays.assert_not_called()

    def test_restart_rejects_malformed_port_metadata_before_restarting(self):
        relay=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        item={
            "State":{"Running":True},
            "Config":{"Labels":{"io.aegis.ports":"not-json"}},
            "HostConfig":{"NetworkMode":"aegis-net-test"},
        }
        adapter._owned=Mock(return_value=("aegis-workload",item))
        with self.assertRaisesRegex(RuntimeExecutionError,"port metadata is malformed"):
            adapter.restart_scoped("node-a","project-a","web",3)
        self.runner.assert_not_called()
        relay.ensure_workload_relays.assert_not_called()

    def test_restart_relay_failure_restores_previously_stopped_workload(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        item={
            "State":{"Running":False},
            "Config":{"Labels":{"io.aegis.ports":json.dumps(ports)}},
            "HostConfig":{"NetworkMode":"aegis-net-project"},
        }
        adapter._owned=Mock(return_value=("aegis-workload",item))
        with self.assertRaisesRegex(RuntimeExecutionError,"relay failed"):
            adapter.restart_scoped("node-a","project-a","web",3)
        commands=[call.args[0][1:] for call in self.runner.call_args_list]
        self.assertEqual(commands[0][0],"start")
        self.assertEqual(commands[1][:2],["stop","--time"])
        relay.remove_workload_relays.assert_called_once_with(
            "node-a","project-a","web",3
        )

    def test_restart_of_running_workload_relay_failure_keeps_relays(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        item={
            "State":{"Running":True},
            "Config":{"Labels":{"io.aegis.ports":json.dumps(ports)}},
            "HostConfig":{"NetworkMode":"aegis-net-project"},
        }
        adapter._owned=Mock(return_value=("aegis-workload",item))
        with self.assertRaisesRegex(RuntimeExecutionError,"relay failed"):
            adapter.restart_scoped("node-a","project-a","web",3)
        commands=[call.args[0][1:] for call in self.runner.call_args_list]
        self.assertEqual(commands,[["restart","--time","10","aegis-workload"]])
        relay.remove_workload_relays.assert_not_called()

    def test_restart_relay_rollback_reports_stop_and_cleanup_failures(self):
        relay=Mock()
        relay.ensure_workload_relays.side_effect=RuntimeExecutionError("relay failed")
        relay.remove_workload_relays.side_effect=RuntimeExecutionError("relay cleanup exploded")
        self.runner.side_effect=[
            subprocess.CompletedProcess([],0,stdout="started",stderr=""),
            subprocess.CompletedProcess([],1,stdout="",stderr="stop denied"),
        ]
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,
        )
        ports=[{"container_port":8080,"host_port":18080,
                "host_ip":"127.0.0.1","protocol":"tcp"}]
        item={
            "State":{"Running":False},
            "Config":{"Labels":{"io.aegis.ports":json.dumps(ports)}},
            "HostConfig":{"NetworkMode":"aegis-net-project"},
        }
        adapter._owned=Mock(return_value=("aegis-workload",item))
        with self.assertRaises(RuntimeExecutionError) as raised:
            adapter.restart_scoped("node-a","project-a","web",3)
        message=str(raised.exception)
        self.assertIn("relay failed",message)
        self.assertIn("restore stopped workload failed",message)
        self.assertIn("stop denied",message)
        self.assertIn("ingress relay cleanup failed",message)
        self.assertIn("relay cleanup exploded",message)
        commands=[call.args[0][1:] for call in self.runner.call_args_list]
        self.assertEqual(commands[0][0],"start")
        self.assertEqual(commands[1][:2],["stop","--time"])
        relay.remove_workload_relays.assert_called_once_with(
            "node-a","project-a","web",3
        )

    def test_failed_generation_cleanup_continues_after_docker_rm_exception(self):
        relay=Mock()
        relay.remove_workload_relays.side_effect=RuntimeExecutionError("relay cleanup exploded")
        volume_provider=Mock()
        adapter=DockerCLIAdapter(
            executable="/usr/bin/docker",runner=self.runner,
            ingress_relay_provider=relay,volume_provider=volume_provider,
        )
        self.runner.side_effect=RuntimeExecutionError("docker rm crashed")
        errors=adapter._cleanup_failed_generation(
            "node-a","project-a","web",3,"aegis-workload",
            [{"volume_id":"data","mount_path":"/data"}],
            remove_relays=True,
        )
        self.assertTrue(any("relay cleanup exploded" in error for error in errors))
        self.assertTrue(any("docker rm crashed" in error for error in errors))
        volume_provider.detach_workload.assert_called_once_with(
            "project-a","web",generation=3
        )

    def test_managed_workload_observation_includes_project_network_and_ports(self):
        item={
            "Id":"container-id","Image":"sha256:"+"a"*64,
            "Config":{
                "Image":"sha256:"+"a"*64,
                "Labels":{
                    "io.aegis.managed":"true","io.aegis.node":"node-a",
                    "io.aegis.scope":"project-a","io.aegis.workload":"web",
                    "io.aegis.generation":"3",
                },
                "Env":[],
            },
            "HostConfig":{
                "NetworkMode":self.adapter._network_name("node-a","project-a"),
                "NanoCpus":1000000000,"Memory":536870912,
                "RestartPolicy":{"Name":"no"},
                "PortBindings":{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"18080"}]},
            },
            "State":{"Running":True,"Status":"running","Health":{"Status":"healthy"}},
        }
        self.runner.side_effect=[
            subprocess.CompletedProcess([],0,stdout="container-id\n",stderr=""),
            subprocess.CompletedProcess([],0,stdout=json.dumps([item]),stderr=""),
        ]
        observed=self.adapter.list_managed_workloads("node-a")
        config=observed[0]["spec"]["config"]
        self.assertEqual(config["network_mode"],"project")
        self.assertEqual(config["ports"],[
            {"container_port":8080,"host_port":18080,"protocol":"tcp"}
        ])

    def test_project_network_requires_scope(self):
        with self.assertRaisesRegex(ValueError,"requires a project scope"):
            self.adapter.start(
                "node-a","web",3,
                {
                    "artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                    "config":{"network_mode":"project"},
                },
            )
        self.runner.assert_not_called()

    def test_project_container_refuses_existing_container_on_wrong_network(self):
        network={
            "Driver":"bridge","Internal":True,
            "Labels":{
                "io.aegis.managed":"true","io.aegis.node":"node-a",
                "io.aegis.scope":"project-a",
            },
        }
        existing={
            "Config":{
                "Image":"sha256:"+"a"*64,
                "Labels":{
                    "io.aegis.managed":"true","io.aegis.node":"node-a",
                    "io.aegis.scope":"project-a","io.aegis.workload":"web",
                    "io.aegis.generation":"3",
                },
            },
            "HostConfig":{"NetworkMode":"none"},
            "State":{"Running":True},
        }
        self.runner.side_effect=[
            subprocess.CompletedProcess([],0,stdout=json.dumps([network]),stderr=""),
            subprocess.CompletedProcess([],0,stdout=json.dumps([existing]),stderr=""),
        ]
        with self.assertRaisesRegex(RuntimeExecutionError,"different network mode"):
            self.adapter.start_scoped(
                "node-a","project-a","web",3,
                {
                    "artifact_id":"sha256:"+"a"*64,"runtime":"oci",
                    "config":{"network_mode":"project"},
                },
            )
        self.assertEqual(self.runner.call_count,2)

    def test_secret_values_use_short_lived_env_file_not_process_arguments(self):
        calls=[]
        secret="super-sensitive-runtime-value"
        env_paths=[]
        def runner(command,**kwargs):
            calls.append(command)
            if "create" in command:
                self.assertLess(
                    command.index("--env-file"),
                    command.index("sha256:"+"a"*64),
                )
                index=command.index("--env-file")+1
                env_path=command[index]
                env_paths.append(env_path)
                self.assertTrue(Path(env_path).exists())
                self.assertEqual(Path(env_path).read_text(encoding="utf-8"),"DB_PASSWORD="+secret+"\n")
                assert_private_path(self, env_path)
                self.assertNotIn(secret," ".join(command))
            if command[1:3]==["container","inspect"]:
                return subprocess.CompletedProcess(command,1,stdout="",stderr="no such object")
            return subprocess.CompletedProcess(command,0,stdout="ok",stderr="")
        with tempfile.TemporaryDirectory() as secret_dir:
            adapter=DockerCLIAdapter(
                executable="/usr/bin/docker",runner=runner,secret_tmp_dir=secret_dir
            )
            adapter.start_scoped(
                "node-a","project-a","web",3,
            {
                "artifact_id":"sha256:"+"a"*64,
                "runtime":"oci",
                "config":{
                    "secret_refs":{"DB_PASSWORD":{"secret_id":"secret-1","version":1}}
                },
                "secret_values":{"DB_PASSWORD":secret},
            },
        )
            self.assertEqual(len(env_paths),1)
            self.assertEqual(Path(env_paths[0]).parent,Path(secret_dir))
            self.assertFalse(Path(env_paths[0]).exists())
            create=next(command for command in calls if "create" in command)
            self.assertIn("io.aegis.secret-refs=", " ".join(create))

    def test_observed_state_never_contains_resolved_secret_values(self):
        refs={"DB_PASSWORD":{"secret_id":"secret-1","version":2}}
        item={
            "Id":"container-id","Image":"sha256:"+"a"*64,
            "Config":{
                "Image":"sha256:"+"a"*64,
                "Labels":{
                    "io.aegis.managed":"true","io.aegis.node":"node-a",
                    "io.aegis.scope":"project-a","io.aegis.workload":"web",
                    "io.aegis.generation":"3",
                    "io.aegis.secret-refs":json.dumps(refs,sort_keys=True,separators=(",",":")),
                },
                "Env":["DB_PASSWORD=do-not-persist","APP_MODE=production"],
            },
            "HostConfig":{"NetworkMode":"none","NanoCpus":1000000000,"Memory":536870912,
                "RestartPolicy":{"Name":"no"},"PortBindings":{}},
            "State":{"Running":True,"Status":"running"},
        }
        self.runner.side_effect=[
            subprocess.CompletedProcess([],0,stdout="container-id\n",stderr=""),
            subprocess.CompletedProcess([],0,stdout=json.dumps([item]),stderr=""),
        ]
        actual=self.adapter.list_managed_workloads("node-a")[0]["spec"]["config"]
        self.assertEqual(actual["secret_refs"],refs)
        self.assertEqual(actual["env"],{"APP_MODE":"production"})
        self.assertNotIn("do-not-persist",json.dumps(actual))

    def test_container_identity_isolated_by_project_scope(self):
        first=self.adapter._name("node-a","web",3,"project-a")
        second=self.adapter._name("node-a","web",3,"project-b")
        self.assertNotEqual(first,second)

    def test_scoped_stop_refuses_container_from_another_project(self):
        foreign={
            "Config":{"Labels":{
                "io.aegis.managed":"true","io.aegis.node":"node-a",
                "io.aegis.workload":"web","io.aegis.generation":"3",
                "io.aegis.scope":"project-b",
            }},
            "State":{"Running":True},
        }
        self.adapter._inspect=Mock(return_value=foreign)
        with self.assertRaisesRegex(RuntimeExecutionError,"not owned"):
            self.adapter.stop_scoped("node-a","project-a","web",3)
        self.runner.assert_not_called()

    def test_rejects_mutable_image_reference(self):
        with self.assertRaises(ValueError):
            self.adapter.start("node-a","web",3,{"artifact_id":"latest"})
        self.runner.assert_not_called()
    def test_existing_container_must_match_ownership_and_image(self):
        item={"Config":{"Image":"sha256:"+"a"*64,"Labels":{"io.aegis.managed":"true","io.aegis.node":"node-a","io.aegis.workload":"web","io.aegis.generation":"3"}},"Image":"sha256:"+"b"*64,"State":{"Running":True}}
        self.runner.return_value=subprocess.CompletedProcess([],0,stdout=json.dumps([item]),stderr="")
        self.adapter.start("node-a","web",3,{"artifact_id":"sha256:"+"a"*64,"runtime":"oci"})
        self.runner.assert_called_once()
    def test_refuses_to_stop_container_not_owned_by_workload(self):
        foreign={"Config":{"Labels":{"io.aegis.managed":"false"}},"State":{"Running":True}}
        self.runner.return_value=subprocess.CompletedProcess([],0,stdout=json.dumps([foreign]),stderr="")
        with self.assertRaises(RuntimeExecutionError):
            self.adapter.stop("node-a","web",3)
        self.assertEqual(self.runner.call_count,1)

    def test_runtime_failure_is_not_silenced(self):
        self.runner.return_value=subprocess.CompletedProcess([],1,stdout="",stderr="failed")
        with self.assertRaises(RuntimeExecutionError):
            self.adapter.stop("node-a","web",3)


    def test_load_artifact_imports_and_verifies_immutable_image_id(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "image.tar"
            archive.write_bytes(b"fake-oci-archive")
            self.runner.side_effect = [
                subprocess.CompletedProcess([], 0, stdout="Loaded image", stderr=""),
                subprocess.CompletedProcess([], 0, stdout="sha256:" + "a" * 64, stderr=""),
            ]
            result = self.adapter.load_artifact(
                str(archive), "sha256:" + "a" * 64
            )
            self.assertEqual(result, "sha256:" + "a" * 64)
            self.assertEqual(self.runner.call_args_list[0].args[0][1:4], [
                "load", "--input", str(archive.resolve())
            ])
            self.assertIn("image", self.runner.call_args_list[1].args[0])

    def test_load_artifact_rejects_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "image.tar"
            archive.write_bytes(b"fake-oci-archive")
            self.runner.side_effect = [
                subprocess.CompletedProcess([], 0, stdout="Loaded image", stderr=""),
                subprocess.CompletedProcess([], 0, stdout="sha256:" + "b" * 64, stderr=""),
            ]
            with self.assertRaisesRegex(RuntimeExecutionError, "does not match"):
                self.adapter.load_artifact(str(archive), "sha256:" + "a" * 64)

    def test_load_artifact_enforces_archive_size_before_import(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "image.tar"
            archive.write_bytes(b"0123456789")
            with self.assertRaisesRegex(RuntimeExecutionError, "size"):
                self.adapter.load_artifact(
                    str(archive), "sha256:" + "a" * 64, max_archive_bytes=5
                )
            self.runner.assert_not_called()


class TestNodeAgentLeaseFencing(unittest.TestCase):
    def test_heartbeat_retry_does_not_block_command_poll_and_recovers(self):
        import ssl
        import threading
        import time

        heartbeat_started = threading.Event()
        finish_failed_handshake = threading.Event()
        heartbeat_recovered = threading.Event()
        command_polled = threading.Event()
        stop = threading.Event()
        agent = Mock()
        agent.run_once.side_effect = lambda **_kwargs: (command_polled.set() or ())
        agent.send_heartbeat.side_effect = lambda sink, **kwargs: sink(object())
        failures = {"remaining": 1}

        def heartbeat_sink(_heartbeat):
            if failures["remaining"]:
                failures["remaining"] -= 1
                heartbeat_started.set()
                if not finish_failed_handshake.wait(1):
                    raise AssertionError("test did not release simulated TLS handshake")
                raise ssl.SSLCertVerificationError(
                    23, "certificate revoked during temporary listener restart"
                )
            heartbeat_recovered.set()

        service = NodeAgentService(
            agent=agent,
            heartbeat_sink=heartbeat_sink,
            poll_interval_seconds=0.01,
            heartbeat_interval_seconds=0.02,
            max_retry_seconds=0.05,
            lease_guard=lambda: None,
        )
        worker = threading.Thread(target=service.run_forever, args=(stop,))
        worker.start()
        self.assertTrue(heartbeat_started.wait(1))
        self.assertTrue(command_polled.wait(1))
        finish_failed_handshake.set()
        self.assertTrue(heartbeat_recovered.wait(1))
        self.assertTrue(worker.is_alive())
        self.assertEqual(service.heartbeat_failures, 0)
        stop.set()
        worker.join(2)
        self.assertFalse(worker.is_alive())

    def test_expired_controller_lease_blocks_commands_until_renewed(self):
        state = {"live": False, "now": 0.0}
        agent = Mock()
        agent.send_heartbeat.side_effect = lambda sink, **kwargs: sink(object())
        agent.run_once.return_value = ()

        def lease_guard():
            if not state["live"]:
                raise PermissionError("controller lease expired")

        def heartbeat_sink(_heartbeat):
            if not state["live"]:
                raise RuntimeError("control plane unavailable")
            return object()

        service = NodeAgentService(
            agent=agent,
            heartbeat_sink=heartbeat_sink,
            monotonic=lambda: state["now"],
            lease_guard=lease_guard,
        )
        self.assertEqual(service.tick(), ())
        agent.run_once.assert_not_called()
        self.assertTrue(service.is_fenced)

        state["live"] = True
        state["now"] = 20.0
        service.tick()
        agent.run_once.assert_called_once()
        self.assertFalse(service.is_fenced)

    def test_lease_expiry_is_reported_once_without_stopping_workloads(self):
        agent = Mock()
        agent.send_heartbeat.side_effect = RuntimeError("heartbeat unavailable")
        agent.run_once.return_value = ()
        reports = []
        service = NodeAgentService(
            agent=agent,
            heartbeat_sink=Mock(),
            monotonic=lambda: 0.0,
            lease_guard=lambda: (_ for _ in ()).throw(PermissionError("expired")),
            on_error=lambda component, exc: reports.append((component, str(exc))),
        )
        service.tick()
        service.tick()
        agent.run_once.assert_not_called()
        self.assertEqual(
            reports.count(("controller-lease", "expired")), 1
        )
        self.assertTrue(service.is_fenced)


    def test_start_and_stop_mount_node_local_persistent_volume(self):
        import json
        import tempfile
        from pathlib import Path
        from control_plane.storage import LocalFilesystemVolumeProvider

        with tempfile.TemporaryDirectory() as directory:
            provider = LocalFilesystemVolumeProvider(
                root_dir=str(Path(directory) / "storage"), node_id="node-a"
            )
            volume = provider.provision("project-a", "database", 1024 * 1024)
            state = {"exists": False, "running": False, "container": None}
            calls = []

            def runner(command, **kwargs):
                calls.append(command)
                args = command[1:]
                if args[:2] == ["container", "inspect"]:
                    if not state["exists"]:
                        return subprocess.CompletedProcess(command, 1, stdout="", stderr="no such container")
                    item = dict(state["container"])
                    item["State"] = {"Running": state["running"]}
                    return subprocess.CompletedProcess(command, 0, stdout=json.dumps([item]), stderr="")
                if args[:2] == ["image", "inspect"]:
                    return subprocess.CompletedProcess(command, 0, stdout="[]", stderr="")
                if args and args[0] == "create":
                    labels = {}
                    mounts = []
                    index = 0
                    while index < len(args):
                        if args[index] == "--label":
                            key, value = args[index + 1].split("=", 1)
                            labels[key] = value
                            index += 2
                            continue
                        if args[index] == "--mount":
                            fields = dict(
                                part.split("=", 1) for part in args[index + 1].split(",")
                                if "=" in part
                            )
                            mounts.append({
                                "Type": "bind",
                                "Source": fields["source"],
                                "Destination": fields["target"],
                                "RW": "readonly" not in args[index + 1],
                            })
                            index += 2
                            continue
                        index += 1
                    state["container"] = {
                        "Config": {"Labels": labels, "Image": args[-1]},
                        "HostConfig": {"NetworkMode": "none", "StorageOpt": {}},
                        "Mounts": mounts,
                    }
                    state["exists"] = True
                    return subprocess.CompletedProcess(command, 0, stdout="created", stderr="")
                if args and args[0] == "start":
                    state["running"] = True
                    return subprocess.CompletedProcess(command, 0, stdout="started", stderr="")
                if args and args[0] == "stop":
                    state["running"] = False
                    return subprocess.CompletedProcess(command, 0, stdout="stopped", stderr="")
                raise AssertionError(f"unexpected Docker command: {args!r}")

            adapter = DockerCLIAdapter(
                executable="/usr/bin/docker",
                runner=runner,
                volume_provider=provider,
            )
            try:
                adapter.start_scoped(
                    "node-a", "project-a", "web", 4,
                    {
                        "artifact_id": "sha256:" + "a" * 64,
                        "runtime": "oci",
                        "config": {
                            "volumes": [{
                                "volume_id": "database",
                                "mount_path": "/var/lib/app",
                                "read_only": True,
                            }]
                        },
                    },
                )
                create = next(call for call in calls if call[1] == "create")
                mount_index = create.index("--mount")
                self.assertIn(f"source={volume.path}", create[mount_index + 1])
                self.assertIn("target=/var/lib/app", create[mount_index + 1])
                self.assertIn("readonly", create[mount_index + 1])
                attached = provider.get_volume("project-a", "database")
                self.assertEqual(attached.attached_to, "web")
                self.assertEqual(attached.attached_generation, 4)

                adapter.stop_scoped("node-a", "project-a", "web", 4)
                detached = provider.get_volume("project-a", "database")
                self.assertIsNone(detached.attached_to)
                self.assertIsNone(detached.attached_generation)
            finally:
                provider.close()


    def test_failed_replacement_generation_preserves_last_known_good_container(self):
        containers = {}
        calls = []
        old_name = DockerCLIAdapter._name("node-a", "web", 1, "project-a")
        new_name = DockerCLIAdapter._name("node-a", "web", 2, "project-a")

        def runner(command, **kwargs):
            calls.append(command)
            args = command[1:]
            if args[:2] == ["container", "inspect"]:
                name = args[2]
                if name not in containers:
                    return subprocess.CompletedProcess(
                        command, 1, stdout="", stderr="no such object"
                    )
                item = dict(containers[name])
                item["State"] = {"Running": containers[name]["State"]["Running"]}
                return subprocess.CompletedProcess(
                    command, 0, stdout=json.dumps([item]), stderr=""
                )
            if args[:2] == ["image", "inspect"]:
                return subprocess.CompletedProcess(command, 0, stdout="[]", stderr="")
            if args and args[0] == "create":
                name = args[args.index("--name") + 1]
                if name == new_name:
                    return subprocess.CompletedProcess(
                        command, 1, stdout="", stderr="simulated replacement create failure"
                    )
                labels = {}
                index = 0
                while index < len(args):
                    if args[index] == "--label":
                        key, value = args[index + 1].split("=", 1)
                        labels[key] = value
                        index += 2
                    else:
                        index += 1
                containers[name] = {
                    "Config": {"Labels": labels, "Image": args[-1]},
                    "HostConfig": {"NetworkMode": "none", "StorageOpt": {}},
                    "State": {"Running": False},
                    "Mounts": [],
                }
                return subprocess.CompletedProcess(command, 0, stdout="created", stderr="")
            if args and args[0] == "start":
                containers[args[1]]["State"]["Running"] = True
                return subprocess.CompletedProcess(command, 0, stdout="started", stderr="")
            if args and args[0] == "rm":
                containers.pop(args[-1], None)
                return subprocess.CompletedProcess(command, 0, stdout="removed", stderr="")
            raise AssertionError(f"unexpected OCI command: {args!r}")

        adapter = DockerCLIAdapter(executable="/usr/bin/docker", runner=runner)
        adapter.start_scoped(
            "node-a", "project-a", "web", 1,
            {"artifact_id": "sha256:" + "a" * 64, "runtime": "oci", "config": {}},
        )
        self.assertTrue(containers[old_name]["State"]["Running"])

        with self.assertRaisesRegex(RuntimeExecutionError, "simulated replacement create failure"):
            adapter.start_scoped(
                "node-a", "project-a", "web", 2,
                {"artifact_id": "sha256:" + "b" * 64, "runtime": "oci", "config": {}},
            )

        self.assertIn(old_name, containers)
        self.assertTrue(containers[old_name]["State"]["Running"])
        self.assertNotIn(new_name, containers)
        destructive_old_generation_calls = [
            call for call in calls
            if call[1] in {"stop", "rm"} and old_name in call
        ]
        self.assertEqual(destructive_old_generation_calls, [])


if __name__ == "__main__": unittest.main()
