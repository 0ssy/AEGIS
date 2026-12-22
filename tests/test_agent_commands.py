"""Tests for the versioned node-agent command acceptance boundary."""

from datetime import datetime, timedelta, timezone
import tempfile
import unittest
from pathlib import Path

from control_plane.agent_commands import (
    AcknowledgementStatus,
    AgentCommand,
    AgentCommandInbox,
    AgentCommandAcknowledgement,
    AgentOperation,
    CommandInboxFullError,
    IdempotencyConflictError,
)


class TestAgentCommandInbox(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
        self.inbox = AgentCommandInbox(
            local_node_id="node-a", max_pending=10
        )

    def tearDown(self):
        self.inbox.close()

    def command(self, **overrides):
        values = {
            "target_node_id": "node-a",
            "workload_id": "web",
            "workload_generation": 1,
            "operation": AgentOperation.START_WORKLOAD,
            "controller_id": "controller-a",
            "controller_epoch": 4,
            "idempotency_key": "idem-1",
            "correlation_id": "trace-1",
            "issued_at": (self.now - timedelta(seconds=1)).isoformat(),
            "deadline": (self.now + timedelta(seconds=30)).isoformat(),
            "payload": {"artifact_id": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "runtime": "oci"},
            "command_id": "command-1",
        }
        values.update(overrides)
        return AgentCommand(**values)

    def accept(self, command):
        return self.inbox.accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=4,
            now=self.now,
        )

    def test_acceptance_is_durable_and_returns_acceptance_not_execution(self):
        result = self.accept(self.command())
        self.assertTrue(result.accepted)
        self.assertFalse(result.duplicate)
        self.assertEqual(result.acknowledgement.status, AcknowledgementStatus.ACCEPTED)
        self.assertIn("execution has not started", result.acknowledgement.detail)
        self.assertEqual(self.inbox.get("command-1")["operation"], "START_WORKLOAD")

    def test_oci_healthcheck_readiness_probe_is_allow_listed(self):
        command=self.command(payload={
            "artifact_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "runtime":"oci","readiness_probe":"oci_healthcheck",
        })
        self.assertTrue(self.accept(command).accepted)
        invalid=self.command(
            command_id="command-2",idempotency_key="idem-2",
            payload={
                "artifact_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "runtime":"oci","readiness_probe":"http://127.0.0.1/",
            },
        )
        with self.assertRaisesRegex(ValueError,"readiness_probe"):
            self.accept(invalid)

    def test_overlay_networking_and_explicit_ingress_are_accepted(self):
        command = self.command(payload={
            "artifact_id": "sha256:" + "a" * 64,
            "runtime": "oci",
            "scope": "project-a",
            "config": {
                "network_mode": "overlay",
                "ports": [{
                    "container_port": 8080,
                    "host_port": 18080,
                    "protocol": "tcp",
                    "host_ip": "127.0.0.1",
                }],
            },
        })
        self.assertTrue(self.accept(command).accepted)

    def test_persistent_volume_mounts_are_allow_listed_at_command_boundary(self):
        command = self.command(payload={
            "artifact_id": "sha256:" + "a" * 64,
            "runtime": "oci",
            "scope": "project-a",
            "config": {
                "volumes": [{
                    "volume_id": "database",
                    "mount_path": "/var/lib/application",
                    "read_only": False,
                }],
                "ephemeral_storage_mb": 512,
            },
        })
        self.assertTrue(self.accept(command).accepted)

    def test_persistent_volume_command_rejects_duplicate_volume_ids(self):
        command = self.command(payload={
            "artifact_id": "sha256:" + "a" * 64,
            "runtime": "oci",
            "scope": "project-a",
            "config": {
                "volumes": [
                    {"volume_id": "database", "mount_path": "/var/lib/db"},
                    {"volume_id": "database", "mount_path": "/var/lib/cache"},
                ],
            },
        })
        with self.assertRaisesRegex(ValueError, "volume IDs must be unique"):
            self.accept(command)

    def test_persistent_volume_command_rejects_protected_mount_paths(self):
        command = self.command(payload={
            "artifact_id": "sha256:" + "a" * 64,
            "runtime": "oci",
            "scope": "project-a",
            "config": {
                "volumes": [{
                    "volume_id": "database",
                    "mount_path": "/etc",
                }],
            },
        })
        with self.assertRaisesRegex(ValueError, "mount_path"):
            self.accept(command)

    def test_same_command_retry_is_idempotent(self):
        self.accept(self.command())
        retry = self.accept(self.command())
        self.assertTrue(retry.duplicate)
        self.assertEqual(len(self.inbox.pending()), 1)

    def test_accepted_command_retry_remains_idempotent_after_deadline(self):
        command = self.command()
        self.accept(command)
        refreshed = self.command(
            issued_at=(self.now + timedelta(seconds=10)).isoformat(),
            deadline=(self.now + timedelta(minutes=5)).isoformat(),
            correlation_id="new-trace-id",
        )
        retry = self.inbox.accept(
            refreshed,
            current_controller_id="controller-a",
            current_controller_epoch=4,
            now=self.now + timedelta(minutes=1),
        )
        self.assertTrue(retry.duplicate)
        self.assertEqual(retry.acknowledgement.correlation_id, "trace-1")

    def test_reused_idempotency_key_with_changed_content_is_rejected(self):
        self.accept(self.command())
        changed = self.command(command_id="command-2", payload={
            "artifact_id": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "runtime": "oci"
        })
        with self.assertRaises(IdempotencyConflictError):
            self.accept(changed)

    def test_reused_command_id_with_changed_content_is_rejected(self):
        self.accept(self.command())
        changed = self.command(workload_generation=2)
        with self.assertRaises(IdempotencyConflictError):
            self.accept(changed)

    def test_wrong_target_node_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.accept(self.command(target_node_id="node-b"))

    def test_stale_controller_epoch_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.accept(self.command(controller_epoch=3))

    def test_expired_command_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "expired"):
            self.accept(self.command(deadline=(self.now - timedelta(seconds=1)).isoformat()))

    def test_future_issued_at_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "future"):
            self.accept(self.command(issued_at=(self.now + timedelta(minutes=2)).isoformat()))

    def test_unsupported_runtime_and_arbitrary_shell_payload_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "allow-listed"):
            self.accept(self.command(payload={"artifact_id": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "runtime": "shell"}))
        with self.assertRaisesRegex(ValueError, "only config is optional"):
            self.accept(self.command(payload={"command": "rm -rf /"}))

    def test_start_command_accepts_only_supported_resource_contract_version(self):
        command = self.command(
            operation=AgentOperation.START_WORKLOAD,
            payload={
                "artifact_id": "sha256:" + "a" * 64,
                "runtime": "oci",
                "resource_contract_version": "1.0",
                "config": {"memory_mb": 256},
            },
        )
        accepted = self.inbox.accept(
            command, current_controller_id="controller-a",
            current_controller_epoch=3, now=NOW,
        )
        self.assertTrue(accepted.accepted)

        unsupported = self.command(
            command_id="command-v2",
            idempotency_key="key-v2",
            operation=AgentOperation.START_WORKLOAD,
            payload={
                "artifact_id": "sha256:" + "b" * 64,
                "runtime": "oci",
                "resource_contract_version": "2.0",
                "config": {"memory_mb": 256},
            },
        )
        with self.assertRaisesRegex(ValueError, "supported version 1.0"):
            self.inbox.accept(
                unsupported, current_controller_id="controller-a",
                current_controller_epoch=3, now=NOW,
            )

    def test_start_config_rejects_executable_fields_and_accepts_declarative_limits(self):
        with self.assertRaisesRegex(ValueError, "executable fields"):
            self.accept(self.command(payload={
                "artifact_id": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "runtime": "oci",
                "config": {"command": "sh -c 'unsafe'"},
            }))
        valid = self.command(
            command_id="configured-1", idempotency_key="configured-idem",
            payload={
                "artifact_id": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "runtime": "oci",
                "config": {
                    "env": {"APP_MODE": "production"},
                    "cpu_millis": 500,
                    "memory_mb": 256,
                    "restart_policy": "on-failure",
                },
            },
        )
        self.assertTrue(self.accept(valid).accepted)

    def test_start_command_validates_version_pinned_secret_references(self):
        valid=self.command(payload={
            "artifact_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "runtime":"oci",
            "config":{
                "secret_refs":{
                    "DB_PASSWORD":{"secret_id":"secret-1","version":3}
                }
            },
        })
        self.assertTrue(self.accept(valid).accepted)
        invalid=self.command(
            command_id="invalid-secret-ref",idempotency_key="invalid-secret-ref-idem",
            payload={
                "artifact_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "runtime":"oci",
                "config":{
                    "secret_refs":{
                        "DB_PASSWORD":{"secret_id":"secret-1","version":True}
                    }
                },
            },
        )
        with self.assertRaisesRegex(ValueError,"secret reference"):
            self.accept(invalid)

    def test_start_command_validates_network_and_port_contract(self):
        valid=self.command(payload={
            "artifact_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "runtime":"oci",
            "config":{
                "network_mode":"project",
                "ports":[{"container_port":8080,"host_port":18080,"protocol":"tcp"}],
            },
        })
        self.assertTrue(self.accept(valid).accepted)
        invalid=self.command(
            command_id="invalid-network",idempotency_key="invalid-network-idem",
            payload={
                "artifact_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "runtime":"oci",
                "config":{
                    "network_mode":"isolated",
                    "ports":[{"container_port":8080,"host_port":18080}],
                },
            },
        )
        with self.assertRaisesRegex(ValueError,"requires project or overlay networking"):
            self.accept(invalid)

    def test_non_start_commands_accept_only_optional_scope_metadata(self):
        for operation in (
            AgentOperation.STOP_WORKLOAD,
            AgentOperation.RESTART_WORKLOAD,
            AgentOperation.INSPECT_WORKLOAD,
        ):
            command = self.command(
                command_id=f"{operation.value}-1",
                idempotency_key=f"{operation.value}-idem",
                operation=operation,
                payload={"scope":"project-a"},
            )
            self.assertTrue(self.accept(command).accepted)
            invalid = self.command(
                command_id=f"{operation.value}-invalid",
                idempotency_key=f"{operation.value}-invalid-idem",
                operation=operation,
                payload={"scope":"project-a","command":"unsafe"},
            )
            with self.assertRaisesRegex(ValueError,"optional non-empty scope"):
                self.accept(invalid)

    def test_inbox_capacity_fails_closed(self):
        self.inbox.close()
        self.inbox = AgentCommandInbox(local_node_id="node-a", max_pending=1)
        self.accept(self.command())
        with self.assertRaises(CommandInboxFullError):
            self.accept(self.command(
                command_id="command-2", idempotency_key="idem-2"
            ))

    def test_terminal_acknowledgement_releases_pending_capacity(self):
        self.inbox.close()
        self.inbox = AgentCommandInbox(local_node_id="node-a", max_pending=1)
        command = self.command()
        self.accept(command)
        ack = AgentCommandAcknowledgement(
            command_id=command.command_id, node_id="node-a",
            workload_id="web", workload_generation=1, controller_epoch=4,
            status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=self.now.isoformat(), correlation_id="trace-1",
            detail="verified",
        )
        self.assertTrue(self.inbox.acknowledge(ack))
        self.assertFalse(self.inbox.acknowledge(ack))
        retry = self.accept(command)
        self.assertTrue(retry.duplicate)
        self.assertEqual(retry.acknowledgement.status, AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(self.inbox.pending(), ())
        next_command = self.command(
            command_id="command-2", idempotency_key="idem-2",
            workload_id="worker",
        )
        self.assertTrue(self.accept(next_command).accepted)

    def test_acknowledgement_must_match_command_identity(self):
        command = self.command()
        self.accept(command)
        ack = AgentCommandAcknowledgement(
            command_id=command.command_id, node_id="node-a",
            workload_id="different-workload", workload_generation=1,
            controller_epoch=4, status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=self.now.isoformat(), correlation_id="trace-1",
        )
        with self.assertRaises(PermissionError):
            self.inbox.acknowledge(ack)

    def test_acceptance_cannot_be_overwritten_by_terminal_ack(self):
        command = self.command()
        self.accept(command)
        ack = AgentCommandAcknowledgement(
            command_id=command.command_id, node_id="node-a",
            workload_id="web", workload_generation=1, controller_epoch=4,
            status=AcknowledgementStatus.ACCEPTED,
            acknowledged_at=self.now.isoformat(), correlation_id="trace-1",
        )
        with self.assertRaises(ValueError):
            self.inbox.acknowledge(ack)

    def test_duplicate_acceptance_reports_in_progress_without_releasing_claim(self):
        command=self.command()
        self.accept(command)
        claimed=self.inbox.claim_pending("worker-a",now=self.now)
        self.assertEqual(len(claimed),1)
        duplicate=self.accept(command)
        self.assertTrue(duplicate.duplicate)
        self.assertEqual(duplicate.acknowledgement.status,AcknowledgementStatus.ACCEPTED)
        self.assertIn("already claimed",duplicate.acknowledgement.detail)
        self.assertEqual(self.inbox.claim_pending("worker-b",now=self.now),())

    def test_file_backed_claim_is_exclusive_and_reclaimed_after_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            path=str(Path(directory)/"claims.sqlite3")
            first=AgentCommandInbox(path,local_node_id="node-a")
            second=AgentCommandInbox(path,local_node_id="node-a")
            command=self.command()
            try:
                first.accept(command,current_controller_id="controller-a",
                    current_controller_epoch=4,now=self.now)
                claim_a=first.claim_pending("worker-a",lease_seconds=5,now=self.now)
                self.assertEqual(claim_a[0]["attempts"],1)
                self.assertEqual(second.claim_pending("worker-b",now=self.now+timedelta(seconds=1)),())
                claim_b=second.claim_pending("worker-b",lease_seconds=5,now=self.now+timedelta(seconds=6))
                self.assertEqual(claim_b[0]["attempts"],2)
                ack=AgentCommandAcknowledgement(
                    command_id=command.command_id,node_id="node-a",workload_id="web",
                    workload_generation=1,controller_epoch=4,
                    status=AcknowledgementStatus.SUCCEEDED,
                    acknowledged_at=(self.now+timedelta(seconds=7)).isoformat(),
                    correlation_id="trace-1",
                )
                with self.assertRaises(PermissionError):
                    first.acknowledge(ack,worker_id="worker-a")
                self.assertTrue(second.acknowledge(ack,worker_id="worker-b"))
                self.assertEqual(second.pending(),())
            finally:
                first.close()
                second.close()

    def test_processing_command_still_consumes_pending_capacity(self):
        self.inbox.close()
        self.inbox=AgentCommandInbox(local_node_id="node-a",max_pending=1)
        self.accept(self.command())
        self.inbox.claim_pending("worker-a",now=self.now)
        with self.assertRaises(CommandInboxFullError):
            self.accept(self.command(command_id="command-2",idempotency_key="idem-2"))

    def test_terminal_acknowledgement_is_durable_until_reported(self):
        command=self.command()
        self.accept(command)
        ack=AgentCommandAcknowledgement(
            command_id=command.command_id,node_id="node-a",workload_id="web",
            workload_generation=1,controller_epoch=4,
            status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=self.now.isoformat(),correlation_id="trace-1",
        )
        self.inbox.acknowledge(ack)
        self.assertEqual(self.inbox.unreported_acknowledgements(now=self.now),(ack,))
        attempts=self.inbox.record_acknowledgement_delivery_failure(
            command.command_id,"network unavailable",now=self.now
        )
        self.assertEqual(attempts,1)
        self.assertEqual(self.inbox.unreported_acknowledgements(
            now=self.now+timedelta(milliseconds=500)),())
        self.assertEqual(len(self.inbox.unreported_acknowledgements(
            now=self.now+timedelta(seconds=2))),1)
        self.inbox.mark_acknowledgement_reported(
            command.command_id,now=self.now+timedelta(seconds=2)
        )
        self.assertEqual(self.inbox.unreported_acknowledgements(
            now=self.now+timedelta(seconds=3)),())

    def test_file_backed_inbox_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "commands.sqlite3")
            first = AgentCommandInbox(path, local_node_id="node-a")
            first.accept(
                self.command(), current_controller_id="controller-a",
                current_controller_epoch=4, now=self.now,
            )
            first.close()
            second = AgentCommandInbox(path, local_node_id="node-a")
            try:
                duplicate = second.accept(
                    self.command(), current_controller_id="controller-a",
                    current_controller_epoch=4, now=self.now,
                )
                self.assertTrue(duplicate.duplicate)
                self.assertEqual(len(second.pending()), 1)
            finally:
                second.close()


    def test_inbox_persists_scoped_workload_generation_and_rejects_stale_commands(self):
        payload_v1 = {
            "artifact_id": "sha256:" + "a" * 64,
            "runtime": "oci",
            "scope": "project-a",
        }
        self.accept(self.command(payload=payload_v1))
        self.assertEqual(
            self.inbox.desired_generation_for_scope("web", "project-a"), 1
        )
        payload_v2 = {
            "artifact_id": "sha256:" + "b" * 64,
            "runtime": "oci",
            "scope": "project-a",
        }
        self.accept(self.command(
            command_id="command-2", idempotency_key="idem-2",
            workload_generation=2, payload=payload_v2,
        ))
        self.assertEqual(
            self.inbox.desired_generation_for_scope("web", "project-a"), 2
        )
        with self.assertRaisesRegex(PermissionError, "generation is stale"):
            self.accept(self.command(
                command_id="command-3", idempotency_key="idem-3",
                workload_generation=1, payload=payload_v1,
            ))

    def test_workload_generation_isolated_by_project_scope(self):
        self.accept(self.command(
            payload={
                "artifact_id": "sha256:" + "a" * 64,
                "runtime": "oci", "scope": "project-a",
            },
        ))
        self.accept(self.command(
            command_id="command-b", idempotency_key="idem-b",
            workload_generation=1,
            payload={
                "artifact_id": "sha256:" + "b" * 64,
                "runtime": "oci", "scope": "project-b",
            },
        ))
        self.assertEqual(
            self.inbox.desired_generation_for_scope("web", "project-a"), 1
        )
        self.assertEqual(
            self.inbox.desired_generation_for_scope("web", "project-b"), 1
        )

    def test_shared_inbox_serializes_concurrent_accepts_and_reads(self):
        from concurrent.futures import ThreadPoolExecutor

        def accept_one(index):
            command = self.command(
                command_id=f"command-{index}",
                idempotency_key=f"idem-{index}",
                workload_id=f"web-{index}",
            )
            return self.accept(command)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(accept_one, range(8)))
        self.assertEqual(len(results), 8)
        self.assertEqual(len(self.inbox.pending()), 8)


if __name__ == "__main__":
    unittest.main()
