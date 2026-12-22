from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest

from control_plane.agent_commands import (
    AcknowledgementStatus, AgentCommand, AgentCommandInbox, AgentOperation,
)
from control_plane.nodes import NodeHealth, NodeTrustState
from control_plane.node_agent import NodeAgent
from control_plane.remote_gateway import RemoteTransportGateway
from control_plane.state_store import SQLiteStateRepository


class FakeVolumeProvider:
    def __init__(self):
        self.provisioned = []
        self.snapshots = {}
        self.deleted_snapshots = []
        self.failure = None

    def provision(self, scope, volume_id, capacity_bytes, *, inode_limit=None):
        if self.failure is not None:
            raise self.failure
        self.provisioned.append((scope, volume_id, capacity_bytes))
        return SimpleNamespace(
            scope=scope, volume_id=volume_id, node_id="node-a",
            path="/private/node/path", capacity_bytes=capacity_bytes,
            created_at="2026-12-22T00:00:00+00:00",
            attached_to=None, attached_generation=None, used_bytes=0,
            quota_enforced=True,
            inode_limit=inode_limit,
            inode_quota_enforced=inode_limit is not None,
        )

    def get_snapshot(self, snapshot_id):
        return self.snapshots[snapshot_id]

    def delete_snapshot(self, snapshot_id):
        self.deleted_snapshots.append(snapshot_id)
        return True


class RemoteStorageCommandTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.inbox = AgentCommandInbox(local_node_id="node-a", max_pending=10)
        self.provider = FakeVolumeProvider()
        self.runtime = SimpleNamespace(volume_provider=self.provider)
        self.generation_calls = []
        self.agent = NodeAgent(
            node_id="node-a",
            inbox=self.inbox,
            runtime=self.runtime,
            current_controller=lambda: ("controller-a", 7),
            desired_generation=lambda workload_id: 1,
            desired_generation_for_scope=lambda workload_id, scope: (
                self.generation_calls.append((workload_id, scope)) or 1
            ),
            clock=lambda: self.now,
        )

    def tearDown(self):
        self.inbox.close()

    def submit(self, payload, *, workload_id="db", generation=99):
        command = AgentCommand(
            target_node_id="node-a",
            workload_id=workload_id,
            workload_generation=generation,
            operation=AgentOperation.MANAGE_STORAGE,
            controller_id="controller-a",
            controller_epoch=7,
            idempotency_key=f"storage-{workload_id}-{generation}",
            correlation_id="storage-test",
            issued_at=(self.now - timedelta(seconds=1)).isoformat(),
            deadline=(self.now + timedelta(seconds=30)).isoformat(),
            payload=payload,
        )
        return self.inbox.accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=7,
            now=self.now,
        )

    def test_remote_storage_provision_executes_and_does_not_leak_host_path(self):
        accepted = self.submit({
            "action": "provision", "scope": "project-a",
            "volume_id": "database", "capacity_bytes": 8192,
        }, workload_id="database")
        self.assertTrue(accepted.accepted)
        result = self.agent.run_once()
        self.assertEqual(result[0].status, AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(self.provider.provisioned, [("project-a", "database", 8192)])
        self.assertEqual(self.generation_calls, [])
        row = self.inbox.get(accepted.command_id)
        self.assertNotIn("/private/node/path", row["ack_detail"])
        self.assertIn('"quota_enforced":true', row["ack_detail"])

    def test_remote_storage_inode_limit_is_forwarded_and_reported(self):
        accepted = self.submit({
            "action": "provision", "scope": "project-a",
            "volume_id": "database-inodes", "capacity_bytes": 8192,
            "inode_limit": 512,
        }, workload_id="database")
        self.assertTrue(accepted.accepted)
        result = self.agent.run_once()
        self.assertEqual(result[0].status, AcknowledgementStatus.SUCCEEDED)
        self.assertEqual(
            self.provider.provisioned,
            [("project-a", "database-inodes", 8192)],
        )
        row = self.inbox.get(accepted.command_id)
        self.assertIn('"inode_limit":512', row["ack_detail"])
        self.assertIn('"inode_quota_enforced":true', row["ack_detail"])

    def test_remote_storage_provider_errors_do_not_leak_host_paths(self):
        self.provider.failure = PermissionError("/private/node/storage/secret denied")
        accepted = self.submit({
            "action": "provision", "scope": "project-a",
            "volume_id": "database", "capacity_bytes": 8192,
        })
        result = self.agent.run_once()
        self.assertEqual(result[0].status, AcknowledgementStatus.FAILED)
        row = self.inbox.get(accepted.command_id)
        self.assertNotIn("/private/node/storage/secret", row["ack_detail"])
        self.assertIn("PermissionError", row["ack_detail"])

    def test_storage_commands_do_not_poison_workload_generation_fences(self):
        self.submit({
            "action": "provision", "scope": "project-a",
            "volume_id": "database", "capacity_bytes": 8192,
        }, workload_id="web", generation=99)
        self.agent.run_once()
        workload = AgentCommand(
            target_node_id="node-a", workload_id="web", workload_generation=1,
            operation=AgentOperation.START_WORKLOAD, controller_id="controller-a",
            controller_epoch=7, idempotency_key="workload-web",
            correlation_id="workload-test",
            issued_at=(self.now - timedelta(seconds=1)).isoformat(),
            deadline=(self.now + timedelta(seconds=30)).isoformat(),
            payload={
                "artifact_id": "sha256:" + "a" * 64, "runtime": "oci",
                "scope": "project-a",
            },
        )
        result = self.inbox.accept(
            workload, current_controller_id="controller-a",
            current_controller_epoch=7, now=self.now,
        )
        self.assertTrue(result.accepted)

    def test_snapshot_delete_is_fenced_to_the_requested_project_scope(self):
        self.provider.snapshots["snap-1"] = SimpleNamespace(scope="other-project")
        accepted = self.submit({
            "action": "delete_snapshot", "scope": "project-a",
            "snapshot_id": "snap-1",
        }, workload_id="snap-1")
        result = self.agent.run_once()
        self.assertEqual(result[0].status, AcknowledgementStatus.REJECTED)
        self.assertEqual(self.provider.deleted_snapshots, [])

    def test_storage_payload_rejects_unknown_action_and_missing_scope(self):
        with self.assertRaisesRegex(ValueError, "allow-listed"):
            self.submit({"action": "run_shell", "command": "whoami"})
        with self.assertRaisesRegex(ValueError, "missing or unsupported"):
            self.submit({
                "action": "delete_snapshot", "snapshot_id": "snap-1",
            })


class FakeRemoteInbox:
    def __init__(self):
        self.command = None
        self.calls = 0

    def accept(self, command, **kwargs):
        self.calls += 1
        self.command = command
        return SimpleNamespace(
            command_id=command.command_id, accepted=True, duplicate=False,
            accepted_at=command.issued_at,
            acknowledgement=SimpleNamespace(
                status=AcknowledgementStatus.ACCEPTED,
                correlation_id=command.correlation_id,
            ),
        )


class RemoteGatewayStorageTests(unittest.TestCase):
    def gateway(self, *, lease_until=None):
        gateway = object.__new__(RemoteTransportGateway)
        gateway.repository = SQLiteStateRepository()
        self.addCleanup(gateway.repository.close)
        gateway.fleet = SimpleNamespace(get=lambda node_id: SimpleNamespace(
            trust_state=NodeTrustState.TRUSTED, health=NodeHealth.ONLINE
        ))
        gateway.remote_inboxes = {"node-a": FakeRemoteInbox()}
        gateway.local_inbox_for_node = None
        now = datetime.now(timezone.utc)
        gateway.controller_lease = lambda: (
            "controller-a", 7,
            (lease_until or now + timedelta(minutes=1)).isoformat(),
        )
        return gateway

    def test_gateway_submits_storage_operation_only_to_trusted_online_node(self):
        gateway = self.gateway()
        result = gateway.manage_remote_storage("node-a", {
            "action": "provision", "scope": "project-a",
            "volume_id": "database", "capacity_bytes": 8192,
        })
        command = gateway.remote_inboxes["node-a"].command
        self.assertTrue(result["accepted"])
        self.assertEqual(command.operation, AgentOperation.MANAGE_STORAGE)
        self.assertEqual(command.target_node_id, "node-a")
        self.assertEqual(command.payload["volume_id"], "database")
        self.assertEqual(result["status"], "DELIVERED")

    def test_gateway_retries_with_same_idempotency_key_return_original_command(self):
        gateway = self.gateway()
        payload = {
            "action": "provision", "scope": "project-a",
            "volume_id": "database", "capacity_bytes": 8192,
        }
        first = gateway.manage_remote_storage(
            "node-a", payload, idempotency_key="create-db-once"
        )
        second = gateway.manage_remote_storage(
            "node-a", payload, idempotency_key="create-db-once"
        )
        self.assertEqual(first["command_id"], second["command_id"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(gateway.remote_inboxes["node-a"].calls, 1)

    def test_gateway_rejects_reusing_idempotency_key_for_different_payload(self):
        gateway = self.gateway()
        gateway.manage_remote_storage(
            "node-a",
            {"action": "provision", "scope": "project-a",
             "volume_id": "database", "capacity_bytes": 8192},
            idempotency_key="create-db-once",
        )
        with self.assertRaisesRegex(ValueError, "different storage operation"):
            gateway.manage_remote_storage(
                "node-a",
                {"action": "provision", "scope": "project-a",
                 "volume_id": "database", "capacity_bytes": 16384},
                idempotency_key="create-db-once",
            )

    def test_gateway_rejects_expired_controller_lease(self):
        gateway = self.gateway(
            lease_until=datetime.now(timezone.utc) - timedelta(seconds=1)
        )
        with self.assertRaisesRegex(PermissionError, "expired"):
            gateway.manage_remote_storage("node-a", {
                "action": "list_volumes", "scope": "project-a",
            })

    def test_gateway_rejects_untrusted_or_offline_nodes(self):
        gateway = self.gateway()
        gateway.fleet.get = lambda node_id: SimpleNamespace(
            trust_state=NodeTrustState.PENDING, health=NodeHealth.ONLINE
        )
        with self.assertRaisesRegex(PermissionError, "not trusted"):
            gateway.manage_remote_storage("node-a", {
                "action": "list_volumes", "scope": "project-a",
            })
        gateway.fleet.get = lambda node_id: SimpleNamespace(
            trust_state=NodeTrustState.TRUSTED, health=NodeHealth.OFFLINE
        )
        with self.assertRaisesRegex(PermissionError, "not online"):
            gateway.manage_remote_storage("node-a", {
                "action": "list_volumes", "scope": "project-a",
            })


if __name__ == "__main__":
    unittest.main()
