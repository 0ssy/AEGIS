import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from control_plane.contracts import Ownership, ResourceRef
from control_plane.controller_state_backup import (
    ControllerStateBackupError,
    create_controller_state_backup,
    restore_controller_state_backup,
)
from control_plane.durable_scheduler import DurableSchedulerStore
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeTrustState
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository


class TestControllerStateBackup(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.passphrase = b"controller-state-backup-test-passphrase"
        self.now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        self.node_store = NodeStateStore(self.root / "source" / "nodes.json")
        self.fleet = NodeFleet(self.node_store)
        self.fleet.register(
            node_id="node-a",
            credential_secret=b"node-a-test-credential-secret",
            capabilities=NodeCapabilities(
                operating_system="linux", cpu_cores=4, memory_mb=8192,
                disk_gb=100, runtimes=("oci",),
            ),
        )
        self.fleet.approve("node-a")
        self.state = SQLiteStateRepository(str(self.root / "source" / "state.sqlite"))
        resource = ResourceRef(
            "web", "workload", "local", Ownership.AEGIS, {"node_id": "node-a"}
        )
        self.state.replace_desired(DesiredState(
            (ResourceState(resource, {"generation": 2, "runtime": "oci"}),),
            scope="project-a", observed_at=self.now.isoformat(),
        ))
        self.state.record_actual(ActualState(
            (ResourceState(resource, {"generation": 2, "runtime": "oci"}),),
            scope="project-a", observed_at=self.now.isoformat(),
        ))
        self.scheduler = DurableSchedulerStore(
            str(self.root / "source" / "scheduler.sqlite")
        )
        lease = self.scheduler.acquire_controller(
            "controller-a", lease_seconds=300, now=self.now
        )
        self.scheduler.acquire_workload(
            "project-a/web", "node-a", "controller-a", lease.epoch,
            lease_seconds=300, now=self.now,
        )
        self.scheduler.record_dispatch(
            "project-a/web", "node-a", "controller-a", lease.epoch,
            accepted=True, now=self.now,
        )

    def tearDown(self):
        self.state.close()
        self.scheduler.close()
        self.temporary.cleanup()

    def backup(self):
        return create_controller_state_backup(
            self.fleet.placement_registry,
            self.state,
            self.scheduler,
            passphrase=self.passphrase,
        )

    def test_encrypted_backup_restores_fleet_desired_state_outbox_and_scheduler(self):
        backup = self.backup()
        self.assertNotIn(b"node-a", backup)
        self.assertNotIn(b"controller-a", backup)
        destination = self.root / "restored-controller"
        restore_controller_state_backup(
            backup, destination, passphrase=self.passphrase
        )

        restored_nodes = NodeStateStore(destination / "nodes.json").load()
        self.assertEqual(
            restored_nodes.get("node-a").trust_state, NodeTrustState.TRUSTED
        )

        restored_state = SQLiteStateRepository(
            str(destination / "desired-state.sqlite")
        )
        try:
            snapshot = restored_state.load_snapshot("project-a")
            self.assertEqual(snapshot.desired.resources[0].resource.resource_id, "web")
            self.assertEqual(snapshot.actual.resources[0].resource.resource_id, "web")
        finally:
            restored_state.close()

        restored_scheduler = DurableSchedulerStore(
            str(destination / "scheduler.sqlite")
        )
        try:
            lease = restored_scheduler.current_controller_lease()
            self.assertIsNotNone(lease)
            self.assertEqual(lease.controller_id, "controller-a")
            self.assertEqual(lease.epoch, 1)
            self.assertEqual(
                restored_scheduler.workload("project-a/web").node_id, "node-a"
            )
        finally:
            restored_scheduler.close()

    def test_wrong_passphrase_does_not_publish_restore(self):
        backup = self.backup()
        destination = self.root / "wrong-passphrase"
        with self.assertRaisesRegex(
            ControllerStateBackupError, "authentication failed"
        ):
            restore_controller_state_backup(
                backup, destination, passphrase=b"incorrect-passphrase-long"
            )
        self.assertFalse(destination.exists())

    def test_restore_refuses_to_overwrite_existing_directory(self):
        backup = self.backup()
        destination = self.root / "existing"
        destination.mkdir()
        marker = destination / "keep.txt"
        marker.write_text("preserve", encoding="utf-8")
        with self.assertRaisesRegex(
            ControllerStateBackupError, "already exists"
        ):
            restore_controller_state_backup(
                backup, destination, passphrase=self.passphrase
            )
        self.assertEqual(marker.read_text(encoding="utf-8"), "preserve")

    def test_truncated_or_wrong_header_backup_is_rejected(self):
        with self.assertRaises(ControllerStateBackupError):
            restore_controller_state_backup(
                b"not-an-aegis-backup", self.root / "invalid",
                passphrase=self.passphrase,
            )


if __name__ == "__main__":
    unittest.main()
