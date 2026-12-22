import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from control_plane.volume_replication import (
    FencingProof, LocalFilesystemCheckpointProvider, RemoteGatewayBackupReplicator,
    VolumeReplicationCoordinator,
    VolumeReplicationError, VolumeReplicationStore,
)


class FakeClock:
    def __init__(self):
        self.value = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += timedelta(seconds=seconds)


class FakeStorageProvider:
    def __init__(self, encrypted=True):
        self.encrypted = encrypted
        self.deleted_snapshots = []
        self.deleted_backups = []
        self.pruned = []

    def create_snapshot(self, scope, volume_id, snapshot_id=None):
        return type("Snapshot", (), {"snapshot_id": snapshot_id})()

    def create_backup(self, snapshot_id, backup_id=None):
        return type("Backup", (), {
            "backup_id": backup_id, "scope": "project-a", "volume_id": "data",
            "sha256": "a" * 64, "size_bytes": 128, "source_node_id": "node-a",
            "created_at": "2026-12-22T12:00:00+00:00",
            "encryption_key_id": "key-1" if self.encrypted else None,
        })()

    def delete_snapshot(self, snapshot_id):
        self.deleted_snapshots.append(snapshot_id)
        return True

    def delete_backup(self, backup_id):
        self.deleted_backups.append(backup_id)
        return True

    def prune_backups(self, scope, volume_id, *, keep_last):
        self.pruned.append(("backups", keep_last))
        return 2

    def prune_snapshots(self, scope, volume_id, *, keep_last):
        self.pruned.append(("snapshots", keep_last))
        return 3


class TestVolumeReplicationCoordinator(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = VolumeReplicationStore(str(Path(self.temp.name) / "replication.sqlite"))
        self.clock = FakeClock()
        self.online = True
        self.promotions = []
        self.fence_calls = []
        self.coordinator = VolumeReplicationCoordinator(
            self.store,
            create_checkpoint=lambda policy: {
                "backup_id": "backup-1", "sha256": "a" * 64,
                "size_bytes": 128, "source_node_id": policy.source_node_id,
                "created_at": self.clock().isoformat(),
            },
            replicate_checkpoint=lambda policy, checkpoint: {
                "destination_node_id": policy.destination_node_id,
                "sha256": checkpoint["sha256"], "remote_reference": "remote:backup-1",
            },
            verify_checkpoint=lambda policy, checkpoint, receipt: True,
            source_online=lambda policy: self.online,
            fence_source=lambda policy: self._proof(policy),
            verify_fence=lambda proof: proof.signature == "valid-signature",
            promote_replica=self._promote,
            clock=self.clock,
        )
        self.policy = self.store.create_policy(
            scope="project-a", volume_id="data",
            source_node_id="node-a", destination_node_id="node-b",
            interval_seconds=10, max_checkpoint_age_seconds=30,
            unreachable_grace_seconds=5, now=self.clock(),
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def _promote(self, policy, checkpoint, proof):
        self.promotions.append(
            (policy.destination_node_id, checkpoint.checkpoint_id, proof.fencing_epoch)
        )
        return {
            "active_node_id": policy.destination_node_id,
            "volume_id": policy.volume_id,
            "fencing_epoch": proof.fencing_epoch,
        }

    def _proof(self, policy):
        self.fence_calls.append(policy.source_node_id)
        return FencingProof(
            volume_id=policy.volume_id, source_node_id=policy.source_node_id,
            fencing_epoch=policy.fencing_epoch + 1,
            issued_at=self.clock().isoformat(),
            expires_at=(self.clock() + timedelta(minutes=2)).isoformat(),
            authority="host-fencer", signature="valid-signature",
        )

    def test_checkpoint_is_recorded_only_after_matching_remote_verification(self):
        checkpoint = self.coordinator.replicate_once(self.policy.replication_id)
        self.assertEqual(checkpoint.sequence, 1)
        self.assertEqual(checkpoint.sha256, "a" * 64)
        self.assertEqual(checkpoint.destination_node_id, "node-b")
        self.assertEqual(self.store.get(self.policy.replication_id).status, "ACTIVE")

    def test_retention_failure_does_not_discard_verified_checkpoint(self):
        self.coordinator.prune_checkpoints = lambda policy: (_ for _ in ()).throw(
            RuntimeError("backup cleanup unavailable")
        )
        checkpoint = self.coordinator.replicate_once(self.policy.replication_id)
        current = self.store.get(self.policy.replication_id)
        self.assertEqual(current.status, "ACTIVE")
        self.assertEqual(self.store.latest_checkpoint(self.policy.replication_id), checkpoint)
        self.assertIn("retention cleanup failed", current.last_error)
        self.assertEqual(self.store.events(self.policy.replication_id)[-1]["event_type"], "MAINTENANCE_WARNING")

    def test_mismatched_remote_digest_marks_replication_degraded(self):
        self.coordinator.replicate_checkpoint = lambda policy, checkpoint: {
            "destination_node_id": "node-b", "sha256": "b" * 64,
        }
        with self.assertRaisesRegex(VolumeReplicationError, "receipt"):
            self.coordinator.replicate_once(self.policy.replication_id)
        self.assertEqual(self.store.get(self.policy.replication_id).status, "DEGRADED")
        self.assertEqual(self.store.get(self.policy.replication_id).consecutive_failures, 1)

    def test_failover_waits_for_offline_grace_and_verified_checkpoint(self):
        self.coordinator.replicate_once(self.policy.replication_id)
        self.online = False
        result = self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(result.status, "ACTIVE")
        self.clock.advance(4)
        result = self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(result.status, "ACTIVE")
        self.assertEqual(self.promotions, [])
        self.clock.advance(1)
        result = self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(result.status, "PROMOTED")
        self.assertEqual(result.active_node_id, "node-b")
        self.assertEqual(self.promotions[0][0], "node-b")
        self.assertEqual(self.fence_calls, ["node-a"])

    def test_failover_fails_closed_without_fencing_provider(self):
        self.coordinator.replicate_once(self.policy.replication_id)
        self.online = False
        self.coordinator.evaluate_failover(self.policy.replication_id)
        self.clock.advance(5)
        self.coordinator.fence_source = None
        with self.assertRaisesRegex(VolumeReplicationError, "fencing provider"):
            self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(self.store.get(self.policy.replication_id).status, "ACTIVE")

    def test_failover_rejects_stale_checkpoint(self):
        self.coordinator.replicate_once(self.policy.replication_id)
        self.online = False
        self.coordinator.evaluate_failover(self.policy.replication_id)
        self.clock.advance(31)
        with self.assertRaisesRegex(VolumeReplicationError, "exceeds"):
            self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(self.promotions, [])

    def test_failover_rejects_invalid_fencing_proof(self):
        self.coordinator.replicate_once(self.policy.replication_id)
        self.online = False
        self.coordinator.evaluate_failover(self.policy.replication_id)
        self.clock.advance(5)
        self.coordinator.verify_fence = lambda proof: False
        with self.assertRaisesRegex(VolumeReplicationError, "proof is invalid"):
            self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(self.promotions, [])

    def test_promotion_failure_is_persisted_as_failed(self):
        self.coordinator.replicate_once(self.policy.replication_id)
        self.online = False
        self.coordinator.evaluate_failover(self.policy.replication_id)
        self.clock.advance(5)
        self.coordinator.promote_replica = lambda *args: (_ for _ in ()).throw(
            RuntimeError("mount failed")
        )
        with self.assertRaisesRegex(VolumeReplicationError, "promotion failed"):
            self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(self.store.get(self.policy.replication_id).status, "FAILED")

    def test_local_checkpoint_provider_creates_only_encrypted_source_backups(self):
        storage = FakeStorageProvider(encrypted=True)
        provider = LocalFilesystemCheckpointProvider(storage, source_node_id="node-a")
        checkpoint = provider(self.policy)
        self.assertEqual(checkpoint["source_node_id"], "node-a")
        self.assertEqual(checkpoint["encryption_key_id"], "key-1")
        self.assertEqual(len(storage.deleted_snapshots), 0)

    def test_local_checkpoint_provider_cleans_snapshot_when_backup_is_unencrypted(self):
        storage = FakeStorageProvider(encrypted=False)
        provider = LocalFilesystemCheckpointProvider(storage, source_node_id="node-a")
        with self.assertRaisesRegex(VolumeReplicationError, "requires an encrypted"):
            provider(self.policy)
        self.assertEqual(len(storage.deleted_backups), 1)
        self.assertEqual(len(storage.deleted_snapshots), 1)

    def test_local_checkpoint_provider_enforces_source_node_and_retention(self):
        storage = FakeStorageProvider()
        provider = LocalFilesystemCheckpointProvider(
            storage, source_node_id="node-a",
            snapshot_retention=4, backup_retention=6,
        )
        self.assertEqual(provider.prune(self.policy), (2, 3))
        self.assertEqual(storage.pruned, [("backups", 6), ("snapshots", 4)])
        with self.assertRaises(VolumeReplicationError):
            provider(type("Policy", (), {
                "source_node_id": "node-b", "scope": "project-a", "volume_id": "data",
            })())

    def test_remote_gateway_adapter_preserves_encrypted_backup_receipt(self):
        from types import SimpleNamespace
        class Gateway:
            def replicate_remote_backup(self, source, destination, backup_id, scope):
                return SimpleNamespace(
                    node_id=destination, backup_id=backup_id, scope=scope,
                    archive_sha256="a" * 64, size_bytes=128,
                    encryption_key_id="key-1",
                )
        adapter = RemoteGatewayBackupReplicator(Gateway())
        checkpoint = {
            "backup_id": "backup-1", "sha256": "a" * 64,
            "size_bytes": 128,
        }
        receipt = adapter.replicate(self.policy, checkpoint)
        self.assertEqual(receipt["destination_node_id"], "node-b")
        self.assertTrue(adapter.verify(self.policy, checkpoint, receipt))

    def test_invalid_promotion_receipt_fails_closed(self):
        self.coordinator.replicate_once(self.policy.replication_id)
        self.online = False
        self.coordinator.evaluate_failover(self.policy.replication_id)
        self.clock.advance(5)
        self.coordinator.promote_replica = lambda *args: {
            "active_node_id": "node-c",
            "volume_id": "data",
            "fencing_epoch": 1,
        }
        with self.assertRaisesRegex(VolumeReplicationError, "promotion failed"):
            self.coordinator.evaluate_failover(self.policy.replication_id)
        self.assertEqual(self.store.get(self.policy.replication_id).status, "FAILED")

    def test_policy_and_checkpoint_history_survive_restart(self):
        checkpoint = self.coordinator.replicate_once(self.policy.replication_id)
        self.store.close()
        self.store = VolumeReplicationStore(str(Path(self.temp.name) / "replication.sqlite"))
        self.assertEqual(self.store.latest_checkpoint(self.policy.replication_id), checkpoint)
        self.assertEqual(self.store.get(self.policy.replication_id).status, "ACTIVE")
        self.assertGreaterEqual(len(self.store.events(self.policy.replication_id)), 2)




class TestQuiescedCheckpointProvider(unittest.TestCase):
    def test_checkpoint_runs_inside_quiesce_window_and_resumes_before_publish(self):
        from control_plane.volume_replication import QuiescedCheckpointProvider
        events = []
        provider = QuiescedCheckpointProvider(
            lambda policy: (events.append("snapshot") or {"backup_id": "b1"}),
            quiesce=lambda policy: (events.append("quiesce") or "lock-token"),
            resume=lambda policy, token: events.append(("resume", token)),
        )
        result = provider(type("Policy", (), {})())
        self.assertEqual(result["backup_id"], "b1")
        self.assertEqual(events, ["quiesce", "snapshot", ("resume", "lock-token")])

    def test_checkpoint_failure_still_resumes_application(self):
        from control_plane.volume_replication import QuiescedCheckpointProvider
        events = []
        provider = QuiescedCheckpointProvider(
            lambda policy: (_ for _ in ()).throw(RuntimeError("snapshot failed")),
            quiesce=lambda policy: "token",
            resume=lambda policy, token: events.append(token),
        )
        with self.assertRaisesRegex(RuntimeError, "snapshot failed"):
            provider(type("Policy", (), {})())
        self.assertEqual(events, ["token"])

    def test_resume_failure_prevents_checkpoint_publication(self):
        from control_plane.volume_replication import QuiescedCheckpointProvider
        provider = QuiescedCheckpointProvider(
            lambda policy: {"backup_id": "must-not-publish"},
            quiesce=lambda policy: "token",
            resume=lambda policy, token: (_ for _ in ()).throw(RuntimeError("unlock failed")),
        )
        with self.assertRaisesRegex(VolumeReplicationError, "was not published"):
            provider(type("Policy", (), {})())

    def test_missing_quiesce_token_fails_before_snapshot(self):
        from control_plane.volume_replication import QuiescedCheckpointProvider
        snapshots = []
        provider = QuiescedCheckpointProvider(
            lambda policy: snapshots.append(True),
            quiesce=lambda policy: None,
            resume=lambda policy, token: None,
        )
        with self.assertRaisesRegex(VolumeReplicationError, "release token"):
            provider(type("Policy", (), {})())
        self.assertEqual(snapshots, [])


if __name__ == "__main__":
    unittest.main()
