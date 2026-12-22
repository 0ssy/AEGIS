import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from control_plane.controller_state_backup import create_controller_state_backup
from control_plane.durable_scheduler import DurableSchedulerStore
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.pki import NodeCertificateAuthority
from control_plane.pki_backup_service import PKIBackupScheduler
from control_plane.recovery_set import read_recovery_set, restore_recovery_set
from control_plane.state_store import SQLiteStateRepository


class TestPairedRecoverySetScheduler(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.ca_passphrase = b"recovery-set-ca-secret-material"
        self.backup_passphrase = b"recovery-set-backup-secret-material"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=self.ca_passphrase
        )
        self.fleet = NodeFleet(NodeStateStore(self.root / "nodes.json"))
        self.state = SQLiteStateRepository(str(self.root / "state.sqlite"))
        self.scheduler_store = DurableSchedulerStore(str(self.root / "scheduler.sqlite"))
        self.barrier_entered = False

    def tearDown(self):
        self.state.close()
        self.scheduler_store.close()
        self.authority.close()
        self.temporary.cleanup()

    @contextmanager
    def quiesce(self):
        self.barrier_entered = True
        yield

    def provider(self, passphrase):
        return create_controller_state_backup(
            self.fleet.placement_registry,
            self.state,
            self.scheduler_store,
            passphrase=passphrase,
        )

    def test_scheduler_writes_one_verified_paired_recovery_set(self):
        scheduler = PKIBackupScheduler(
            self.authority,
            backup_directory=str(self.root / "backups"),
            ca_passphrase_provider=lambda: self.ca_passphrase,
            backup_passphrase_provider=lambda: self.backup_passphrase,
            controller_state_backup_provider=self.provider,
            recovery_set_quiesce=self.quiesce,
            clock=lambda: datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc),
        )
        result = scheduler.run_once()
        self.assertTrue(self.barrier_entered)
        self.assertTrue(result.controller_state_included)
        self.assertTrue(result.backup_path.name.startswith("aegis-recovery-set-"))
        manifest, ca_archive, controller_archive = read_recovery_set(
            result.backup_path.read_bytes()
        )
        self.assertEqual(manifest["version"], 1)
        self.assertTrue(ca_archive)
        self.assertTrue(controller_archive)
        restored = restore_recovery_set(
            result.backup_path.read_bytes(),
            self.root / "restored-pair",
            backup_passphrase=self.backup_passphrase,
            ca_passphrase=self.ca_passphrase,
        )
        self.assertTrue((restored / "pki" / "ca-cert.pem").is_file())
        self.assertTrue((restored / "controller" / "nodes.json").is_file())

    def test_controller_state_provider_requires_quiescence_barrier(self):
        with self.assertRaisesRegex(ValueError, "must be supplied together"):
            PKIBackupScheduler(
                self.authority,
                backup_directory=str(self.root / "invalid"),
                ca_passphrase_provider=lambda: self.ca_passphrase,
                backup_passphrase_provider=lambda: self.backup_passphrase,
                controller_state_backup_provider=self.provider,
            )


if __name__ == "__main__":
    unittest.main()
