import os
from pathlib import Path
import tempfile
import unittest

from control_plane.controller_state_backup import create_controller_state_backup
from control_plane.durable_scheduler import DurableSchedulerStore
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeRegistry
from control_plane.pki import NodeCertificateAuthority
from control_plane.pki_backup import create_ca_backup
from control_plane.recovery_drill import run_recovery_drill
from control_plane.recovery_set import build_recovery_set


class TestRecoveryDrill(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ca_secret = b"recovery-drill-ca-secret"
        self.backup_secret = b"recovery-drill-backup-secret"
        self.pki = self.root / "pki"
        self.authority = NodeCertificateAuthority(
            str(self.pki), passphrase=self.ca_secret
        )
        self.node_store = NodeStateStore(self.root / "nodes.json")
        self.registry = self.node_store.open_registry()
        self.state = self.root / "desired-state.sqlite"
        self.scheduler_path = self.root / "scheduler.sqlite"
        from control_plane.state_store import SQLiteStateRepository
        self.repository = SQLiteStateRepository(str(self.state))
        self.scheduler = DurableSchedulerStore(str(self.scheduler_path))

    def tearDown(self):
        self.scheduler.close()
        self.repository.close()
        self.authority.close()
        self.temp.cleanup()

    def _recovery_set(self):
        ca = create_ca_backup(self.authority, passphrase=self.backup_secret)
        controller = create_controller_state_backup(
            self.registry, self.repository, self.scheduler,
            passphrase=self.backup_secret,
        )
        return build_recovery_set(
            ca, controller,
            created_at=__import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            ),
        )

    def test_drill_restores_and_reopens_all_components_without_touching_live_data(self):
        backup = self._recovery_set()
        backup_path = self.root / "recovery.backup"
        backup_path.write_bytes(backup)
        result = run_recovery_drill(
            backup_path,
            backup_passphrase=self.backup_secret,
            ca_passphrase=self.ca_secret,
        )
        self.assertTrue(result["success"])
        self.assertTrue(result["active_data_modified"] is False)
        self.assertEqual(result["restored_node_count"], 0)
        self.assertEqual(set(result["checks"].values()), {"passed"})
        self.assertTrue(self.pki.joinpath("ca-key.pem").is_file())
        self.assertTrue(self.state.is_file())
        self.assertTrue(self.scheduler_path.is_file())

    def test_drill_rejects_tampered_or_wrong_secret_archive(self):
        backup_path = self.root / "recovery.backup"
        backup_path.write_bytes(self._recovery_set())
        with self.assertRaises(Exception):
            run_recovery_drill(
                backup_path,
                backup_passphrase=b"incorrect-backup-secret",
                ca_passphrase=self.ca_secret,
            )

    def test_drill_refuses_symlink_input(self):
        backup_path = self.root / "recovery.backup"
        backup_path.write_bytes(self._recovery_set())
        link = self.root / "recovery-link.backup"
        try:
            link.symlink_to(backup_path)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        with self.assertRaisesRegex(ValueError, "not a symlink"):
            run_recovery_drill(
                link,
                backup_passphrase=self.backup_secret,
                ca_passphrase=self.ca_secret,
            )


if __name__ == "__main__":
    unittest.main()
