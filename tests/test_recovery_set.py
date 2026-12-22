import io
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

from control_plane.recovery_set import (
    RecoverySetError, build_recovery_set, read_recovery_set,
)


class TestRecoverySetManifest(unittest.TestCase):
    def test_round_trip_binds_both_encrypted_components(self):
        ca = b"encrypted-ca-archive"
        controller = b"encrypted-controller-archive"
        created = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        result = build_recovery_set(ca, controller, created_at=created)
        manifest, restored_ca, restored_controller = read_recovery_set(result)
        self.assertEqual(restored_ca, ca)
        self.assertEqual(restored_controller, controller)
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(manifest["created_at"], created.isoformat())

    def test_tampered_component_is_rejected(self):
        result = build_recovery_set(
            b"ca-archive", b"controller-archive",
            created_at=datetime.now(timezone.utc),
        )
        output = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(result), "r") as original:
            with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as changed:
                for name in original.namelist():
                    payload = original.read(name)
                    if name == "controller-state.backup":
                        payload = b"tampered-controller"
                    changed.writestr(name, payload)
        with self.assertRaisesRegex(RecoverySetError, "integrity"):
            read_recovery_set(output.getvalue())

    def test_missing_or_extra_entries_are_rejected(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("unexpected", b"data")
        with self.assertRaises(RecoverySetError):
            read_recovery_set(output.getvalue())

    def test_non_utc_aware_timestamp_is_normalized(self):
        created = datetime(2026, 12, 22, 15, 0, tzinfo=timezone(timedelta(hours=3)))
        manifest, _, _ = read_recovery_set(
            build_recovery_set(b"ca", b"controller", created_at=created)
        )
        self.assertTrue(manifest["created_at"].endswith("+00:00"))


if __name__ == "__main__":
    unittest.main()
