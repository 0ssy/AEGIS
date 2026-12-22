import unittest
from types import SimpleNamespace

from control_plane.volume_encryption import (
    LinuxLUKSEncryptionVerifier,
    VolumeEncryptionError,
)


class LinuxLUKSEncryptionVerifierTests(unittest.TestCase):
    def test_accepts_storage_root_on_active_luks_mapper(self):
        calls = []
        def runner(args, **kwargs):
            calls.append(args)
            if args[0] == "findmnt":
                return SimpleNamespace(returncode=0, stdout="/dev/mapper/aegis-crypt[/@]\n", stderr="")
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "/dev/mapper/aegis-crypt is active and is in use.\n"
                    "  type: LUKS2\n"
                    "  device: /dev/nvme0n1p3\n"
                ),
                stderr="",
            )
        verifier = LinuxLUKSEncryptionVerifier(runner=runner)
        self.assertTrue(verifier.verify("/var/lib/aegis/storage"))
        self.assertEqual(calls[0][0], "findmnt")
        self.assertEqual(calls[1], ["cryptsetup", "status", "aegis-crypt"])

    def test_rejects_plaintext_mount_sources_without_calling_cryptsetup(self):
        calls = []
        def runner(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout="/dev/nvme0n1p3\n", stderr="")
        verifier = LinuxLUKSEncryptionVerifier(runner=runner)
        self.assertFalse(verifier.verify("/var/lib/aegis/storage"))
        self.assertEqual(len(calls), 1)

    def test_rejects_active_non_luks_device_mapper(self):
        def runner(args, **kwargs):
            if args[0] == "findmnt":
                return SimpleNamespace(returncode=0, stdout="/dev/mapper/aegis-linear\n", stderr="")
            return SimpleNamespace(
                returncode=0,
                stdout="/dev/mapper/aegis-linear is active and is in use.\n  type: PLAIN\n",
                stderr="",
            )
        verifier = LinuxLUKSEncryptionVerifier(runner=runner)
        self.assertFalse(verifier.verify("/var/lib/aegis/storage"))

    def test_fails_closed_when_mount_source_cannot_be_resolved(self):
        def runner(args, **kwargs):
            return SimpleNamespace(returncode=1, stdout="", stderr="findmnt failed")
        verifier = LinuxLUKSEncryptionVerifier(runner=runner)
        with self.assertRaisesRegex(VolumeEncryptionError, "mount source"):
            verifier.verify("/var/lib/aegis/storage")

    def test_fails_closed_when_required_host_tools_are_missing(self):
        def runner(args, **kwargs):
            raise FileNotFoundError(args[0])
        verifier = LinuxLUKSEncryptionVerifier(runner=runner)
        with self.assertRaisesRegex(VolumeEncryptionError, "findmnt"):
            verifier.verify("/var/lib/aegis/storage")


if __name__ == "__main__":
    unittest.main()
