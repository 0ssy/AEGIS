import subprocess
import os
import tempfile
from pathlib import Path
import unittest

from control_plane.storage import (
    LocalFilesystemVolumeProvider,
    StorageError,
    VolumeNotFoundError,
)
from control_plane.xfs_quota import XFSProjectQuotaBackend, XFSQuotaError


class FakeXFSRunner:
    def __init__(self, mountpoint, *, filesystem="xfs", options="rw,relatime,prjquota"):
        self.mountpoint = str(mountpoint)
        self.filesystem = filesystem
        self.options = options
        self.calls = []
        self.hard_limits = {}
        self.hard_inode_limits = {}

    def __call__(self, command, **kwargs):
        self.calls.append(list(command))
        if command[0] == "findmnt":
            return subprocess.CompletedProcess(
                command, 0,
                stdout=f"{self.filesystem} {self.options} {self.mountpoint}\n",
                stderr="",
            )
        if command[0] == "xfs_quota":
            operation = command[3]
            if operation == "state":
                return subprocess.CompletedProcess(
                    command, 0, stdout="Accounting: ON\nEnforcement: ON\n", stderr=""
                )
            if operation.startswith("project -s"):
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if operation.startswith("project -c"):
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if operation.startswith("project -C"):
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if operation.startswith("limit -p bhard="):
                parts = operation.split()
                limit = parts[2]
                project_id = int(parts[3])
                value = limit.split("=", 1)[1]
                if value.endswith("k"):
                    self.hard_limits[project_id] = int(value[:-1])
                elif value == "0":
                    self.hard_limits[project_id] = 0
                else:
                    raise AssertionError(f"unexpected quota limit {value!r}")
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if operation.startswith("limit -p ihard="):
                parts = operation.split()
                limit = parts[2]
                project_id = int(parts[3])
                self.hard_inode_limits[project_id] = int(limit.split("=", 1)[1])
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if operation == "report -p -i -n":
                lines = ["Project ID Used Soft Hard Warn/Grace"]
                for project_id, hard in sorted(self.hard_inode_limits.items()):
                    lines.append(f"{project_id} 0 0 {hard} 00 [------]")
                return subprocess.CompletedProcess(
                    command, 0, stdout="\n".join(lines), stderr=""
                )
            if operation == "report -p -n":
                lines = ["Project ID Used Soft Hard Warn/Grace"]
                for project_id, hard in sorted(self.hard_limits.items()):
                    lines.append(f"{project_id} 0 0 {hard} 00 [------]")
                return subprocess.CompletedProcess(
                    command, 0, stdout="\n".join(lines), stderr=""
                )
        raise AssertionError(f"unexpected command: {command!r}")


class FakeQuotaBackend:
    def __init__(self):
        self.applied = {}
        self.removed = []
        self.preflight_root = None
        self.fail_apply = False
        self.invalid_after_apply = False

    def preflight(self, root):
        self.preflight_root = root

    def apply(self, path, project_id, capacity_bytes, *, inode_limit=None):
        if self.fail_apply:
            raise XFSQuotaError("simulated quota application failure")
        self.applied[project_id] = (str(path), capacity_bytes, inode_limit)

    def verify(self, path, project_id, capacity_bytes, *, inode_limit=None):
        if self.invalid_after_apply:
            return False
        return self.applied.get(project_id) == (str(path), capacity_bytes, inode_limit)

    def remove(self, path, project_id):
        self.removed.append(project_id)
        self.applied.pop(project_id, None)


class XFSProjectQuotaBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.runner = FakeXFSRunner(self.root)
        self.backend = XFSProjectQuotaBackend(
            runner=self.runner,
            xfs_quota_executable="xfs_quota",
            findmnt_executable="findmnt",
        )
        self.backend.preflight(str(self.root))
        self.volume_path = self.root / "volume"
        self.volume_path.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_applies_and_verifies_hard_limit_without_rounding_above_request(self):
        self.backend.apply(self.volume_path, 10001, 2049)
        self.assertEqual(self.runner.hard_limits[10001], 2)
        commands = [call[3] for call in self.runner.calls if call[0] == "xfs_quota" and len(call) > 3]
        self.assertIn("limit -p bhard=2k 10001", commands)

    def test_applies_and_verifies_hard_inode_limit(self):
        self.backend.apply(
            self.volume_path, 10006, 8192, inode_limit=4096
        )
        self.assertEqual(self.runner.hard_limits[10006], 8)
        self.assertEqual(self.runner.hard_inode_limits[10006], 4096)
        commands = [
            call[3] for call in self.runner.calls
            if call[0] == "xfs_quota" and len(call) > 3
        ]
        self.assertIn("limit -p ihard=4096 10006", commands)

    def test_inode_limit_rejects_zero_boolean_and_out_of_range_values(self):
        for value in (0, True, 2_147_483_648, 1.5):
            with self.assertRaises(ValueError):
                self.backend.apply(
                    self.volume_path, 10007, 8192, inode_limit=value
                )

    def test_remove_clears_project_assignment_and_hard_limit(self):
        self.backend.apply(self.volume_path, 10002, 4096)
        self.backend.remove(self.volume_path, 10002)
        self.assertEqual(self.runner.hard_limits[10002], 0)
        self.assertEqual(self.runner.hard_inode_limits[10002], 0)
        commands = [call[3] for call in self.runner.calls if call[0] == "xfs_quota" and len(call) > 3]
        self.assertTrue(any(command.startswith("project -C") for command in commands))

    def test_preflight_rejects_non_xfs_and_missing_project_quota_mount_option(self):
        with tempfile.TemporaryDirectory() as other:
            runner = FakeXFSRunner(other, filesystem="ext4")
            backend = XFSProjectQuotaBackend(runner=runner)
            with self.assertRaisesRegex(XFSQuotaError, "require XFS"):
                backend.preflight(other)
            runner = FakeXFSRunner(other, options="rw,relatime")
            backend = XFSProjectQuotaBackend(runner=runner)
            with self.assertRaisesRegex(XFSQuotaError, "prjquota"):
                backend.preflight(other)

    def test_apply_fails_closed_when_report_does_not_show_requested_limit(self):
        self.runner.hard_limits[10003] = 0
        original = self.runner.__call__

        def mismatched(command, **kwargs):
            if command[0] == "xfs_quota" and command[3] == "report -p -n":
                return subprocess.CompletedProcess(
                    command, 0,
                    stdout="Project ID Used Soft Hard Warn/Grace\n10003 0 0 1 00 [------]\n",
                    stderr="",
                )
            return original(command, **kwargs)

        self.backend.runner = mismatched
        with self.assertRaisesRegex(XFSQuotaError, "did not report"):
            self.backend.apply(self.volume_path, 10003, 4096)

    @unittest.skipIf(os.name == "nt", "creating symbolic links requires Windows Developer Mode or elevated privilege")
    def test_rejects_small_capacity_invalid_project_id_and_symlink_path(self):
        with self.assertRaises(ValueError):
            self.backend.apply(self.volume_path, 10004, 512)
        with self.assertRaises(ValueError):
            self.backend.apply(self.volume_path, 0, 4096)
        link = self.root / "volume-link"
        link.symlink_to(self.volume_path, target_is_directory=True)
        with self.assertRaisesRegex(XFSQuotaError, "symbolic link"):
            self.backend.apply(link, 10005, 4096)


class VolumeProviderHardQuotaIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.backend = FakeQuotaBackend()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "storage"),
            node_id="node-a",
            quota_backend=self.backend,
        )

    def tearDown(self):
        self.provider.close()
        self.temp.cleanup()

    def test_provision_attach_and_delete_use_kernel_quota_backend(self):
        record = self.provider.provision(
            "project-a", "database", 8192, inode_limit=2048
        )
        self.assertTrue(record.quota_enforced)
        self.assertTrue(record.inode_quota_enforced)
        self.assertEqual(record.inode_limit, 2048)
        self.assertEqual(self.backend.preflight_root, str(self.provider.root))
        self.assertEqual(record.capacity_bytes, 8192)
        self.assertEqual(self.provider.attach(
            "project-a", "database", "postgres", generation=1
        ), record.path)
        self.provider.detach("project-a", "database", "postgres", generation=1)
        self.assertTrue(self.provider.delete("project-a", "database"))
        self.assertEqual(self.backend.removed, [10000])

    def test_inode_limit_requires_a_kernel_quota_backend(self):
        provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "admission-only"),
            node_id="node-b",
        )
        try:
            with self.assertRaisesRegex(ValueError, "quota backend"):
                provider.provision(
                    "project-a", "no-inodes", 8192, inode_limit=1024
                )
        finally:
            provider.close()

    def test_backend_apply_failure_leaves_no_volume_or_directory(self):
        self.backend.fail_apply = True
        path = self.provider._volume_path("project-a", "broken")
        with self.assertRaisesRegex(XFSQuotaError, "application failure"):
            self.provider.provision("project-a", "broken", 8192)
        self.assertFalse(path.exists())
        with self.assertRaises(VolumeNotFoundError):
            self.provider.get_volume("project-a", "broken")

    def test_quota_verification_failure_rolls_back_provisioning(self):
        self.backend.invalid_after_apply = True
        path = self.provider._volume_path("project-a", "unverified")
        with self.assertRaisesRegex(StorageError, "could not be verified"):
            self.provider.provision("project-a", "unverified", 8192)
        self.assertFalse(path.exists())
        self.assertEqual(self.backend.removed, [10000])

    def test_existing_admission_only_volume_fails_closed_when_quota_backend_is_enabled(self):
        self.provider.close()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "storage"),
            node_id="node-a",
        )
        self.provider.provision("project-a", "legacy", 8192)
        self.provider.close()
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "storage"),
            node_id="node-a",
            quota_backend=self.backend,
        )
        with self.assertRaisesRegex(StorageError, "no kernel-enforced quota"):
            self.provider.get_volume("project-a", "legacy")


if __name__ == "__main__":
    unittest.main()
