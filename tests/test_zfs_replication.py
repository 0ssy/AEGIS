import hashlib
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from control_plane.ipmi_fencing import IPMIStonithFencer
from control_plane.volume_replication import FencingProof, VolumeReplicationError
from control_plane.zfs_replication import ZFSBlockReplicationProvider


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
SOURCE_GUID = "123456789"
CURRENT_GUID = "987654321"


class ZFSRunner:
    def __init__(self):
        self.calls = []
        self.powered_off = True
        self.allow_power_off = True
        self.readonly = "on"
        self.mounted = "no"
        self.keystatus = "available"
        self.fail_mount = False

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        if command[0] == "zfs":
            args = command[1:]
            if args[:3] == ["list", "-H", "-o"]:
                return subprocess.CompletedProcess(command, 0, args[-1] + "\n", "")
            if args[:4] == ["get", "-H", "-o", "value"]:
                prop, target = args[4], args[5]
                if prop == "encryption":
                    return subprocess.CompletedProcess(command, 0, "aes-256-gcm\n", "")
                if prop == "guid":
                    value = SOURCE_GUID if "20261221" in target else CURRENT_GUID
                    return subprocess.CompletedProcess(command, 0, value + "\n", "")
            if args[0] == "snapshot":
                return subprocess.CompletedProcess(command, 0, "", "")
            if args[0] == "send":
                kwargs["stdout"].write(b"zfs-incremental-stream")
                return subprocess.CompletedProcess(command, 0, "", "")
            raise AssertionError(command)

        if command[0] == "ssh":
            remote = command[-1]
            if remote.startswith("zfs list"):
                return subprocess.CompletedProcess(
                    command, 0,
                    "tank/replica/project/volume@aegis-20261221T120000Z-abcdef12\n", "",
                )
            if "guid" in remote:
                value = SOURCE_GUID if "20261221" in remote else CURRENT_GUID
                return subprocess.CompletedProcess(command, 0, value + "\n", "")
            if "readonly" in remote and remote.startswith("zfs get"):
                return subprocess.CompletedProcess(command, 0, self.readonly + "\n", "")
            if "mounted" in remote and remote.startswith("zfs get"):
                return subprocess.CompletedProcess(command, 0, self.mounted + "\n", "")
            if "keystatus" in remote:
                return subprocess.CompletedProcess(command, 0, self.keystatus + "\n", "")
            if remote.startswith("zfs mount"):
                if self.fail_mount:
                    return subprocess.CompletedProcess(command, 1, "", "mount failed")
                self.mounted = "yes"
                return subprocess.CompletedProcess(command, 0, "", "")
            if remote.startswith("zfs unmount"):
                self.mounted = "no"
                return subprocess.CompletedProcess(command, 0, "", "")
            if remote.startswith("zfs set readonly=off"):
                self.readonly = "off"
                return subprocess.CompletedProcess(command, 0, "", "")
            if remote.startswith("zfs set readonly=on"):
                self.readonly = "on"
                return subprocess.CompletedProcess(command, 0, "", "")
            if remote.startswith("zfs receive") or remote.startswith("zfs set "):
                return subprocess.CompletedProcess(command, 0, "", "")
            raise AssertionError(remote)

        if command[0] == "ipmitool":
            if command[-2:] == ["power", "status"]:
                value = "Chassis Power is off" if self.powered_off else "Chassis Power is on"
                return subprocess.CompletedProcess(command, 0, value, "")
            if command[-2:] == ["power", "off"]:
                if self.allow_power_off:
                    self.powered_off = True
                return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(command)


class TestZFSBlockReplicationProvider(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.identity = self.root / "id_ed25519"
        self.known_hosts = self.root / "known_hosts"
        self.identity.write_text("private-key", encoding="utf-8")
        self.known_hosts.write_text("backup.example ssh-ed25519 AAAA\n", encoding="utf-8")
        if os.name != "nt":
            self.identity.chmod(0o600)
            self.known_hosts.chmod(0o600)
        self.runner = ZFSRunner()
        self.provider = ZFSBlockReplicationProvider(
            source_node_id="node-a",
            destination_node_id="node-b",
            local_dataset_root="tank/aegis",
            remote_dataset_root="tank/replica",
            remote_host="backup.example",
            remote_user="aegis",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known_hosts),
            destination_mountpoint=lambda policy: "/var/lib/aegis/volumes/vol-1",
            temporary_dir=str(self.root / "streams"),
            verify_fencing_proof=lambda proof: proof.signature == "verified-by-coordinator",
            runner=self.runner,
            clock=lambda: NOW,
        )
        self.policy = SimpleNamespace(
            source_node_id="node-a", destination_node_id="node-b",
            scope="project", volume_id="volume", fencing_epoch=4,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_creates_encrypted_incremental_stream_replicates_verifies_and_promotes(self):
        checkpoint = self.provider.create_checkpoint(self.policy)
        self.assertEqual(checkpoint["source_node_id"], "node-a")
        self.assertEqual(checkpoint["snapshot_guid"], CURRENT_GUID)
        send = next(command for command, _ in self.runner.calls if command[0] == "zfs" and command[1] == "send")
        self.assertIn("-w", send)
        self.assertIn("-i", send)
        self.assertTrue(Path(checkpoint["stream_path"]).exists())

        receipt = self.provider.replicate_checkpoint(self.policy, checkpoint)
        self.assertEqual(receipt["destination_node_id"], "node-b")
        self.assertIn("guid=" + CURRENT_GUID, receipt["remote_reference"])
        self.assertFalse(Path(checkpoint["stream_path"]).exists())
        self.assertTrue(self.provider.verify_checkpoint(self.policy, checkpoint, receipt))

        proof = FencingProof(
            volume_id="volume", source_node_id="node-a", fencing_epoch=5,
            issued_at=NOW.isoformat(),
            expires_at=(NOW + timedelta(seconds=60)).isoformat(),
            authority="test-fencer", signature="verified-by-coordinator",
        )
        stored = SimpleNamespace(
            backup_id=checkpoint["snapshot_name"],
            sha256=checkpoint["sha256"],
            remote_reference=receipt["remote_reference"],
        )
        promoted = self.provider.promote_replica(self.policy, stored, proof)
        self.assertEqual(promoted["active_node_id"], "node-b")
        self.assertEqual(promoted["fencing_epoch"], 5)
        self.assertEqual(self.runner.mounted, "yes")
        self.assertEqual(self.runner.readonly, "off")

    def test_refuses_to_replicate_into_writable_or_mounted_destination(self):
        checkpoint = self.provider.create_checkpoint(self.policy)
        self.runner.readonly = "off"
        with self.assertRaisesRegex(VolumeReplicationError, "writable or mounted"):
            self.provider.replicate_checkpoint(self.policy, checkpoint)
        self.assertFalse(Path(checkpoint["stream_path"]).exists())
        self.assertFalse(any(
            command[0] == "ssh" and command[-1].startswith("zfs receive")
            for command, _ in self.runner.calls
        ))

    def test_failed_destination_mount_rolls_back_to_read_only_standby(self):
        checkpoint = self.provider.create_checkpoint(self.policy)
        receipt = self.provider.replicate_checkpoint(self.policy, checkpoint)
        stored = SimpleNamespace(
            backup_id=checkpoint["snapshot_name"],
            sha256=checkpoint["sha256"],
            remote_reference=receipt["remote_reference"],
        )
        proof = FencingProof(
            volume_id="volume", source_node_id="node-a", fencing_epoch=5,
            issued_at=NOW.isoformat(),
            expires_at=(NOW + timedelta(seconds=60)).isoformat(),
            authority="test-fencer", signature="verified-by-coordinator",
        )
        self.runner.fail_mount = True
        with self.assertRaisesRegex(VolumeReplicationError, "mount failed"):
            self.provider.promote_replica(self.policy, stored, proof)
        self.assertEqual(self.runner.readonly, "on")
        self.assertEqual(self.runner.mounted, "no")

    def test_rejects_unencrypted_source_dataset(self):
        class UnencryptedRunner(ZFSRunner):
            def __call__(self, command, **kwargs):
                if command[0] == "zfs" and command[1:5] == ["get", "-H", "-o", "value"]:
                    if command[5] == "encryption":
                        return subprocess.CompletedProcess(command, 0, "off\n", "")
                return super().__call__(command, **kwargs)
        provider = ZFSBlockReplicationProvider(
            source_node_id="node-a", destination_node_id="node-b",
            local_dataset_root="tank/aegis", remote_dataset_root="tank/replica",
            remote_host="backup.example", remote_user="aegis",
            identity_file=str(self.identity), known_hosts_file=str(self.known_hosts),
            destination_mountpoint=lambda policy: "/var/lib/aegis/volumes/vol-1",
            temporary_dir=str(self.root / "unencrypted"),
            runner=UnencryptedRunner(), clock=lambda: NOW,
        )
        with self.assertRaisesRegex(VolumeReplicationError, "encrypted source"):
            provider.create_checkpoint(self.policy)

    def test_rejects_unsafe_scope_before_any_zfs_command(self):
        unsafe = SimpleNamespace(
            source_node_id="node-a", destination_node_id="node-b",
            scope="../escape", volume_id="volume", fencing_epoch=4,
        )
        with self.assertRaisesRegex(VolumeReplicationError, "unsafe"):
            self.provider.create_checkpoint(unsafe)
        self.assertEqual(self.runner.calls, [])


class TestIPMIStonithFencer(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.password = self.root / "bmc-password"
        self.signing_key = self.root / "fencing-signing-key"
        self.password.write_text("bmc-password-secret", encoding="utf-8")
        self.signing_key.write_bytes(b"fencing-proof-signing-key-material-32-bytes")
        if os.name != "nt":
            self.password.chmod(0o600)
            self.signing_key.chmod(0o600)
        self.runner = ZFSRunner()
        self.fencer = IPMIStonithFencer(
            source_bmc_by_node={
                "node-a": {
                    "host": "10.0.0.50",
                    "username": "admin",
                    "password_file": str(self.password),
                }
            },
            signing_key_file=str(self.signing_key),
            runner=self.runner,
            clock=lambda: NOW,
        )
        self.policy = SimpleNamespace(
            source_node_id="node-a", volume_id="volume", fencing_epoch=4
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_powers_off_source_and_returns_short_lived_verifiable_proof(self):
        self.runner.powered_off = False
        proof = self.fencer(self.policy)
        self.assertEqual(proof.fencing_epoch, 5)
        self.assertTrue(self.fencer.verify(proof))
        commands = [command for command, _ in self.runner.calls]
        self.assertTrue(any(command[-2:] == ["power", "off"] for command in commands))
        self.assertTrue(all("bmc-password-secret" not in command for command in commands))
        self.assertTrue(all("-E" in command for command in commands))

    def test_refuses_fencing_when_bmc_does_not_confirm_power_off(self):
        self.runner.powered_off = False
        self.runner.allow_power_off = False
        with self.assertRaisesRegex(VolumeReplicationError, "did not confirm"):
            self.fencer(self.policy)

    def test_expired_fencing_proof_is_rejected(self):
        proof = self.fencer(self.policy)
        late = IPMIStonithFencer(
            source_bmc_by_node={
                "node-a": {
                    "host": "10.0.0.50",
                    "username": "admin",
                    "password_file": str(self.password),
                }
            },
            signing_key_file=str(self.signing_key),
            runner=self.runner,
            clock=lambda: NOW + timedelta(seconds=61),
        )
        self.assertFalse(late.verify(proof))

    def test_rejects_tampered_or_expired_proofs(self):
        proof = self.fencer(self.policy)
        tampered = FencingProof(
            volume_id=proof.volume_id, source_node_id=proof.source_node_id,
            fencing_epoch=proof.fencing_epoch + 1, issued_at=proof.issued_at,
            expires_at=proof.expires_at, authority=proof.authority,
            signature=proof.signature,
        )
        self.assertFalse(self.fencer.verify(tampered))


if __name__ == "__main__":
    unittest.main()
