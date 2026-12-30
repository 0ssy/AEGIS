"""Encrypted incremental ZFS send/receive provider for volume replication.

This is an optional host adapter. It requires ZFS on both nodes, a pre-created
remote parent dataset, SSH key authentication, and a raw-send-capable encrypted
source dataset. It does not change the default local filesystem provider.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import posixpath
import re
import shlex
import subprocess
import tempfile
import uuid
from typing import Any, Callable, Mapping

from .volume_replication import FencingProof, VolumeReplicationError, VolumeReplicationPolicy


_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$")
_SNAPSHOT = re.compile(r"^aegis-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")
_GUID = re.compile(r"^[0-9]+$")


class ZFSBlockReplicationProvider:
    """Create encrypted incremental ZFS streams and receive read-only replicas."""

    def __init__(
        self,
        *,
        source_node_id: str,
        destination_node_id: str,
        local_dataset_root: str,
        remote_dataset_root: str,
        remote_host: str,
        remote_user: str,
        identity_file: str,
        known_hosts_file: str,
        destination_mountpoint: Callable[[VolumeReplicationPolicy], str],
        temporary_dir: str,
        verify_fencing_proof: Callable[[FencingProof], bool] | None = None,
        zfs_executable: str = "zfs",
        ssh_executable: str = "ssh",
        port: int = 22,
        timeout_seconds: float = 1800.0,
        retention_count: int = 8,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not isinstance(source_node_id, str) or not source_node_id.strip():
            raise ValueError("source_node_id is required")
        if not isinstance(destination_node_id, str) or not destination_node_id.strip():
            raise ValueError("destination_node_id is required")
        if not isinstance(remote_host, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", remote_host):
            raise ValueError("remote_host is invalid")
        if not isinstance(remote_user, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", remote_user):
            raise ValueError("remote_user is invalid")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("SSH port must be between 1 and 65535")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if not isinstance(retention_count, int) or isinstance(retention_count, bool) or retention_count < 2:
            raise ValueError("retention_count must be at least two snapshots")
        if not callable(runner) or not callable(clock) or not callable(destination_mountpoint):
            raise ValueError("runner, clock, and destination_mountpoint must be callable")
        if verify_fencing_proof is not None and not callable(verify_fencing_proof):
            raise ValueError("verify_fencing_proof must be callable")
        self.source_node_id = source_node_id
        self.destination_node_id = destination_node_id
        self.local_dataset_root = self._validate_dataset(local_dataset_root)
        self.remote_dataset_root = self._validate_dataset(remote_dataset_root)
        self.remote_host = remote_host
        self.remote_user = remote_user
        self.identity_file = self._private_file(identity_file, "SSH identity")
        self.known_hosts_file = self._private_file(known_hosts_file, "SSH known-hosts")
        self.destination_mountpoint = destination_mountpoint
        self.verify_fencing_proof = verify_fencing_proof
        self.temporary_dir = Path(temporary_dir).expanduser()
        if self.temporary_dir.is_symlink():
            raise ValueError("ZFS stream directory must not be a symbolic link")
        self.temporary_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.temporary_dir, 0o700)
        self.zfs_executable = zfs_executable
        self.ssh_executable = ssh_executable
        self.port = port
        self.timeout_seconds = float(timeout_seconds)
        self.retention_count = retention_count
        self.runner = runner
        self.clock = clock

    @staticmethod
    def _private_file(value: str, label: str) -> str:
        path = Path(value).expanduser()
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{label} must be an existing regular file")
        if os.name != "nt" and path.stat().st_mode & 0o077:
            raise ValueError(f"{label} permissions must be owner-only")
        return str(path.resolve(strict=True))

    @staticmethod
    def _validate_dataset(value: str) -> str:
        if not isinstance(value, str) or not value or len(value) > 240:
            raise ValueError("ZFS dataset root is invalid")
        parts = value.split("/")
        if any(not _SEGMENT.fullmatch(part) for part in parts):
            raise ValueError("ZFS dataset root contains an unsafe component")
        return value

    def _dataset(self, root: str, policy: VolumeReplicationPolicy) -> str:
        if policy.source_node_id != self.source_node_id or policy.destination_node_id != self.destination_node_id:
            raise VolumeReplicationError("replication policy node identities do not match ZFS provider")
        for value, label in ((policy.scope, "scope"), (policy.volume_id, "volume_id")):
            if not isinstance(value, str) or not _SEGMENT.fullmatch(value):
                raise VolumeReplicationError(f"replication {label} is unsafe for a ZFS dataset")
        return f"{root}/{policy.scope}/{policy.volume_id}"

    def _local(self, args: list[str], *, stdout=None) -> str:
        kwargs = {
            "stderr": subprocess.PIPE,
            "timeout": self.timeout_seconds,
            "check": False,
            "text": True,
        }
        if stdout is None:
            kwargs["stdout"] = subprocess.PIPE
        else:
            kwargs["stdout"] = stdout
        try:
            result = self.runner([self.zfs_executable, *args], **kwargs)
        except (OSError, subprocess.SubprocessError) as exc:
            raise VolumeReplicationError("local ZFS command failed") from exc
        if result.returncode:
            detail = (result.stderr or "ZFS command failed")[:2000]
            raise VolumeReplicationError(detail)
        return result.stdout or ""

    def _remote(self, command: str, *, stdin=None) -> str:
        target = f"{self.remote_user}@{self.remote_host}"
        args = [
            self.ssh_executable, "-p", str(self.port),
            "-i", self.identity_file,
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + self.known_hosts_file,
            "-oIdentitiesOnly=yes",
            target, command,
        ]
        kwargs = {
            "capture_output": True, "text": True,
            "timeout": self.timeout_seconds, "check": False,
        }
        if stdin is not None:
            kwargs["stdin"] = stdin
        try:
            result = self.runner(args, **kwargs)
        except (OSError, subprocess.SubprocessError) as exc:
            raise VolumeReplicationError("remote ZFS operation failed") from exc
        if result.returncode:
            raise VolumeReplicationError((result.stderr or "remote ZFS command failed")[:2000])
        return (result.stdout or "").strip()

    def _remote_latest_snapshot(self, dataset: str) -> str | None:
        command = (
            "zfs list -H -t snapshot -o name -s creation -r "
            + shlex.quote(dataset)
        )
        target = f"{self.remote_user}@{self.remote_host}"
        args = [
            self.ssh_executable, "-p", str(self.port), "-i", self.identity_file,
            "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=" + self.known_hosts_file,
            "-oIdentitiesOnly=yes", target, command,
        ]
        try:
            result = self.runner(
                args, capture_output=True, text=True,
                timeout=self.timeout_seconds, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VolumeReplicationError("could not inspect remote ZFS snapshots") from exc
        if result.returncode:
            error = (result.stderr or "").lower()
            if "does not exist" in error or "no datasets available" in error:
                return None
            raise VolumeReplicationError((result.stderr or "remote ZFS snapshot listing failed")[:2000])
        prefix = dataset + "@"
        names = [
            line.strip().split("@", 1)[1]
            for line in (result.stdout or "").splitlines()
            if line.strip().startswith(prefix)
            and _SNAPSHOT.fullmatch(line.strip().split("@", 1)[-1])
        ]
        return names[-1] if names else ""

    def _guid(self, dataset_snapshot: str) -> str:
        value = self._local(["get", "-H", "-o", "value", "guid", dataset_snapshot]).strip()
        if not _GUID.fullmatch(value):
            raise VolumeReplicationError("ZFS returned an invalid snapshot GUID")
        return value

    def create_checkpoint(self, policy: VolumeReplicationPolicy) -> Mapping[str, Any]:
        dataset = self._dataset(self.local_dataset_root, policy)
        remote_dataset = self._dataset(self.remote_dataset_root, policy)
        self._local(["list", "-H", "-o", "name", dataset])
        encryption = self._local(["get", "-H", "-o", "value", "encryption", dataset]).strip()
        if encryption == "off":
            raise VolumeReplicationError("ZFS block replication requires an encrypted source dataset")
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("ZFS replication clock must be timezone-aware")
        now = now.astimezone(timezone.utc)
        snapshot_name = "aegis-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        self._local(["snapshot", f"{dataset}@{snapshot_name}"])
        snapshot_ref = f"{dataset}@{snapshot_name}"
        snapshot_guid = self._guid(snapshot_ref)

        previous_snapshot = self._remote_latest_snapshot(remote_dataset)
        send_args = ["send", "-w"]
        if previous_snapshot == "":
            raise VolumeReplicationError("remote ZFS dataset exists without a verified AEGIS snapshot base")
        if previous_snapshot is not None:
            previous_ref = f"{dataset}@{previous_snapshot}"
            self._local(["list", "-H", "-o", "name", previous_ref])
            local_guid = self._guid(previous_ref)
            remote_guid = self._remote(
                "zfs get -H -o value guid "
                + shlex.quote(f"{remote_dataset}@{previous_snapshot}")
            )
            if local_guid != remote_guid:
                raise VolumeReplicationError("local and remote ZFS incremental bases do not match")
            send_args.extend(["-i", previous_ref])
        send_args.append(snapshot_ref)

        descriptor, stream_name = tempfile.mkstemp(
            prefix="aegis-zfs-send-", suffix=".stream", dir=self.temporary_dir
        )
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
        stream_path = Path(stream_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                self._local(send_args, stdout=stream)
            digest_state = hashlib.sha256()
            size = 0
            with stream_path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest_state.update(chunk)
                    size += len(chunk)
            digest = digest_state.hexdigest()
            if size < 1:
                raise VolumeReplicationError("ZFS send produced an empty replication stream")
            return {
                "source_node_id": policy.source_node_id,
                "backup_id": snapshot_name,
                "sha256": digest,
                "size_bytes": size,
                "created_at": now.isoformat(),
                "dataset": dataset,
                "snapshot_name": snapshot_name,
                "snapshot_guid": snapshot_guid,
                "previous_snapshot": previous_snapshot,
                "stream_path": str(stream_path),
            }
        except Exception:
            stream_path.unlink(missing_ok=True)
            raise

    def replicate_checkpoint(
        self, policy: VolumeReplicationPolicy, checkpoint: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        remote_dataset = self._dataset(self.remote_dataset_root, policy)
        stream_path = Path(str(checkpoint.get("stream_path", "")))
        owned_stream = (
            stream_path.parent.resolve() == self.temporary_dir.resolve()
            and stream_path.name.startswith("aegis-zfs-send-")
            and stream_path.suffix == ".stream"
        )
        try:
            if not owned_stream or stream_path.is_symlink() or not stream_path.is_file():
                raise VolumeReplicationError("ZFS send stream is missing or unsafe")
            digest_state = hashlib.sha256()
            size = 0
            with stream_path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest_state.update(chunk)
                    size += len(chunk)
            data_digest = digest_state.hexdigest()
            if data_digest != checkpoint.get("sha256") or size != checkpoint.get("size_bytes"):
                raise VolumeReplicationError("ZFS send stream digest or size changed before transfer")
            remote_base = self._remote_latest_snapshot(remote_dataset)
            if remote_base != checkpoint.get("previous_snapshot"):
                raise VolumeReplicationError("remote ZFS replication base changed after checkpoint creation")
            if remote_base == "":
                raise VolumeReplicationError("remote ZFS dataset has no safe incremental base")
            if remote_base is not None:
                remote_readonly = self._remote(
                    "zfs get -H -o value readonly " + shlex.quote(remote_dataset)
                )
                remote_mounted = self._remote(
                    "zfs get -H -o value mounted " + shlex.quote(remote_dataset)
                )
                if remote_readonly != "on" or remote_mounted == "yes":
                    raise VolumeReplicationError("refusing to replicate into a writable or mounted destination")
            command = (
                "zfs receive -u -o readonly=on -o mountpoint=none "
                + shlex.quote(remote_dataset)
            )
            with stream_path.open("rb") as stream:
                self._remote(command, stdin=stream)
            return {
                "destination_node_id": policy.destination_node_id,
                "sha256": checkpoint["sha256"],
                "size_bytes": checkpoint["size_bytes"],
                "snapshot_guid": checkpoint["snapshot_guid"],
                "snapshot_name": checkpoint["snapshot_name"],
                "remote_reference": (
                    f"zfs://{self.remote_host}/{remote_dataset}@{checkpoint['snapshot_name']}?guid={checkpoint['snapshot_guid']}"
                ),
            }
        finally:
            if owned_stream:
                stream_path.unlink(missing_ok=True)

    def verify_checkpoint(
        self, policy: VolumeReplicationPolicy,
        checkpoint: Mapping[str, Any], receipt: Mapping[str, Any],
    ) -> bool:
        if (
            receipt.get("destination_node_id") != policy.destination_node_id
            or receipt.get("sha256") != checkpoint.get("sha256")
            or receipt.get("snapshot_guid") != checkpoint.get("snapshot_guid")
        ):
            return False
        remote_dataset = self._dataset(self.remote_dataset_root, policy)
        snapshot_name = checkpoint.get("snapshot_name")
        if not isinstance(snapshot_name, str) or not _SNAPSHOT.fullmatch(snapshot_name):
            return False
        guid = self._remote(
            "zfs get -H -o value guid "
            + shlex.quote(f"{remote_dataset}@{snapshot_name}")
        )
        readonly = self._remote(
            "zfs get -H -o value readonly " + shlex.quote(remote_dataset)
        )
        return guid == checkpoint.get("snapshot_guid") and readonly == "on"

    def _remote_snapshot_names(self, dataset: str) -> tuple[str, ...]:
        try:
            output = self._remote(
                "zfs list -H -t snapshot -o name -s creation -r "
                + shlex.quote(dataset)
            )
        except VolumeReplicationError as exc:
            if "does not exist" in str(exc).lower() or "no datasets available" in str(exc).lower():
                return ()
            raise
        prefix = dataset + "@"
        return tuple(
            line.strip().split("@", 1)[1]
            for line in output.splitlines()
            if line.strip().startswith(prefix)
            and _SNAPSHOT.fullmatch(line.strip().split("@", 1)[-1])
        )

    def prune(self, policy: VolumeReplicationPolicy) -> tuple[str, ...]:
        """Retain a bounded snapshot window while preserving the last common base."""
        local_dataset = self._dataset(self.local_dataset_root, policy)
        remote_dataset = self._dataset(self.remote_dataset_root, policy)
        local_output = self._local([
            "list", "-H", "-t", "snapshot", "-o", "name",
            "-s", "creation", "-r", local_dataset,
        ])
        local_prefix = local_dataset + "@"
        local_names = [
            line.strip().split("@", 1)[1]
            for line in local_output.splitlines()
            if line.strip().startswith(local_prefix)
            and _SNAPSHOT.fullmatch(line.strip().split("@", 1)[-1])
        ]
        remote_names = list(self._remote_snapshot_names(remote_dataset))
        common_base = remote_names[-1] if remote_names else None
        keep_local = set(local_names[-self.retention_count:])
        if common_base is not None:
            keep_local.add(common_base)
        removed = []
        for name in local_names:
            if name not in keep_local:
                self._local(["destroy", f"{local_dataset}@{name}"])
                removed.append(f"local:{name}")
        for name in remote_names[:-self.retention_count]:
            self._remote("zfs destroy " + shlex.quote(f"{remote_dataset}@{name}"))
            removed.append(f"remote:{name}")
        return tuple(removed)

    def promote_replica(
        self, policy: VolumeReplicationPolicy, checkpoint: Any, proof: FencingProof
    ) -> Mapping[str, Any]:
        if (
            not isinstance(proof, FencingProof)
            or proof.volume_id != policy.volume_id
            or proof.source_node_id != policy.source_node_id
            or proof.fencing_epoch <= policy.fencing_epoch
            or self.verify_fencing_proof is None
            or self.verify_fencing_proof(proof) is not True
        ):
            raise VolumeReplicationError("ZFS promotion requires a cryptographically verified source-fencing proof")
        remote_dataset = self._dataset(self.remote_dataset_root, policy)
        mountpoint = self.destination_mountpoint(policy)
        if (
            not isinstance(mountpoint, str) or not mountpoint.startswith("/")
            or mountpoint == "/" or posixpath.normpath(mountpoint) != mountpoint
            or ".." in mountpoint.split("/")
            or "\\" in mountpoint or "," in mountpoint
        ):
            raise ValueError("destination mountpoint must be an absolute normalized non-root path")
        reference = checkpoint.remote_reference
        prefix = f"zfs://{self.remote_host}/{remote_dataset}@"
        if not isinstance(reference, str) or not reference.startswith(prefix) or "?guid=" not in reference:
            raise VolumeReplicationError("recorded ZFS checkpoint reference is invalid")
        snapshot_name, snapshot_guid = reference[len(prefix):].split("?guid=", 1)
        if (
            snapshot_name != checkpoint.backup_id
            or not _SNAPSHOT.fullmatch(snapshot_name)
            or not _GUID.fullmatch(snapshot_guid)
        ):
            raise VolumeReplicationError("recorded ZFS checkpoint identity is invalid")
        if not self.verify_checkpoint(
            policy,
            {
                "snapshot_name": snapshot_name,
                "snapshot_guid": snapshot_guid,
                "sha256": checkpoint.sha256,
            },
            {
                "destination_node_id": policy.destination_node_id,
                "sha256": checkpoint.sha256,
                "snapshot_guid": snapshot_guid,
            },
        ):
            raise VolumeReplicationError("destination ZFS checkpoint is not verified")
        readonly = self._remote("zfs get -H -o value readonly " + shlex.quote(remote_dataset))
        mounted = self._remote("zfs get -H -o value mounted " + shlex.quote(remote_dataset))
        keystatus = self._remote("zfs get -H -o value keystatus " + shlex.quote(remote_dataset))
        if readonly != "on" or mounted == "yes" or keystatus != "available":
            raise VolumeReplicationError("destination ZFS dataset is not a locked/read-only standby")
        try:
            self._remote("zfs set readonly=off " + shlex.quote(remote_dataset))
            self._remote("zfs set canmount=on " + shlex.quote(remote_dataset))
            self._remote("zfs set mountpoint=" + shlex.quote(mountpoint) + " " + shlex.quote(remote_dataset))
            self._remote("zfs mount " + shlex.quote(remote_dataset))
            mounted_after = self._remote("zfs get -H -o value mounted " + shlex.quote(remote_dataset))
            readonly_after = self._remote("zfs get -H -o value readonly " + shlex.quote(remote_dataset))
            if mounted_after != "yes" or readonly_after != "off":
                raise VolumeReplicationError("destination ZFS promotion could not be verified")
        except Exception:
            # Never leave a failed candidate writable. A rollback failure is
            # still surfaced; the coordinator will keep failover incomplete.
            try:
                current_mount = self._remote("zfs get -H -o value mounted " + shlex.quote(remote_dataset))
                if current_mount == "yes":
                    self._remote("zfs unmount " + shlex.quote(remote_dataset))
                self._remote("zfs set readonly=on " + shlex.quote(remote_dataset))
                self._remote("zfs set canmount=off " + shlex.quote(remote_dataset))
            except Exception:
                pass
            raise
        return {
            "active_node_id": policy.destination_node_id,
            "volume_id": policy.volume_id,
            "fencing_epoch": proof.fencing_epoch,
            "mountpoint": mountpoint,
        }
