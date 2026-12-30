"""Out-of-band IPMI STONITH fencing with short-lived HMAC proofs."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Mapping

from .volume_replication import FencingProof, VolumeReplicationError, VolumeReplicationPolicy


_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_USER = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class IPMIStonithFencer:
    """Power off the source through its BMC and issue a verifiable proof.

    The BMC must be reachable out-of-band. Passwords are read from owner-only
    files and passed through IPMI_PASSWORD with ipmitool's -E flag, never argv.
    Proof verification re-queries chassis power state before allowing promotion.
    """

    def __init__(
        self,
        *,
        source_bmc_by_node: Mapping[str, Mapping[str, str]],
        signing_key_file: str,
        executable: str = "ipmitool",
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        timeout_seconds: float = 30.0,
        proof_ttl_seconds: int = 60,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        if not isinstance(source_bmc_by_node, Mapping) or not source_bmc_by_node:
            raise ValueError("source_bmc_by_node must be a non-empty mapping")
        if not callable(runner) or not callable(clock):
            raise ValueError("runner and clock must be callable")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if not isinstance(proof_ttl_seconds, int) or isinstance(proof_ttl_seconds, bool) or not 5 <= proof_ttl_seconds <= 300:
            raise ValueError("proof_ttl_seconds must be between 5 and 300")
        self.source_bmc_by_node = {}
        for node_id, config in source_bmc_by_node.items():
            if not isinstance(node_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", node_id):
                raise ValueError("BMC mapping contains an invalid node ID")
            if not isinstance(config, Mapping):
                raise ValueError("each BMC configuration must be an object")
            host, username, password_file = (
                config.get("host"), config.get("username"), config.get("password_file")
            )
            if not isinstance(host, str) or not _HOST.fullmatch(host):
                raise ValueError("BMC host is invalid")
            if not isinstance(username, str) or not _USER.fullmatch(username):
                raise ValueError("BMC username is invalid")
            self.source_bmc_by_node[node_id] = {
                "host": host,
                "username": username,
                "password_file": self._secret_file(password_file, "BMC password"),
            }
        self.signing_key = self._read_secret(signing_key_file, "fencing proof signing key", minimum=32)
        self.executable = executable
        self.runner = runner
        self.timeout_seconds = float(timeout_seconds)
        self.proof_ttl_seconds = proof_ttl_seconds
        self.clock = clock

    @staticmethod
    def _secret_file(value: str, label: str) -> str:
        path = Path(value).expanduser()
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{label} file must be a regular file")
        if os.name != "nt" and path.stat().st_mode & 0o077:
            raise ValueError(f"{label} file permissions must be owner-only")
        return str(path.resolve(strict=True))

    @staticmethod
    def _read_secret(value: str, label: str, *, minimum: int) -> bytes:
        path = Path(value).expanduser()
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{label} file must be a regular file")
        if os.name != "nt" and path.stat().st_mode & 0o077:
            raise ValueError(f"{label} file permissions must be owner-only")
        secret = path.read_bytes().rstrip(bytes((10, 13)))
        if len(secret) < minimum:
            raise ValueError(f"{label} must contain at least {minimum} bytes")
        return secret

    @staticmethod
    def _body(
        volume_id: str, source_node_id: str, fencing_epoch: int,
        issued_at: str, expires_at: str, authority: str,
    ) -> bytes:
        return json.dumps({
            "volume_id": volume_id,
            "source_node_id": source_node_id,
            "fencing_epoch": fencing_epoch,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "authority": authority,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _run(self, node_id: str, action: tuple[str, ...]) -> str:
        config = self.source_bmc_by_node.get(node_id)
        if config is None:
            raise VolumeReplicationError("no out-of-band BMC is configured for the source node")
        password = self._read_secret(config["password_file"], "BMC password", minimum=8).decode("utf-8")
        environment = os.environ.copy()
        environment["IPMI_PASSWORD"] = password
        command = [
            self.executable, "-I", "lanplus", "-H", config["host"],
            "-U", config["username"], "-E", *action,
        ]
        try:
            result = self.runner(
                command, capture_output=True, text=True,
                timeout=self.timeout_seconds, check=False, env=environment,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VolumeReplicationError("out-of-band IPMI fencing command failed") from exc
        if result.returncode:
            raise VolumeReplicationError("out-of-band IPMI command was rejected")
        return (result.stdout or "").strip()

    def _is_powered_off(self, node_id: str) -> bool:
        status = self._run(node_id, ("chassis", "power", "status")).lower()
        return bool(re.search(r"chassis\s+power\s+is\s+off", status))

    def __call__(self, policy: VolumeReplicationPolicy) -> FencingProof:
        if policy.source_node_id not in self.source_bmc_by_node:
            raise VolumeReplicationError("source node has no configured IPMI STONITH target")
        if not self._is_powered_off(policy.source_node_id):
            self._run(policy.source_node_id, ("chassis", "power", "off"))
            if not self._is_powered_off(policy.source_node_id):
                raise VolumeReplicationError("BMC did not confirm source chassis power is off")
        now = self.clock()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("fencing clock must be timezone-aware")
        now = now.astimezone(timezone.utc)
        issued_at = now.isoformat()
        expires_at = (now + timedelta(seconds=self.proof_ttl_seconds)).isoformat()
        authority = "ipmi-stonith://" + self.source_bmc_by_node[policy.source_node_id]["host"]
        epoch = policy.fencing_epoch + 1
        body = self._body(
            policy.volume_id, policy.source_node_id, epoch,
            issued_at, expires_at, authority,
        )
        signature = hmac.new(self.signing_key, body, hashlib.sha256).hexdigest()
        return FencingProof(
            volume_id=policy.volume_id,
            source_node_id=policy.source_node_id,
            fencing_epoch=epoch,
            issued_at=issued_at,
            expires_at=expires_at,
            authority=authority,
            signature=signature,
        )

    def verify(self, proof: FencingProof) -> bool:
        if not isinstance(proof, FencingProof):
            return False
        config = self.source_bmc_by_node.get(proof.source_node_id)
        if config is None or proof.authority != "ipmi-stonith://" + config["host"]:
            return False
        try:
            issued = datetime.fromisoformat(proof.issued_at)
            expires = datetime.fromisoformat(proof.expires_at)
            now = self.clock()
            if issued.tzinfo is None or expires.tzinfo is None or now.tzinfo is None:
                return False
            if issued > now or expires <= now:
                return False
            expected = hmac.new(
                self.signing_key,
                self._body(
                    proof.volume_id, proof.source_node_id, proof.fencing_epoch,
                    proof.issued_at, proof.expires_at, proof.authority,
                ),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected, proof.signature):
                return False
            return self._is_powered_off(proof.source_node_id)
        except (OSError, ValueError, VolumeReplicationError):
            return False
