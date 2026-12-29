"""Immutable release snapshots with pinned artifact and configuration provenance.

A release snapshot binds a specific artifact ID, configuration hash, and
target generation into an immutable record. Once pinned, the artifact and
configuration cannot be changed without invalidating the snapshot's provenance
hash.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Optional
import hashlib
import json


class SnapshotError(RuntimeError):
    """A release snapshot is malformed or its provenance cannot be verified."""


@dataclass(frozen=True)
class ReleaseSnapshot:
    """An immutable release snapshot.

    Fields:
        scope: Project/scope identifier.
        workload_id: Workload identifier.
        artifact_id: Pinned artifact digest (e.g. "sha256:...").
        config: The pinned configuration dictionary.
        config_hash: SHA-256 of the canonical configuration JSON.
        target_generation: Target release generation number.
        created_at: ISO-8601 timestamp when the snapshot was created.
        status: Snapshot lifecycle status ("PINNED", "DEPLOYED", "ROLLED_BACK").
        health_status: Optional health observation ("HEALTHY", "UNHEALTHY", etc.).
    """

    scope: str
    workload_id: str
    artifact_id: str
    config: dict[str, Any]
    config_hash: str
    target_generation: int
    created_at: str
    status: str = "PINNED"
    health_status: Optional[str] = None


def _canonical_config(config: dict[str, Any]) -> str:
    """Return canonical JSON for a configuration dictionary."""
    return json.dumps(config, sort_keys=True, separators=(",", ":"))


def _compute_config_hash(config: dict[str, Any]) -> str:
    """Compute the SHA-256 hash of a configuration dictionary."""
    canonical = _canonical_config(config)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_release_snapshot(
    *,
    scope: str,
    workload_id: str,
    artifact_id: str,
    config: dict[str, Any],
    target_generation: int,
    created_at: datetime,
    status: str = "PINNED",
    health_status: Optional[str] = None,
) -> ReleaseSnapshot:
    """Create an immutable release snapshot.

    Validates the artifact ID format and computes the configuration hash from
    the provided configuration dictionary.
    """
    if not isinstance(scope, str) or not scope.strip():
        raise SnapshotError("scope is required")
    if not isinstance(workload_id, str) or not workload_id.strip():
        raise SnapshotError("workload_id is required")
    if not isinstance(artifact_id, str) or not artifact_id.startswith("sha256:"):
        raise SnapshotError("artifact_id must be a sha256-prefixed digest")
    if not isinstance(config, dict):
        raise SnapshotError("config must be a dictionary")
    if not isinstance(target_generation, int) or isinstance(target_generation, bool) or target_generation < 1:
        raise SnapshotError("target_generation must be a positive integer")
    if not isinstance(created_at, datetime) or created_at.tzinfo is None:
        raise SnapshotError("created_at must be a timezone-aware datetime")

    config_hash = _compute_config_hash(config)

    return ReleaseSnapshot(
        scope=scope,
        workload_id=workload_id,
        artifact_id=artifact_id,
        config=dict(config),  # defensive copy
        config_hash=config_hash,
        target_generation=target_generation,
        created_at=created_at.astimezone(timezone.utc).isoformat(),
        status=status,
        health_status=health_status,
    )


def verify_snapshot_provenance(snapshot: ReleaseSnapshot) -> bool:
    """Verify that a snapshot's configuration hash matches its configuration.

    Returns True if the snapshot has a config_hash and it matches the
    recomputed hash of the snapshot's configuration. Returns False if the
    hash is missing, empty, or does not match.
    """
    if not snapshot.config_hash or not isinstance(snapshot.config_hash, str):
        return False
    if len(snapshot.config_hash) != 64:
        return False

    expected = _compute_config_hash(snapshot.config)
    return expected == snapshot.config_hash


def compute_config_hash(config: dict[str, Any]) -> str:
    """Public helper to compute the SHA-256 config hash for a configuration."""
    return _compute_config_hash(config)
