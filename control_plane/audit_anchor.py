"""Cryptographically signed checkpoints for the AEGIS authorization audit chain.

The returned anchor is intended to be copied to a separately administered
append-only/WORM destination. This module does not claim to provide WORM
retention or remote delivery by itself.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from control_plane.authorization import AuthorizationStore


class AuditAnchorError(RuntimeError):
    """Raised when a signed audit checkpoint cannot be created or verified."""


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def create_audit_anchor(
    store: AuthorizationStore, private_key_pem: bytes, key_id: str
) -> dict[str, Any]:
    """Sign the verified current audit-chain head without exporting event data."""
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("key_id must be a non-empty identifier")
    if not isinstance(private_key_pem, bytes):
        raise TypeError("private_key_pem must be bytes")
    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem, password=None
        )
    except (TypeError, ValueError) as exc:
        raise AuditAnchorError("invalid or encrypted signing key PEM") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise AuditAnchorError("audit anchors require an Ed25519 private key")
    # Hold SQLite's reserved writer lock while verifying and reading the
    # checkpoint. This prevents another process from appending between the
    # verified chain head and the metadata captured in the signed anchor.
    with store._lock, store._connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if not store.verify_audit_chain():
            raise AuditAnchorError("audit chain failed integrity verification")
        row = db.execute(
            "SELECT COUNT(*) AS event_count, "
            "COALESCE(MAX(sequence), 0) AS last_sequence "
            "FROM audit_events"
        ).fetchone()
        head = db.execute(
            "SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()

    payload = {
        "format": "aegis.audit-anchor.v1",
        "key_id": key_id,
        "created_at": int(time.time()),
        "event_count": int(row["event_count"]),
        "last_sequence": int(row["last_sequence"]),
        "chain_head": head["event_hash"] if head else "0" * 64,
    }
    signature = private_key.sign(_canonical(payload))
    return {
        "payload": payload,
        "signature_algorithm": "Ed25519",
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_audit_anchor(
    anchor: dict[str, Any], public_key_pem: bytes
) -> bool:
    """Verify an anchor signature using an independently retained public key."""
    if not isinstance(anchor, dict) or not isinstance(public_key_pem, bytes):
        return False
    payload = anchor.get("payload")
    if (
        not isinstance(payload, dict)
        or payload.get("format") != "aegis.audit-anchor.v1"
        or anchor.get("signature_algorithm") != "Ed25519"
    ):
        return False
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        signature = base64.b64decode(anchor["signature"], validate=True)
        if len(signature) != 64:
            return False
        public_key.verify(signature, _canonical(payload))
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False
