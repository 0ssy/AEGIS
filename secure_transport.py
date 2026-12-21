"""Compatibility imports for the packaged secure transport implementation.

New code should import from :mod:`control_plane.secure_transport`.
"""
from control_plane.secure_transport import (
    AgentCredential,
    CredentialProvider,
    HmacEnvelopeSigner,
    InMemoryCredentialProvider,
    NodeAgentTransport,
    ReplayCacheFullError,
    ReplayGuard,
    SecureNodeAgentTransport,
    SQLiteReplayGuard,
    SignedAgentEnvelope,
    new_credential,
)

__all__ = [
    "AgentCredential", "CredentialProvider", "HmacEnvelopeSigner",
    "InMemoryCredentialProvider", "NodeAgentTransport", "ReplayCacheFullError",
    "ReplayGuard", "SecureNodeAgentTransport", "SQLiteReplayGuard", "SignedAgentEnvelope",
    "new_credential",
]
