# Node State and Agent Boundary

This increment establishes two bounded foundations for AEGIS v1.

## Durable node state

`control_plane.node_store.NodeStateStore` writes a versioned JSON snapshot of the node registry. Writes use a temporary file, `fsync`, and atomic replacement so a completed save does not expose a partially written document. Loading a missing file creates an empty registry; malformed or unsupported schema data fails closed.

The snapshot preserves node identity fingerprints, capabilities, ownership, trust state, health, heartbeat evidence, generation, metadata, and contract version. The current implementation is suitable for local and self-hosted validation. It is not a replicated database, encrypted secret store, or multi-process consensus mechanism.

## Agent message boundary

`control_plane.agent_protocol.NodeAgentTransportBoundary` validates a `NodeAgentMessage` before downstream control-plane handling. The boundary requires:

- a supported contract version and complete message identity;
- a registered node in the `TRUSTED` state;
- a matching node identity fingerprint;
- strictly increasing per-node sequence numbers;
- unique message IDs for duplicate suppression; and
- a successful authenticator supplied by the deployment.

The accepted result records the verifier name and acceptance timestamp as evidence.

The authenticator is injected because transport security is deployment-specific at this stage. This module does not open network sockets, implement mutual TLS, issue credentials, verify signatures, or execute commands. Those capabilities remain future increments and must be implemented with dedicated security and failure tests before being described as production-ready.
