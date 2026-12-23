# AEGIS certificate renewal in the remote node runtime

To enable node-side automatic renewal, install the initial node certificate
and encrypted private key in an immutable identity-generation directory using
`NodeCertificateRenewalAgent.install_initial_identity(...)`. Construct the
agent with the node identity, HTTPS renewal endpoint, pinned CA certificate,
and key passphrase. Pass it to `RemoteNodeAgentRuntime` as
`certificate_renewal_agent`.

On POSIX hosts, the `current` entry is an atomic symlink to the active
generation. On Windows, where creating symlinks may require elevated
privileges, it is an atomically replaced, validated generation-name pointer
file. In both cases the certificate and encrypted private key remain in an
immutable generation directory. Windows directory handles do not support the
same directory-`fsync` operation as POSIX; file contents are flushed before
the pointer is published, and private directories/files receive restrictive
current-user ACLs.

The agent's active certificate and key must match both the configured
`node_client_cert`/`node_client_key` and
`node_server_cert`/`node_server_key` pair. The runtime rejects mismatched
identity material. Supply the same key passphrase through
`node_tls_key_password`; the TLS clients and command listener load the
encrypted key without writing an unencrypted copy to disk.

When the agent publishes a new identity generation, the runtime reloads the
certificate/key pair into:
- the inbound node command HTTPS listener;
- the outbound heartbeat mTLS client; and
- the outbound acknowledgement mTLS client.

The acknowledgement sink resolves the current client dynamically, so command
completion does not retain a stale client object. The command listener and
outbound clients retain their existing SSLContext objects and load the new
identity for subsequent handshakes/requests; already-established TLS sessions
are not retroactively changed. The agent's durable reload marker causes a
failed callback to be retried on the next renewal cycle. The runtime supervises
the agent loop and stops it during orderly shutdown.

This wiring covers the node's own TLS identity. The control plane's long-lived
TLS listeners and CRL caches still need coordinated CA/CRL reload and
multi-node rotation/recovery tests before A's PKI lifecycle gate can be
considered complete.
