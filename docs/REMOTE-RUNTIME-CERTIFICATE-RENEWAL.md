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

When the agent publishes a new identity generation, it first writes and
validates the immutable certificate/key files, atomically publishes the
Windows generation pointer (or POSIX symlink), then runs the runtime reload
callback before removing its durable reload marker. The runtime reloads the
certificate/key pair into:
- the inbound node command HTTPS listener;
- the outbound heartbeat mTLS client; and
- the outbound acknowledgement mTLS client.

The heartbeat and acknowledgement endpoints have independent persistent
sequence stores because the gateway protects them with independent replay
guards. A slow heartbeat handshake therefore cannot hold acknowledgement
delivery behind a shared sequence lock. Heartbeat execution runs independently
from the lease-gated command poller, so network failure does not block claiming
already authorized work. Failed heartbeats remain failures and retry with
bounded exponential backoff; command execution still requires a currently
valid authenticated controller lease.

Each heartbeat connection builds a fresh TLS context from the currently active
immutable certificate and key generation and the configured control-plane CA.
No trust checks are disabled. A TLS connection already in progress keeps the
identity with which it started; the durable reload callback updates subsequent
connections. A retired certificate rejected by the gateway CRL is treated as a
failed heartbeat, and the next retry uses the current generation. The durable
reload marker remains until listener and client reloads succeed. The runtime
supervises the renewal and heartbeat loops and waits for them during orderly
shutdown.

The control plane constructs new TLS listeners from the configured controller
certificate/key and current enrollment CA/CRL when the gateway is restarted.
Certificate rotation does not change the issuing CA trust bundle. The gateway
continues to reject revoked client certificates at the TLS handshake and
checks the logical node identity after TLS authentication.

Validation includes certificate rotation followed by gateway restart, an
explicit authenticated heartbeat after reconnect, command claiming and
acknowledgement after restart, heartbeat-worker retry after a temporary TLS
failure, and existing invalid-certificate, replay, and lease-fencing checks.
