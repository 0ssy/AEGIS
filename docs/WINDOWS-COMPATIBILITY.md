# Windows compatibility and platform-specific test skips

The A–H branch baseline before the developer-platform SBOM/build additions was
938 tests, 0 failures, 0 errors, and 22 skips. The updated full-suite run
recorded in `full-suite-windows-e-local-platform-final.txt` reports 942 tests,
0 failures, 0 errors, and the same 22 skips. The additional four tests cover
artifact SBOM validation/persistence and scoped developer build/API behavior.

The Windows suite preserves security and behavior checks where the host can
run them. The currently recorded 22 skips are limited to platform facilities
that this Windows host does not provide:

- 6 symlink-dependent cases: build input rejection, backup restore rejection,
  SFTP identity path rejection, recovery-drill input rejection, storage
  snapshot traversal rejection, and XFS quota path validation. Windows skips
  these only when symlink creation is unavailable to the current account.
- 1 POSIX mode-bit assertion. Windows ACL checks run separately through
  `icacls`; POSIX permission bits do not apply.
- 5 Linux LUKS integration cases. They exercise active device mapper and
  `cryptsetup` host behavior and are Linux-only.
- 5 remote mTLS tests requiring OpenSSL-generated test identities.
- 4 remote backup mTLS tests requiring OpenSSL-generated test identities.
- 1 Bash syntax check. The installed MSYS Bash and OpenSSL binaries are
  discoverable, but this host's MSYS executables fail to start with NT status
  `3221225794` before executing `--version`.

The executable preflight checks the binary itself and skips only when launch
fails. It does not treat a missing executable as a passing test. These skips
do not disable certificate verification, ACL enforcement, fencing, replay
protection, or the Windows-native test coverage.

The remote runtime uses separate persistent heartbeat and acknowledgement
sequence stores, fresh client TLS contexts for heartbeat connections, and a
heartbeat worker independent from lease-gated command polling. A failed TLS
handshake remains a failure with bounded retry; the node claims commands only
while its durable controller fence is live.
