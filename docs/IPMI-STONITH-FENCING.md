# IPMI STONITH source fencing

AEGIS includes an optional `IPMIStonithFencer`. It uses an out-of-band BMC
(`ipmitool -I lanplus`) to power off a source node, confirms that the chassis
reports power off, and creates a short-lived HMAC-SHA256 `FencingProof`.
Proof verification checks the HMAC, authority, issue/expiry window, and
re-queries the BMC to confirm the chassis remains off.

## Requirements

- A BMC on a management network independent of the host data/control network.
- A dedicated BMC account with only the power-control permissions required.
- A password file and proof-signing key file owned by the AEGIS service user
  with mode 0600. The signing key must contain at least 32 bytes.
- `ipmitool` installed on the controller and BMC connectivity verified.
- BMC auto-power-on and chassis recovery behavior must be understood and
  configured so the source cannot resume writes unexpectedly after fencing.

The password is read from the file and supplied through the `IPMI_PASSWORD`
environment variable with ipmitool's `-E` option. It is never placed in argv
or in the fencing proof. Commands are passed as argument arrays; no shell is
invoked.

## Configure

Pass the fencer as both the source-fencing provider and proof verifier to
`LocalControlPlaneRuntime.configure_volume_replication`. The coordinator
does not enable automatic failover unless a fencing provider, proof verifier,
and destination promotion adapter are all configured.

The proof expires after 60 seconds by default (configurable within a bounded
range). Verification queries the BMC again, so an unavailable BMC or a chassis
that reports power on causes failover to stop. If the BMC is unreachable or
does not confirm power off, the source is not treated as fenced.

## Safety boundary

IPMI power-off is out-of-band STONITH, not a general host reboot/rejoin
controller. It does not itself install a source boot guard or prevent an
operator from manually powering the old source back on. Production failover
must not be enabled until the operator validates BMC behavior, boot-time
volume fencing, destination promotion, source rejoin/reseed, and split-brain
scenarios on the actual hardware. The default local runtime does not configure
an IPMI fencer or enable automatic failover.
