# AEGIS Multinode Lab

A disposable, reproducible two-node Docker test lab for AEGIS remote-node,
cross-node networking, ingress/egress, failure/recovery, and isolation
acceptance on one Windows 11 development laptop.

This lab is **not** a production deployment and does not replace AEGIS's BYOS
deployment model. It creates two dedicated Ubuntu 24.04 QEMU VMs, each running
its own Docker Engine with a distinct daemon identity, data root, Unix socket,
TLS endpoint, and lifecycle. Host Docker contexts `AEGIS-NODE-A` and
`AEGIS-NODE-B` connect to the two daemons over loopback-only mutual-TLS port
forwards.

## Topology

| Item | Node A | Node B |
|---|---|---|
| QEMU process name marker | `aegis-multinode-lab-node-a` | `aegis-multinode-lab-node-b` |
| Guest hostname | `aegis-node-a` | `aegis-node-b` |
| Docker context | `AEGIS-NODE-A` | `AEGIS-NODE-B` |
| Host Docker TLS endpoint | `tcp://127.0.0.1:23761` | `tcp://127.0.0.1:23762` |
| Host SSH forward | `127.0.0.1:22021` | `127.0.0.1:22022` |
| Private lab IP | `10.10.0.11/24` | `10.10.0.12/24` |
| Private link UDP socket | `127.0.0.1:28031` | `127.0.0.1:28032` |
| Docker data root | `/var/lib/aegis-multinode-lab/docker-a` | `/var/lib/aegis-multinode-lab/docker-b` |
| Swarm role | manager (initial Leader) | manager (initial Reachable; may become Leader) |

Both VMs use 2 vCPUs, 1536 MB RAM, and a 16 GiB disposable qcow2 overlay backed
by a SHA-256-verified Ubuntu 24.04 cloud image. QEMU uses WHPX acceleration.

AEGIS project networking uses Docker Swarm encrypted, internal, attachable
overlay networks (`DockerSwarmOverlayNetworkProvider` in
`control_plane/networking.py`). This lab therefore joins the two independent
daemons into one Swarm over the private `10.10.0.0/24` link.

Node B is joined as a worker and then promoted to a second Swarm manager.
Docker only materializes manager-created attachable overlays on a worker after a
task is scheduled there, so a worker does not expose Swarm network state through
its local Docker API. Promoting B keeps the two daemons independent while
allowing per-node Docker API checks, container runs, and inspection against both
project overlays to work consistently. The existing
`scripts/verify_overlay_network.sh` acceptance script requires this. Swarm
leadership initially resides on node A; after a node A stop/restart, node B may
remain Leader and node A return as Reachable, which the verification scripts
accept as long as there are two ready managers with exactly one leader.

The private inter-VM link uses QEMU's UDP socket netdev over loopback. QEMU
multicast was tested and rejected on this Windows build (`can't bind ip=230.0.0.1`),
while the UDP socket backend works and lets either VM restart independently.

## Security model

- **No host sharing:** no shared host filesystem, Docker socket, or WSL
  distribution is exposed to either VM. Existing Docker Desktop (`desktop-linux`)
  contexts and `node-local` AEGIS resources are never used as lab nodes.
- **Mutual TLS Docker API:** each guest runs `dockerd --tlsverify` with a
  lab-only CA and per-node server/client certificates generated under
  `.state/certs/` (gitignored). The host contexts use the per-node client
  certificates. Unauthenticated TCP clients are rejected.
- **Loopback-only host forwards:** QEMU user-mode networking forwards SSH and
  Docker TLS only to `127.0.0.1`; no lab port is bound to an external host
  interface.
- **Guest default-deny inbound firewall:** `nftables` drops inbound traffic
  except loopback, established/related, ICMP, DHCP, and:
  - TCP 22 and TCP 2376 only from `10.0.2.0/24` (the QEMU NAT interface);
  - Swarm TCP 2377, TCP/UDP 7946, UDP 4789, and IP protocol ESP only from
    `10.10.0.0/24`;
  - no other inbound TCP/UDP ports.
  The lab manages only `table inet aegis_lab_filter` and never flushes Docker's
  nftables/iptables tables.
- **Windows firewall untouched:** Windows Defender Firewall profiles remain
  enabled with their existing policy; the lab makes no Windows firewall changes.
- **Prefix-scoped cleanup:** only resources marked/verified with
  `aegis-multinode-lab` are removed by `cleanup.ps1`. Evidence under
  `tools/multinode-lab/evidence/` is preserved.
- **No committed secrets:** VM disks, SSH keys, TLS certificates/keys, cloud-init
  seeds, logs, and images live under gitignored `.state/` (or Docker's own
  `~/.docker/contexts` storage for the two lab contexts).

## Prerequisites

- Windows 11 with QEMU installed (configured at
  `C:\Program Files\qemu\qemu-system-x86_64.exe` and `qemu-img.exe`).
- QEMU WHPX acceleration usable. If the Windows optional feature
  `HypervisorPlatform` is disabled, enable it from an elevated PowerShell and
  restart if Windows requires it:

  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All
  ```

- PowerShell 7 (`pwsh`), `docker.exe` on PATH, `python.exe` with the
  `cryptography` package on PATH, and Windows OpenSSH `ssh.exe`/`scp.exe`/
  `ssh-keygen.exe` under `%SystemRoot%\System32\OpenSSH`.
- Git Bash (`bash.exe`) for running the repository's
  `scripts/verify_overlay_network.sh`.
- At least ~8 GB free disk and ~5 GB free RAM for both VMs plus the base image.
- Host ports `22021`, `22022`, `23761`, `23762`, `28021`, `28022`, `28031`, and
  `28032` unused.
- Internet access during provisioning to download the Ubuntu cloud image and
  guest Docker packages/images.

## Commands

Run from the repository root in PowerShell:

```powershell
# Read-only host readiness and conflict check
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\preflight.ps1

# Provision images, disks, cloud-init, Docker Engines, firewall, TLS contexts, Swarm, images
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\provision.ps1

# Basic health check
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\health.ps1

# Secret-free diagnostic snapshot (written under evidence/)
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\diagnostics.ps1

# Independent-daemon verification
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\verify-daemon-independence.ps1

# Swarm/overlay isolation + existing scripts/verify_overlay_network.sh
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\verify-swarm-isolation.ps1

# Stop node A, verify node B is unaffected, restart node A, verify recovery
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\verify-recovery.ps1

# Lifecycle
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\stop.ps1 -Node All
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\start.ps1 -Node All

# Cleanup (dry-run by default; -Execute removes only prefix-verified lab resources)
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\cleanup.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\multinode-lab\scripts\cleanup.ps1 -Execute
```

`provision.ps1 -SkipImageDownload` reuses an existing verified base image under
`.state/images/` only when state already exists; a normal clean provision
downloads and verifies the image again.

## Acceptance checks

`verify-daemon-independence.ps1` records secret-free evidence showing:

- different context endpoints and daemon IDs;
- different daemon names/hostnames and Docker data roots;
- separate VM identities (machine-id, boot-id) and separate private NICs;
- Swarm active on both daemons with distinct Swarm node IDs and private
  advertise addresses;
- unauthenticated Docker API clients rejected on both TLS endpoints;
- containers created independently on A/B exist only on their respective
  daemon inventory.

`verify-swarm-isolation.ps1` records:

- two ready managers on private addresses with exactly one leader (initially
  `A` Leader, `B` Reachable; leadership may move to `B` after recovery);
- two project overlay networks that are encrypted, internal, attachable Swarm
  overlays with AEGIS labels, visible from both contexts;
- `scripts/verify_overlay_network.sh` passing cross-node overlay DNS/HTTP
  connectivity in both directions and isolating separate project overlays;
- Swarm ports not listening on the Windows host, Docker TLS forwards bound only
  to `127.0.0.1`, default-deny guest firewall rules scoped to the private subnet,
  and private-link reachability.

`verify-recovery.ps1` stops node A only, verifies node B's daemon and workload
remain healthy, restarts node A, verifies its daemon ID persists, Swarm/overlay
acceptance passes again, and node B's workload stayed healthy. Swarm leadership
may transfer to node B while node A is down and stay there after recovery.

Evidence files are written to time-stamped directories under
`tools/multinode-lab/evidence/`. They are secret-free summaries of actual
commands/output; certificates, keys, tokens, and VM disks are never written
there.

## Cleanup

`cleanup.ps1` is a dry-run unless `-Execute` is supplied. It only targets:

- QEMU processes whose command line matches the lab prefix and node marker;
- cloud-init seed HTTP servers whose command line matches the lab prefix;
- Docker contexts `AEGIS-NODE-A`/`AEGIS-NODE-B` whose metadata description
  contains `aegis-multinode-lab`, plus their matching Docker context storage;
- the literal `tools/multinode-lab/.state` directory;
- temp files whose names start with `aegis-multinode-lab-`.

It never runs `docker system prune`, never removes images/volumes/containers
from `desktop-linux` or `node-local`, and never touches WSL distributions or
existing Docker contexts.

## Limitations

- This lab validates the two-node multi-daemon environment and existing
  cross-node overlay/DNS/isolation acceptance. The broader
  `scripts/verify_networking_acceptance.sh` still requires the managed egress
  proxy images and public HTTPS ingress/DNS/certificate setup planned for a
  later bounded task.
- QEMU user-mode networking is used for host-only SSH/TLS management forwards;
  cross-node Docker/Swarm traffic uses the separate private UDP socket link.
  Do not treat the `10.0.2.0/24` NAT path as a production network segment.
- Lab TLS certificates expire after 90 days; reprovision to regenerate them.
- The lab assumes the configured QEMU paths, Ubuntu cloud image URL, and host
  ports in `config/lab.json` are available. Adjust only with a reviewed change.
