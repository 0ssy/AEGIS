#!/usr/bin/env bash
# Configure one disposable AEGIS multinode lab node.
# Invoked as root via SSH during provisioning. No host filesystem is shared.
set -Eeuo pipefail

HOSTNAME_VALUE="${1:?hostname required}"
PRIVATE_CIDR="${2:?private cidr required}"
PRIVATE_IP="${PRIVATE_CIDR%/*}"
PRIVATE_MAC="${3:?private mac required}"
DATA_ROOT="${4:?data root required}"
SWARM_SUBNET="${5:?swarm subnet required}"
TLS_SOURCE="${6:-/tmp/aegis-multinode-lab-tls}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "prepare-node.sh must run as root" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
hostnamectl set-hostname "$HOSTNAME_VALUE"

apt-get update
apt-get install -y ca-certificates curl gnupg nftables jq iproute2 netplan.io

install -m 0755 -d /etc/apt/keyrings
if [[ ! -f /etc/apt/keyrings/docker.gpg ]]; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
fi
chmod a+r /etc/apt/keyrings/docker.gpg
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Kernel modules and forwarding required by Docker Swarm encrypted overlays.
cat > /etc/modules-load.d/aegis-multinode-lab.conf <<'EOF'
overlay
br_netfilter
vxlan
esp4
esp6
EOF
modprobe overlay
modprobe br_netfilter
modprobe vxlan
modprobe esp4 || true
modprobe esp6 || true

cat > /etc/sysctl.d/99-aegis-multinode-lab.conf <<'EOF'
net.ipv4.ip_forward = 1
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 0
EOF
sysctl --system >/dev/null

# Static private-lab address on the dedicated inter-VM NIC only.
cat > /etc/netplan/60-aegis-multinode-lab.yaml <<EOF
network:
  version: 2
  ethernets:
    priv0:
      match:
        macaddress: "${PRIVATE_MAC}"
      addresses: ["${PRIVATE_CIDR}"]
      dhcp4: false
      dhcp6: false
EOF
chmod 600 /etc/netplan/60-aegis-multinode-lab.yaml
netplan apply
for _ in $(seq 1 30); do
  if ip -4 addr show | grep -Fq "inet ${PRIVATE_CIDR%/*}/"; then
    break
  fi
  sleep 1
done
ip -4 addr show | grep -Fq "inet ${PRIVATE_CIDR%/*}/" || {
  echo "Private address ${PRIVATE_CIDR} did not come up" >&2
  exit 1
}

# Install per-node TLS material generated on the host.
install -d -m 700 /etc/docker/tls
install -m 644 "${TLS_SOURCE}/ca.crt" /etc/docker/tls/ca.crt
install -m 644 "${TLS_SOURCE}/server.crt" /etc/docker/tls/server.crt
install -m 600 "${TLS_SOURCE}/server.key" /etc/docker/tls/server.key

install -d -m 711 "${DATA_ROOT}"
cat > /etc/docker/daemon.json <<EOF
{
  "data-root": "${DATA_ROOT}",
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "2"
  },
  "default-address-pools": [
    {"base": "172.30.0.0/16", "size": 24}
  ]
}
EOF

install -d -m 755 /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/aegis-multinode-lab.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/dockerd --containerd=/run/containerd/containerd.sock --tlsverify --tlscacert=/etc/docker/tls/ca.crt --tlscert=/etc/docker/tls/server.crt --tlskey=/etc/docker/tls/server.key -H unix:///var/run/docker.sock -H tcp://0.0.0.0:2376
EOF

usermod -aG docker aegis
systemctl daemon-reload
systemctl enable docker
systemctl restart docker
for _ in $(seq 1 60); do
  if docker info >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker info >/dev/null 2>&1 || {
  journalctl -u docker --no-pager -n 80 >&2 || true
  exit 1
}

# Guest firewall: default-deny inbound except host-forwarded SSH/Docker TLS on
# the QEMU NAT interface and Swarm ports/ESP only from the private lab subnet.
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
table inet aegis_lab_filter {
  chain input {
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state established,related accept
    ip protocol icmp accept
    ip6 nexthdr icmpv6 accept
    udp sport 67 udp dport 68 accept
    ip saddr 10.0.2.0/24 tcp dport 22 accept
    ip saddr 10.0.2.0/24 tcp dport 2376 accept
    ip saddr ${SWARM_SUBNET} tcp dport 2377 accept
    ip saddr ${SWARM_SUBNET} tcp dport 7946 accept
    ip saddr ${SWARM_SUBNET} udp dport 7946 accept
    ip saddr ${SWARM_SUBNET} udp dport 4789 accept
    ip saddr ${SWARM_SUBNET} ip protocol esp accept
    drop
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
  }
}
EOF
# Replace only the lab's own table; never flush Docker-managed nftables tables.
if nft list table inet aegis_lab_filter >/dev/null 2>&1; then
  nft delete table inet aegis_lab_filter
fi
nft -c -f /etc/nftables.conf
systemctl enable nftables
systemctl restart nftables
# Confirm Docker-managed tables were not disturbed.
nft list table ip filter >/dev/null
nft list chain ip filter DOCKER-FORWARD >/dev/null

# Verify the private host-forward source and firewall visibility.
echo "prepare-node summary:"
PRIVATE_IP="$PRIVATE_IP" python3 - <<'PY'
import json, os, pathlib, platform, socket
summary = {
    "hostname": socket.gethostname(),
    "kernel": platform.release(),
    "machine_id": pathlib.Path("/etc/machine-id").read_text().strip(),
    "boot_id": pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    "private_ip": os.environ["PRIVATE_IP"],
}
print(json.dumps(summary, sort_keys=True))
PY
docker info --format '{"daemon_id":"{{.ID}}","name":"{{.Name}}","root":"{{.DockerRootDir}}","swarm":"{{.Swarm.LocalNodeState}}"}'
nft list chain inet aegis_lab_filter input >/dev/null
rm -rf /tmp/aegis-multinode-lab-tls
