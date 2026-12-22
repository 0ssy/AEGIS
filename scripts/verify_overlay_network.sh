#!/usr/bin/env bash
set -Eeuo pipefail

: "${AEGIS_NODE_A_CONTEXT:?Set a Docker context for node A}"
: "${AEGIS_NODE_B_CONTEXT:?Set a Docker context for node B}"
: "${AEGIS_PROJECT_A_SCOPE:?Set the AEGIS project scope for network A}"
: "${AEGIS_PROJECT_B_SCOPE:?Set the AEGIS project scope for network B}"

if [[ "$AEGIS_PROJECT_A_SCOPE" == "$AEGIS_PROJECT_B_SCOPE" ]]; then
  echo "Project scopes must be different to verify isolation." >&2
  exit 2
fi

network_name() {
  python -c 'import hashlib,sys; print("aegis-overlay-" + hashlib.sha256(sys.argv[1].encode("utf-8")).hexdigest()[:24])' "$1"
}

NODE_A_ENDPOINT="$(docker context inspect "$AEGIS_NODE_A_CONTEXT" --format '{{(index .Endpoints "docker").Host}}')"
NODE_B_ENDPOINT="$(docker context inspect "$AEGIS_NODE_B_CONTEXT" --format '{{(index .Endpoints "docker").Host}}')"
if [[ -z "$NODE_A_ENDPOINT" || -z "$NODE_B_ENDPOINT" || "$NODE_A_ENDPOINT" == "$NODE_B_ENDPOINT" ]]; then
  echo "Docker contexts must resolve to two distinct node endpoints." >&2
  exit 2
fi

NETWORK_A="$(network_name "$AEGIS_PROJECT_A_SCOPE")"
NETWORK_B="$(network_name "$AEGIS_PROJECT_B_SCOPE")"
SUFFIX="$$"
NAME_A="aegis-overlay-probe-a-$SUFFIX"
NAME_B="aegis-overlay-probe-b-$SUFFIX"

cleanup() {
  docker --context "$AEGIS_NODE_A_CONTEXT" rm -f "$NAME_A" >/dev/null 2>&1 || true
  docker --context "$AEGIS_NODE_B_CONTEXT" rm -f "$NAME_B" >/dev/null 2>&1 || true
}
trap cleanup EXIT

inspect_overlay() {
  local context="$1" network="$2" expected_scope="$3"
  docker --context "$context" network inspect "$network" |
    python -c '
import json,sys
items=json.load(sys.stdin)
if not isinstance(items,list) or len(items)!=1:
    raise SystemExit("expected exactly one overlay network")
n=items[0]
o=n.get("Options") or {}
l=n.get("Labels") or {}
expected_scope=sys.argv[1]
if (n.get("Driver")!="overlay" or n.get("Scope")!="swarm"
    or n.get("Internal") is not True or n.get("Attachable") is not True
    or "encrypted" not in o or l.get("io.aegis.managed")!="true"
    or l.get("io.aegis.scope")!=expected_scope):
    raise SystemExit("network is not the expected AEGIS encrypted, internal, attachable project overlay")
' "$expected_scope"
}

for context in "$AEGIS_NODE_A_CONTEXT" "$AEGIS_NODE_B_CONTEXT"; do
  docker --context "$context" image inspect busybox:1.36 >/dev/null || {
    echo "Preload busybox:1.36 on both nodes before running this smoke test." >&2
    exit 1
  }
done

inspect_overlay "$AEGIS_NODE_A_CONTEXT" "$NETWORK_A" "$AEGIS_PROJECT_A_SCOPE"
inspect_overlay "$AEGIS_NODE_B_CONTEXT" "$NETWORK_A" "$AEGIS_PROJECT_A_SCOPE"
inspect_overlay "$AEGIS_NODE_A_CONTEXT" "$NETWORK_B" "$AEGIS_PROJECT_B_SCOPE"
inspect_overlay "$AEGIS_NODE_B_CONTEXT" "$NETWORK_B" "$AEGIS_PROJECT_B_SCOPE"

docker --context "$AEGIS_NODE_A_CONTEXT" run -d --name "$NAME_A" \
  --network "$NETWORK_A" --network-alias aegis-probe-a busybox:1.36 \
  sh -c 'mkdir -p /www && printf "node-a-ok\\n" >/www/index.html && httpd -f -p 8080 -h /www' >/dev/null

docker --context "$AEGIS_NODE_B_CONTEXT" run -d --name "$NAME_B" \
  --network "$NETWORK_A" --network-alias aegis-probe-b busybox:1.36 \
  sh -c 'mkdir -p /www && printf "node-b-ok\\n" >/www/index.html && httpd -f -p 8080 -h /www' >/dev/null

wait_for_http() {
  local context="$1" network="$2" alias="$3" expected="$4"
  for _ in $(seq 1 30); do
    if docker --context "$context" run --rm --network "$network" \
        busybox:1.36 wget -q -T 2 -O - "http://$alias:8080/" 2>/dev/null |
        grep -qx "$expected"; then
      return 0
    fi
    sleep 1
  done
  echo "Timed out waiting for $alias over $network from $context." >&2
  return 1
}

wait_for_http "$AEGIS_NODE_B_CONTEXT" "$NETWORK_A" aegis-probe-a node-a-ok
wait_for_http "$AEGIS_NODE_A_CONTEXT" "$NETWORK_A" aegis-probe-b node-b-ok

docker --context "$AEGIS_NODE_B_CONTEXT" run --rm --network "$NETWORK_A" \
  busybox:1.36 wget -q -T 5 -O - http://aegis-probe-a:8080/ |
  grep -qx "node-a-ok"

docker --context "$AEGIS_NODE_A_CONTEXT" run --rm --network "$NETWORK_A" \
  busybox:1.36 wget -q -T 5 -O - http://aegis-probe-b:8080/ |
  grep -qx "node-b-ok"

if docker --context "$AEGIS_NODE_B_CONTEXT" run --rm --network "$NETWORK_B" \
    busybox:1.36 wget -q -T 3 -O - http://aegis-probe-a:8080/ >/dev/null 2>&1; then
  echo "Cross-project isolation failed: project B reached project A." >&2
  exit 1
fi

if docker --context "$AEGIS_NODE_A_CONTEXT" run --rm --network "$NETWORK_B" \
    busybox:1.36 wget -q -T 3 -O - http://aegis-probe-b:8080/ >/dev/null 2>&1; then
  echo "Cross-project isolation failed: project A reached project B." >&2
  exit 1
fi

echo "PASS: cross-node overlay DNS and HTTP connectivity work in both directions."
echo "PASS: separate project overlays isolate their workload aliases."
