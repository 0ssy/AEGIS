#!/usr/bin/env bash
set -Eeuo pipefail

: "${AEGIS_NODE_A_CONTEXT:?Set the Docker context for node A}"
: "${AEGIS_NODE_B_CONTEXT:?Set the Docker context for node B}"
: "${AEGIS_PROJECT_A_SCOPE:?Set project A scope}"
: "${AEGIS_PROJECT_B_SCOPE:?Set project B scope}"
: "${AEGIS_EGRESS_ALLOWED_URL:?Set a reachable URL allowed by project A egress policy}"
: "${AEGIS_EGRESS_DENIED_URL:?Set a reachable public URL not allowed by project A egress policy}"
: "${AEGIS_PROJECT_B_EGRESS_ALLOWED_URL:?Set a reachable URL allowed by project B egress policy}"
: "${AEGIS_PROJECT_B_EGRESS_DENIED_URL:?Set a reachable public URL not allowed by project B egress policy}"
: "${AEGIS_INGRESS_URL:?Set the public HTTPS URL for a managed ingress route}"
: "${AEGIS_INGRESS_HEALTH_URL:?Set the public HTTPS health URL for that route}"
: "${AEGIS_INGRESS_EXPECTED_BODY:?Set a stable response marker returned by the routed workload}"

if [[ "$AEGIS_PROJECT_A_SCOPE" == "$AEGIS_PROJECT_B_SCOPE" ]]; then
  echo "Project scopes must differ." >&2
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
CURL_IMAGE="${AEGIS_CURL_IMAGE:-curlimages/curl:8.10.1}"
PROXY_A_URL="${AEGIS_EGRESS_PROXY_A_URL:-http://aegis-egress-proxy:3128}"
PROXY_B_URL="${AEGIS_EGRESS_PROXY_B_URL:-http://aegis-egress-proxy:3128}"

for context in "$AEGIS_NODE_A_CONTEXT" "$AEGIS_NODE_B_CONTEXT"; do
  docker --context "$context" image inspect "$CURL_IMAGE" >/dev/null || {
    echo "Preload $CURL_IMAGE on both nodes before running this acceptance test." >&2
    exit 1
  }
done

# Verify encrypted overlay transport and cross-project isolation first.
bash scripts/verify_overlay_network.sh

proxy_request() {
  local context="$1" network="$2" proxy="$3" url="$4"
  docker --context "$context" run --rm --network "$network" \
    --env "HTTP_PROXY=$proxy" --env "HTTPS_PROXY=$proxy" \
    --env "http_proxy=$proxy" --env "https_proxy=$proxy" \
    "$CURL_IMAGE" --fail --silent --show-error --max-time 15 "$url"
}

if ! proxy_request "$AEGIS_NODE_A_CONTEXT" "$NETWORK_A" "$PROXY_A_URL" "$AEGIS_EGRESS_ALLOWED_URL" >/dev/null; then
  echo "Allowed egress destination failed through the project proxy." >&2
  exit 1
fi
echo "PASS: allow-listed outbound request succeeds through the project proxy."

if proxy_request "$AEGIS_NODE_A_CONTEXT" "$NETWORK_A" "$PROXY_A_URL" "$AEGIS_EGRESS_DENIED_URL" >/dev/null 2>&1; then
  echo "Default-deny egress failed: an unlisted destination was reachable." >&2
  exit 1
fi
echo "PASS: unlisted outbound destination is denied."

if [[ -n "${AEGIS_EGRESS_PRIVATE_URL:-}" ]]; then
  if proxy_request "$AEGIS_NODE_A_CONTEXT" "$NETWORK_A" "$PROXY_A_URL" "$AEGIS_EGRESS_PRIVATE_URL" >/dev/null 2>&1; then
    echo "Private-address egress failed: proxy reached a non-public destination." >&2
    exit 1
  fi
  echo "PASS: allow-listed hostname resolving to a private address is denied."
fi

if docker --context "$AEGIS_NODE_A_CONTEXT" run --rm --network "$NETWORK_A" \
    "$CURL_IMAGE" --fail --silent --show-error --max-time 8 \
    "$AEGIS_EGRESS_ALLOWED_URL" >/dev/null 2>&1; then
  echo "Egress bypass failed: workload reached the internet without the proxy." >&2
  exit 1
fi
echo "PASS: workload cannot bypass the project egress proxy."


if ! proxy_request "$AEGIS_NODE_B_CONTEXT" "$NETWORK_B" "$PROXY_B_URL" "$AEGIS_PROJECT_B_EGRESS_ALLOWED_URL" >/dev/null; then
  echo "Project B allow-listed outbound request failed through its project proxy." >&2
  exit 1
fi
echo "PASS: project B allow-listed outbound request succeeds through its own proxy."

if proxy_request "$AEGIS_NODE_B_CONTEXT" "$NETWORK_B" "$PROXY_B_URL" "$AEGIS_PROJECT_B_EGRESS_DENIED_URL" >/dev/null 2>&1; then
  echo "Project B default-deny egress failed: an unlisted destination was reachable." >&2
  exit 1
fi
echo "PASS: project B unlisted outbound destination is denied."

if [[ -n "${AEGIS_PROJECT_B_EGRESS_PRIVATE_URL:-}" ]]; then
  if proxy_request "$AEGIS_NODE_B_CONTEXT" "$NETWORK_B" "$PROXY_B_URL" "$AEGIS_PROJECT_B_EGRESS_PRIVATE_URL" >/dev/null 2>&1; then
    echo "Project B private-address egress failed." >&2
    exit 1
  fi
  echo "PASS: project B private-address egress is denied."
fi


if docker --context "$AEGIS_NODE_B_CONTEXT" run --rm --network "$NETWORK_B" \
    "$CURL_IMAGE" --fail --silent --show-error --max-time 8 \
    "$AEGIS_PROJECT_B_EGRESS_ALLOWED_URL" >/dev/null 2>&1; then
  echo "Project B egress bypass failed: workload reached the internet without its proxy." >&2
  exit 1
fi
echo "PASS: project B workload cannot bypass its project proxy."

INGRESS_BODY="$(curl --fail --silent --show-error --retry 8 --retry-delay 2 --max-time 20 "$AEGIS_INGRESS_URL")"
if ! grep -Fq "$AEGIS_INGRESS_EXPECTED_BODY" <<<"$INGRESS_BODY"; then
  echo "Managed ingress returned an unexpected workload response." >&2
  exit 1
fi
curl --fail --silent --show-error --retry 8 --retry-delay 2 --max-time 15 \
  "$AEGIS_INGRESS_HEALTH_URL" >/dev/null
echo "PASS: public managed ingress serves the expected workload over verified HTTPS."
echo "PASS: public managed ingress health endpoint is reachable over verified HTTPS."
