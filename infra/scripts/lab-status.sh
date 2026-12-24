#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/lab-status.sh  (WS4) - "make status": is the lab healthy?
#
# Checks every service from the port table (guide 5.3) FROM INSIDE the lab
# network, exactly as the services see each other, using one throw-away curl
# container. Then the cluster: node, Kyverno, TrustLine policies, blocklist.
#
#   up        answered (HTTP code shown)
#   down      name resolves but nothing listens (container crashed?)
#   absent    no container with that name (workstream not started / not built yet)
# Exit code 0 even when parts are missing: it is a report, not a test.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need docker

CURL_IMAGE="${CURL_IMAGE:-curlimages/curl:8.11.0}"

echo "== Networks"
for net in "$LAB_NETWORK" "$ATTACK_NETWORK"; do
  if docker network inspect "$net" >/dev/null 2>&1; then
    printf '  %-18s present  internal=%s\n' "$net" "$(docker network inspect -f '{{.Internal}}' "$net")"
  else
    printf '  %-18s MISSING (run: make networks)\n' "$net"
  fi
done
docker network inspect "$LAB_NETWORK" >/dev/null 2>&1 || exit 0

# name port path owner  (guide 5.3; path "-" = plain TCP check)
CHECKS='
control-plane 8000 /health WS5
dashboard 3000 / WS5
postgres 5432 - WS5
neo4j 7474 / WS5
defectdojo 8080 / WS5(optional)
grafana 3001 /api/health WS5
prometheus 9090 /-/healthy WS5
registry 5000 /health WS4
rekor 3003 /api/v1/log WS4(optional)
depfw 8100 /health WS2
depfw 8101 / WS2
depfw 8102 / WS2
depfw 8103 / WS2
vulnmart-web 8200 / WS1
vulnmart-api 8201 /health WS1
vulnmart-inventory 8202 /health WS1
falcosidekick 2801 /healthz WS6
'

echo "== Services on $LAB_NETWORK"
# One container runs all probes. curl exit codes: 6 = name unknown, 7 = refused, 28 = timeout.
# A name that never got an IP (%{remote_ip} empty) counts as absent: on internal
# networks Docker's DNS answers slowly, so curl times out (28) instead of 6.
# shellcheck disable=SC2016  # the $ are for the shell inside the container
docker run --rm --network "$LAB_NETWORK" -e CHECKS="$CHECKS" --entrypoint sh "$CURL_IMAGE" -c '
echo "$CHECKS" | while read -r name port path owner; do
  [ -n "$name" ] || continue
  if [ "$path" = "-" ]; then url="http://$name:$port/"; else url="http://$name:$port$path"; fi
  out=$(curl -s -o /dev/null -w "%{http_code} %{remote_ip}" --connect-timeout 2 --max-time 4 "$url"); rc=$?
  code=${out%% *}; ip=${out#* }; [ "$ip" = "$out" ] && ip=""
  [ -z "$ip" ] && [ "$rc" != 0 ] && rc=6
  case "$rc" in
    0) state="up (HTTP $code)" ;;
    6) state="absent" ;;
    7) state="down (refused)" ;;
    28) state="down (timeout)" ;;
    52|56) state="up (tcp)" ;;
    *) state="down (curl $rc)" ;;
  esac
  printf "  %-20s %-5s %-8s %-16s %s\n" "$name" "$port" "$owner" "$state" "$path"
done' 2>/dev/null || warn "could not start $CURL_IMAGE (no internet to pull it?)"

echo "== attack network"
docker run --rm --network "$ATTACK_NETWORK" --entrypoint sh "$CURL_IMAGE" -c '
out=$(curl -s -o /dev/null -w "%{http_code} %{remote_ip}" --connect-timeout 2 --max-time 4 http://attack-listener:9999/); rc=$?
code=${out%% *}; ip=${out#* }; [ "$ip" = "$out" ] && ip=""
if [ -z "$ip" ]; then echo "  attack-listener      9999  WS6      absent"; else echo "  attack-listener      9999  WS6      up/answering (curl $rc, HTTP $code)"; fi
' 2>/dev/null || true

echo "== Cluster ($CLUSTER_DRIVER: $CLUSTER_NAME)"
if command -v kubectl >/dev/null 2>&1 && kc get nodes >/dev/null 2>&1; then
  kc get nodes --no-headers | awk '{printf "  node %-30s %s\n", $1, $2}'
  kc -n kyverno get deploy --no-headers 2>/dev/null | awk '{printf "  kyverno %-26s ready %s\n", $1, $2}' || echo "  kyverno NOT installed"
  kc get clusterpolicy --no-headers 2>/dev/null | awk '/^trustline-/ {printf "  policy %-36s ready=%s\n", $1, $NF}'
  BL="$(kc -n trustline-system get configmap trustline-blocklist -o jsonpath='{.data.digests}' 2>/dev/null || echo '?')"
  echo "  blocklist digests: $(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])))' "$BL" 2>/dev/null || echo "?")"
else
  echo "  not running (make cluster-up)"
fi
