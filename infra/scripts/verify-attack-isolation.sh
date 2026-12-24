#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/verify-attack-isolation.sh  (WS4) - PROVE the attack network is isolated.
#
# Guide 5.3 / 10: attack simulations run on trustline-attack, which has no route
# to the internet and cannot reach the lab services. This starts a throw-away
# container on trustline-attack and checks:
#   1. the internet is NOT reachable (by IP, so DNS tricks do not matter)
#   2. lab service names (registry, control-plane) do NOT resolve
#   3. the registry's lab IP address is NOT reachable directly
#   4. the network is still marked internal
# Writes the result to docs/ws4/evidence/attack-isolation-<time>.txt.
# Exit code 1 if ANY check fails: then do not run attacks.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need docker

CURL_IMAGE="${CURL_IMAGE:-curlimages/curl:8.11.0}"
OUT_DIR="$TL_ROOT/docs/ws4/evidence"
mkdir -p "$OUT_DIR"
REPORT="$OUT_DIR/attack-isolation-$(date -u +%Y%m%dT%H%M%SZ).txt"
FAIL=0

check() {  # check "<description>" <expected: blocked|ok> <shell command run inside the attack container>
  local desc="$1" expect="$2" cmd="$3" result
  if docker run --rm --network "$ATTACK_NETWORK" --entrypoint sh "$CURL_IMAGE" -c "$cmd" >/dev/null 2>&1; then
    result="reachable"
  else
    result="blocked"
  fi
  if { [ "$expect" = blocked ] && [ "$result" = blocked ]; } || { [ "$expect" = ok ] && [ "$result" = reachable ]; }; then
    printf 'PASS  %-55s %s\n' "$desc" "$result" | tee -a "$REPORT"
  else
    printf 'FAIL  %-55s %s\n' "$desc" "$result" | tee -a "$REPORT"
    FAIL=1
  fi
}

{
  echo "TrustLine attack network isolation check"
  echo "time:    $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "network: $ATTACK_NETWORK  internal=$(docker network inspect -f '{{.Internal}}' "$ATTACK_NETWORK" 2>/dev/null || echo missing)"
  echo
} >"$REPORT"

[ "$(docker network inspect -f '{{.Internal}}' "$ATTACK_NETWORK" 2>/dev/null)" = "true" ] ||
  { echo "FAIL  network $ATTACK_NETWORK missing or not internal" | tee -a "$REPORT"; exit 1; }
docker image inspect "$CURL_IMAGE" >/dev/null 2>&1 || docker pull -q "$CURL_IMAGE" >/dev/null

check "internet by IP (1.1.1.1:443)" blocked "curl -s --connect-timeout 3 --max-time 5 -o /dev/null https://1.1.1.1"
check "internet by IP (8.8.8.8:53 tcp)" blocked "curl -s --connect-timeout 3 --max-time 5 -o /dev/null telnet://8.8.8.8:53 </dev/null"
check "public DNS name (github.com)" blocked "curl -s --connect-timeout 3 --max-time 5 -o /dev/null https://github.com"
# A name "resolves" if curl got an IP for it (%{remote_ip} is set even when the
# connection then fails). Exit codes are not enough: Docker's DNS on an internal
# network answers SERVFAIL slowly, so curl often times out (28) instead of 6.
resolves() { echo "ip=\$(curl -s -o /dev/null -w '%{remote_ip}' --connect-timeout 3 --max-time 5 $1); [ -n \"\$ip\" ]"; }
check "lab name 'registry' resolves" blocked "$(resolves http://registry:5000/v2/)"
check "lab name 'control-plane' resolves" blocked "$(resolves http://control-plane:8000/health)"

REG_IP="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$LAB_NETWORK\"}}{{.IPAddress}}{{end}}" \
  "$(docker ps -q --filter "network=$LAB_NETWORK" --filter "label=com.docker.compose.service=registry" | head -1)" 2>/dev/null || true)"
if [ -n "$REG_IP" ]; then
  check "registry lab IP directly ($REG_IP:5000)" blocked "curl -s --connect-timeout 3 --max-time 5 -o /dev/null http://$REG_IP:5000/v2/"
else
  echo "SKIP  registry lab IP (registry container not running)" | tee -a "$REPORT"
fi

echo | tee -a "$REPORT"
if [ "$FAIL" = 0 ]; then
  echo "RESULT: isolated" | tee -a "$REPORT"
else
  echo "RESULT: NOT ISOLATED - do not run attack simulations" | tee -a "$REPORT"
fi
log "report: ${REPORT#"$TL_ROOT"/}"
exit "$FAIL"
