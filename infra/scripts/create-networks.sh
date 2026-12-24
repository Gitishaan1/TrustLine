#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/create-networks.sh  (WS4) - the two lab networks (guide 5.3)
#
#   trustline-lab     all TrustLine services; they find each other by service name
#   trustline-attack  attack simulations; created with --internal = NO route to the
#                     internet, and Docker keeps it separate from trustline-lab
#
# Every workstream's docker-compose.yml uses these as EXTERNAL networks:
#   networks:
#     trustline-lab: { external: true, name: trustline-lab }
# Running this twice is safe. If trustline-attack exists but is not internal,
# the script stops: that would be a safety problem.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need docker

ensure_network() {  # ensure_network <name> <internal: 0|1> <subnet>
  local name="$1" internal="$2" subnet="$3" actual
  if docker network inspect "$name" >/dev/null 2>&1; then
    actual="$(docker network inspect -f '{{.Internal}}' "$name")"
    if [ "$internal" = 1 ] && [ "$actual" != "true" ]; then
      die "network $name exists but is NOT internal (it could reach the internet). Remove it: docker network rm $name" 1
    fi
    log "network $name exists (internal=$actual)"
    return 0
  fi
  local flags="--driver bridge --label org.trustline.owner=ws4 --label org.trustline.network=$name"
  [ "$internal" = 1 ] && flags="$flags --internal"
  # shellcheck disable=SC2086
  if ! docker network create $flags --subnet "$subnet" "$name" >/dev/null 2>&1; then
    warn "subnet $subnet is taken on this machine; letting Docker choose one for $name"
    # shellcheck disable=SC2086
    docker network create $flags "$name" >/dev/null
  fi
  ok "created network $name (internal=$([ "$internal" = 1 ] && echo true || echo false))"
}

ensure_network "$LAB_NETWORK" 0 "${LAB_SUBNET:-172.28.0.0/16}"
ensure_network "$ATTACK_NETWORK" 1 "${ATTACK_SUBNET:-172.29.0.0/24}"
