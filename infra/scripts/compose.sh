#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/compose.sh  (WS4) - start/stop one workstream's containers.
#
# Usage:  infra/scripts/compose.sh up|down|ps|logs <1-6>
#
# Used by the root Makefile targets make up-wsN / make down-wsN (guide 5.9).
# Each workstream owns a docker-compose.yml in its own folder (list below).
# A file that does not exist yet is skipped with a message, so make up works
# from day one and picks up each workstream automatically once it publishes.
# Every file runs as its own Compose project "trustline-ws<N>-<folder>", so
# stopping one workstream never touches another.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env

ACTION="${1:-}"
WS="${2:-}"

compose_files() {  # the contract: which compose files belong to which workstream (guide 5.1)
  case "$1" in
    1) echo "vulnmart/docker-compose.yml source-security/docker-compose.yml" ;;
    2) echo "dependency-firewall/docker-compose.yml" ;;
    3) echo "pipeline/docker-compose.yml" ;;
    4) echo "registry-admission/docker-compose.yml" ;;
    5) echo "control-plane/docker-compose.yml" ;;
    6) echo "runtime/docker-compose.yml attack-lab/docker-compose.yml" ;;
    *) return 1 ;;
  esac
}

case "$ACTION" in up | down | ps | logs) ;; *) sed -n '3,5p' "$0" >&2; exit 2 ;; esac
FILES="$(compose_files "$WS")" || { sed -n '3,5p' "$0" >&2; exit 2; }
need docker
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required (docker compose ...)" 3

# Zot publishes one image per CPU type; pick the one that matches this machine.
if [ -z "${ZOT_IMAGE:-}" ]; then
  case "$(docker info --format '{{.Architecture}}' 2>/dev/null)" in
    aarch64 | arm64) ZOT_ARCH=arm64 ;;
    *) ZOT_ARCH=amd64 ;;
  esac
  export ZOT_IMAGE="ghcr.io/project-zot/zot-linux-${ZOT_ARCH}:${ZOT_VERSION:-v2.1.2}"
fi

found=0
for file in $FILES; do
  path="$TL_ROOT/$file"
  folder="$(dirname "$file")"
  if [ ! -f "$path" ]; then
    log "WS$WS: $file not published yet - skipped"
    continue
  fi
  found=1
  project="trustline-ws$WS-$folder"
  set -- -p "$project" -f "$path"
  # WS4 reads infra/.env; other workstreams use the .env next to their own compose file.
  if [ "$WS" = 4 ]; then
    env_file="${ENV_FILE:-$TL_ROOT/infra/.env}"
    [ -f "$env_file" ] || env_file="$TL_ROOT/infra/.env.example"
    set -- "$@" --env-file "$env_file"
  fi
  case "$ACTION" in
    up) log "WS$WS: starting $file"; docker compose "$@" up -d --build --remove-orphans ;;
    down) log "WS$WS: stopping $file"; docker compose "$@" down --remove-orphans ;;
    ps) docker compose "$@" ps ;;
    logs) docker compose "$@" logs --tail 100 ;;
  esac
done
[ "$found" = 1 ] || log "WS$WS: nothing to $ACTION yet"
