#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/lib.sh  (WS4) - small helpers shared by all WS4 shell scripts.
#
# Use it with:   . "$(dirname "$0")/lib.sh"
#
# Written for bash 3.2 (the default on macOS) as well as bash 5 (Linux):
# no associative arrays, no ${var,,}, no mapfile.
# -----------------------------------------------------------------------------

# Repository root = two folders above this file.
TL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export TL_ROOT

# Tools from "make tools" (infra/.bin) are a fallback: a tool installed another
# way is found first. TL_LOCAL_BIN=0 turns this off (the tests use it).
if [ "${TL_LOCAL_BIN:-1}" != 0 ]; then
  case ":$PATH:" in *":$TL_ROOT/infra/.bin:"*) ;; *) PATH="$PATH:$TL_ROOT/infra/.bin"; export PATH ;; esac
fi

log()  { printf '[ws4] %s\n' "$*" >&2; }
ok()   { printf '[ws4] OK   %s\n' "$*" >&2; }
warn() { printf '[ws4] WARN %s\n' "$*" >&2; }

# die "message" [exit-code]
die() {
  printf '[ws4] ERROR %s\n' "$1" >&2
  exit "${2:-1}"
}

# need tool1 tool2 ...  -> exits with code 3 if one is missing
need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 ||
      die "required tool '$tool' is not installed. See docs/ws4/README.md (Prerequisites)." 3
  done
}

# load_env: read KEY=VALUE lines from infra/.env (or .env.example as a fallback).
# A variable that is ALREADY set in the environment wins, so CI secrets and
# one-off overrides (FOO=bar make up) are never replaced by the file.
load_env() {
  local file="${ENV_FILE:-$TL_ROOT/infra/.env}"
  if [ ! -f "$file" ]; then
    file="$TL_ROOT/infra/.env.example"
    [ -n "${TL_ENV_WARNED:-}" ] || warn "infra/.env not found, using lab defaults from infra/.env.example (run: make env)"
    export TL_ENV_WARNED=1
  fi
  local line key value
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | \#*) continue ;; esac
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in *[!A-Za-z0-9_]* | '') continue ;; esac
    if [ -z "${!key+x}" ]; then
      export "$key=$value"
    fi
  done <"$file"

  # Defaults from guide section 5.9 (used if the file does not set them).
  : "${TRUSTLINE_API_URL:=http://control-plane:8000}"
  : "${REGISTRY_URL:=registry:5000}"
  : "${DEPFW_URL:=http://depfw}"
  : "${CLUSTER_NAME:=trustline}"
  : "${CLUSTER_DRIVER:=kind}"
  : "${LAB_NETWORK:=trustline-lab}"
  : "${ATTACK_NETWORK:=trustline-attack}"
  export TRUSTLINE_API_URL REGISTRY_URL DEPFW_URL CLUSTER_NAME CLUSTER_DRIVER LAB_NETWORK ATTACK_NETWORK
}

# kubectl pointed at the TrustLine cluster (kind context, or k3s kubeconfig).
kc() {
  if [ "${CLUSTER_DRIVER:-kind}" = "k3s" ]; then
    KUBECONFIG="${K3S_KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}" kubectl "$@"
  else
    kubectl --context "kind-${CLUSTER_NAME:-trustline}" "$@"
  fi
}

# Run the WS4 Python helpers without installing them.
tl_py() {
  PYTHONPATH="$TL_ROOT/evidence${PYTHONPATH:+:$PYTHONPATH}" python3 -m trustline_evidence "$@"
}

# json_field '<json>' key   -> prints one top-level field of a JSON object
json_field() {
  python3 -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"
}
