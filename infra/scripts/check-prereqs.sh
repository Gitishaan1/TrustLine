#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/check-prereqs.sh  (WS4) - "make prereqs": can this machine run the lab?
# Prints what is installed, what is missing, and common laptop problems.
# Minimum hardware: docs/ws4/HARDWARE.md. Exit 1 if something required is missing.
# -----------------------------------------------------------------------------
set -uo pipefail
. "$(dirname "$0")/lib.sh"
load_env

MISSING=0
row() { printf '  %-10s %-8s %s\n' "$1" "$2" "$3"; }
tool() {  # tool <name> <required|optional> <what for> <version command...>
  local name="$1" need_it="$2" why="$3"
  shift 3
  if command -v "$name" >/dev/null 2>&1; then
    row "$name" "ok" "$("$@" 2>/dev/null | head -1 | cut -c1-60)"
  else
    if [ "$need_it" = required ]; then row "$name" "MISSING" "$why"; MISSING=1; else row "$name" "-" "optional: $why"; fi
  fi
}

echo "== Tools (pinned versions the lab is tested with are in docs/ws4/README.md)"
tool docker required "containers (Docker Desktop or Docker Engine 24+)" docker --version
tool kind required "local Kubernetes cluster (v0.25.x)" kind version
tool kubectl required "talk to the cluster (v1.31.x)" kubectl version --client
tool cosign required "signing (v2.4.x)" cosign version
tool syft required "SBOM (v1.16+)" syft version
tool python3 required "WS4 helpers (3.11+)" python3 --version
tool make required "make up" make --version
tool kyverno optional "offline policy tests (make test-policies)" kyverno version
tool diffoscope optional "R3 human-readable diffs" diffoscope --version
tool jq optional "reading JSON by hand" jq --version

echo "== Docker"
if docker info >/dev/null 2>&1; then
  MEM_BYTES="$(docker info --format '{{.MemTotal}}')"
  MEM_GB="$(python3 -c "print(round($MEM_BYTES/1024**3,1))")"
  row "memory" "$(python3 -c "print('ok' if $MEM_BYTES >= 6*1024**3 else 'LOW')")" "${MEM_GB} GB for Docker (need >= 6 GB, 8 GB recommended)"
  docker compose version >/dev/null 2>&1 && row compose ok "$(docker compose version --short)" || { row compose MISSING "Docker Compose v2"; MISSING=1; }
else
  row docker "DOWN" "Docker is installed but not running"
  MISSING=1
fi

echo "== Common problems"
PORT="${REGISTRY_HOST_PORT:-5000}"
if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.5); sys.exit(0 if s.connect_ex(('127.0.0.1', $PORT)) == 0 else 1)"; then
  if docker ps --format '{{.Ports}}' 2>/dev/null | grep -q ":$PORT->"; then
    row "port $PORT" ok "used by the lab registry"
  else
    row "port $PORT" "BUSY" "something else listens (macOS: AirPlay Receiver). Disable it or set REGISTRY_HOST_PORT=5050 in infra/.env"
  fi
else
  row "port $PORT" ok "free"
fi
if grep -Eq '^[[:space:]]*127\.0\.0\.1[[:space:]].*\bregistry\b' /etc/hosts 2>/dev/null; then
  row "hosts" ok "'registry' -> 127.0.0.1 (cosign/syft on this machine use registry:5000)"
else
  row "hosts" "-" "optional: add '127.0.0.1 registry' to /etc/hosts, or set REGISTRY_ACCESS_URL=localhost:$PORT"
fi
[ -f "$TL_ROOT/infra/.env" ] && row ".env" ok "infra/.env present" || row ".env" "-" "run: make env"
[ -f "$TL_ROOT/evidence/keys/cosign.pub" ] && row "keys" ok "evidence/keys/cosign.pub" || row "keys" "-" "run: make keys"

exit "$MISSING"
