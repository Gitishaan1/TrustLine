#!/usr/bin/env bash
# Start a local test lab: fake public registry, listener, mock control plane and (optionally)
# WS2's real firewall pointed at the fake registry.
#   DEPFW_DIR=/path/to/TrustLine/dependency-firewall DEPFW_BIN=/path/to/venv/bin/depfw ./testenv/lab_up.sh
# Stop everything with ./testenv/lab_down.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$HERE/testenv/.run"; mkdir -p "$RUN"
export TRUSTLINE_LAB=1
start() { # name, command...
  local name="$1"; shift
  setsid nohup "$@" >"$RUN/$name.log" 2>&1 < /dev/null &
  echo $! > "$RUN/$name.pid"
}
cd "$HERE"
start fake-upstream python3 fake_upstream/server.py
start control-plane python3 mock/mock_control_plane.py
start listener python3 listener/listener.py
if [[ -n "${DEPFW_BIN:-}" && -n "${DEPFW_DIR:-}" ]]; then
  rm -rf /tmp/attack-lab-depfw-data /tmp/attack-lab-depfw-internal
  ( cd "$DEPFW_DIR" && TRUSTLINE_API_URL=http://127.0.0.1:8000 TRUSTLINE_API_TOKEN=lab DEPFW_ADMIN_TOKEN=lab \
      setsid nohup "$DEPFW_BIN" serve --host 127.0.0.1 --policy "$HERE/testenv/depfw-policy.yaml" \
      >"$RUN/depfw.log" 2>&1 < /dev/null & echo $! > "$RUN/depfw.pid" )
fi
sleep 3
for port in 9100 8000 9999; do curl -s -m 3 "http://127.0.0.1:$port/health" >/dev/null && echo "up: $port" || echo "NOT UP: $port"; done
[[ -f "$RUN/depfw.pid" ]] && { curl -s -m 3 http://127.0.0.1:8100/health >/dev/null && echo "up: depfw 8100" || echo "NOT UP: depfw (see $RUN/depfw.log)"; }
