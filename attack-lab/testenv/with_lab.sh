#!/usr/bin/env bash
# Start the local test lab, run ONE command inside it, then stop everything again.
#   DEPFW_DIR=... DEPFW_BIN=... ./testenv/with_lab.sh python3 run_attack.py run A01 --mode protected
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$(mktemp -d)"
export TRUSTLINE_LAB=1
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$RUN"; }
trap cleanup EXIT
cd "$HERE"
python3 fake_upstream/server.py >"$RUN/fu.log" 2>&1 & PIDS+=($!)
python3 mock/mock_control_plane.py >"$RUN/cp.log" 2>&1 & PIDS+=($!)
python3 listener/listener.py --log "$RUN/beacons.jsonl" >"$RUN/ls.log" 2>&1 & PIDS+=($!)
if [[ -n "${DEPFW_BIN:-}" && -n "${DEPFW_DIR:-}" ]]; then
  rm -rf /tmp/attack-lab-depfw-data /tmp/attack-lab-depfw-internal
  ( cd "$DEPFW_DIR" && exec env TRUSTLINE_API_URL=http://127.0.0.1:8000 TRUSTLINE_API_TOKEN=lab DEPFW_ADMIN_TOKEN=lab \
      "$DEPFW_BIN" serve --host 127.0.0.1 --policy "$HERE/testenv/depfw-policy.yaml" ) >"$RUN/depfw.log" 2>&1 & PIDS+=($!)
fi
for port in 9100 8000 9999 ${DEPFW_BIN:+8100}; do
  for i in $(seq 1 30); do curl -s -m 1 "http://127.0.0.1:$port/health" >/dev/null && break; sleep 0.5; done
done
"$@"
