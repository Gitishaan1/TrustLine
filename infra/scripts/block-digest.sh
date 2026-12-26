#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/block-digest.sh  (WS4) - response hook "Block an image" (guide 5.8)
#
# Usage:  infra/scripts/block-digest.sh <digest | image@digest> [--reason "text"] [--evict]
#   e.g.  infra/scripts/block-digest.sh sha256:4f2a... --reason "kill switch: pkg:pypi/requests@2.25.0" --evict
#
# Adds the digest to ConfigMap trustline-blocklist (namespace trustline-system).
# From then on the admission policy trustline-deny-blocklisted refuses every new
# Pod with that image. With --evict (or BLOCK_EVICT=1) running Pods that use it
# are deleted too; their Deployment tries to recreate them and admission refuses.
#
# Prints one JSON line (for WS6's kill switch) and sends a policy_decision event.
# Exit codes: 0 ok | 2 bad input | 3 cluster not reachable | 4 could not update
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need kubectl python3

ACTION="add"  # unblock-digest.sh calls this script with --unblock-mode

TARGET=""
REASON="${BLOCK_REASON:-}"
EVICT="${BLOCK_EVICT:-0}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --reason) REASON="${2:-}"; shift 2 ;;
    --evict) EVICT=1; shift ;;
    --unblock-mode) ACTION="remove"; shift ;;
    -h | --help) sed -n '3,14p' "$0"; exit 0 ;;
    *) [ -z "$TARGET" ] || die "only one digest at a time" 2; TARGET="$1"; shift ;;
  esac
done
[ -n "$TARGET" ] || { sed -n '5,6p' "$0" >&2; exit 2; }

HELPER="$TL_ROOT/infra/scripts/blocklist.py"
DIGEST="$(python3 "$HELPER" normalize "$TARGET")" || exit 2
NS="trustline-system"
CM="trustline-blocklist"
START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"

# Optimistic update: the patch contains a "test" of the current value, so a
# concurrent change makes it fail; we then re-read and try again.
updated=0
for attempt in 1 2 3 4 5; do
  CURRENT="$(kc -n "$NS" get configmap "$CM" -o json 2>/dev/null)" ||
    die "cannot read $NS/$CM. Is the cluster up? (make cluster-up)" 3
  PATCH="$(python3 "$HELPER" patch "$ACTION" "$DIGEST" "$CURRENT" "$REASON")" || exit 2
  if kc -n "$NS" patch configmap "$CM" --type json -p "$PATCH" >/dev/null 2>&1; then
    updated=1
    break
  fi
  warn "blocklist changed while we were updating it (attempt $attempt), retrying"
  sleep 1
done
[ "$updated" = 1 ] || die "could not update $NS/$CM after 5 attempts" 4

EVICTED=""
if [ "$ACTION" = "add" ] && [ "$EVICT" = "1" ]; then
  for pod in $(kc get pods -A -o json | python3 "$HELPER" pods-using "$DIGEST"); do
    kc -n "${pod%%/*}" delete pod "${pod#*/}" --wait=false >/dev/null && EVICTED="$EVICTED $pod"
    log "evicted pod $pod"
  done
fi

END_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
if [ "$ACTION" = "add" ]; then ok "blocked $DIGEST"; else ok "unblocked $DIGEST"; fi

# Tell the control plane (never fails the script; spooled if WS5 is down).
PAYLOAD="$(python3 "$HELPER" payload "$ACTION" "$DIGEST" "$REASON")"
tl_py emit --type policy_decision --producer ws4-admission --subject-type artifact --subject-id "$DIGEST" \
  --payload "$PAYLOAD" --spool "${TRUSTLINE_EVENT_SPOOL:-$TL_ROOT/infra/.state/events.spool.jsonl}" >/dev/null 2>&1 ||
  warn "policy_decision event not sent (kept in infra/.state/events.spool.jsonl)"

python3 -c 'import json,sys; print(json.dumps({"digest": sys.argv[1], "action": sys.argv[2], "evicted": sys.argv[3].split(), "elapsed_ms": int(sys.argv[5]) - int(sys.argv[4])}))' \
  "$DIGEST" "$ACTION" "$EVICTED" "$START_MS" "$END_MS"
