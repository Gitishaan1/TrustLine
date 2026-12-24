#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/rotate-lab-keys.sh  (WS4) - replace the lab signing key.
# The full procedure and the reasons behind it: docs/ws4/KEY_ROTATION.md
#
# Usage:
#   rotate-lab-keys.sh start          planned rotation: new key, OLD key still accepted (grace period)
#   rotate-lab-keys.sh finish         end of grace period: only the new key is accepted
#   rotate-lab-keys.sh compromised    emergency: new key, old key rejected IMMEDIATELY
#
# After "start" or "compromised", re-sign the images that must keep running with
#   evidence/sign-and-attest.sh <image@digest>
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need cosign python3

MODE="${1:-}"
KEYS="$TL_ROOT/evidence/keys"
SECRETS="$TL_ROOT/infra/.secrets"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

retire_current() {
  [ -f "$KEYS/cosign.pub" ] || die "no current key to rotate (run make keys first)" 2
  mkdir -p "$KEYS/retired"
  cp "$KEYS/cosign.pub" "$KEYS/retired/cosign-$STAMP.pub"   # public history, safe to commit
  if [ -f "$SECRETS/cosign.key" ]; then
    # The old PRIVATE key is destroyed, not archived: nobody should sign with it again.
    rm -f "$SECRETS/cosign.key"
  fi
}

case "$MODE" in
  start)
    retire_current
    mkdir -p "$KEYS/previous"
    cp "$KEYS/retired/cosign-$STAMP.pub" "$KEYS/previous/cosign.pub"
    bash "$TL_ROOT/infra/scripts/gen-lab-keys.sh" --force
    log "grace period: policies accept the NEW key and the PREVIOUS key"
    ;;
  finish)
    rm -f "$KEYS/previous/cosign.pub"
    log "grace period over: only evidence/keys/cosign.pub is accepted"
    ;;
  compromised)
    retire_current
    rm -f "$KEYS/previous/cosign.pub"
    bash "$TL_ROOT/infra/scripts/gen-lab-keys.sh" --force
    warn "old key is rejected NOW. Every image signed only with it will be refused at admission."
    ;;
  *)
    sed -n '3,13p' "$0" >&2
    exit 2
    ;;
esac

if kc get namespace kyverno >/dev/null 2>&1; then
  bash "$TL_ROOT/infra/scripts/apply-policies.sh"
else
  warn "cluster not reachable: run 'make policies' when it is up"
fi

python3 - "$MODE" "$STAMP" <<'PY'
import json, sys
print(json.dumps({"rotation": sys.argv[1], "at": sys.argv[2], "public_key": "evidence/keys/cosign.pub"}))
PY
cat >&2 <<'EOF'
[ws4] Remember:
  * update the CI secrets COSIGN_PRIVATE_KEY / COSIGN_PASSWORD (gh secret set ...)
  * re-sign images that must keep running: evidence/sign-and-attest.sh <image@digest>
  * commit evidence/keys/cosign.pub and evidence/keys/retired/ ; record the rotation in docs/ws4/KEY_ROTATION.md (log table)
EOF
