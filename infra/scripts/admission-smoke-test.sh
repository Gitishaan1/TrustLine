#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/admission-smoke-test.sh  (WS4) - does the doorman really refuse?
#
# Usage:  infra/scripts/admission-smoke-test.sh          (also: make test-admission)
# Optional:
#   SIGNED_IMAGE=registry:5000/vulnmart/api@sha256:...    an image that went through sign-and-attest.sh
#   UNSIGNED_IMAGE=registry:5000/smoke/unsigned@sha256:... an image pushed WITHOUT evidence
#
# Uses "kubectl run --dry-run=server": the request goes through the real
# admission webhooks (Kyverno) but nothing is created. This is also the
# documented way for WS6 to trigger each control (attack 10: unsigned image).
# Results: docs/ws4/evidence/admission-smoke-<time>.txt. Exit 1 if any check fails.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need kubectl

NS="trustline-smoke"
OUT_DIR="$TL_ROOT/docs/ws4/evidence"
mkdir -p "$OUT_DIR"
REPORT="$OUT_DIR/admission-smoke-$(date -u +%Y%m%dT%H%M%SZ).txt"
FAKE_DIGEST="sha256:$(printf '0%.0s' $(seq 64))"
FAIL=0

kc get namespace "$NS" >/dev/null 2>&1 || kc create namespace "$NS" >/dev/null

expect() {  # expect allow|deny "<description>" <image>
  local want="$1" desc="$2" image="$3" got out
  if out="$(kc -n "$NS" run "smoke-$RANDOM" --image="$image" --restart=Never --dry-run=server -o name 2>&1)"; then
    got="allow"
  else
    got="deny"
  fi
  if [ "$got" = "$want" ]; then
    printf 'PASS  %-58s %s\n' "$desc" "$got" | tee -a "$REPORT"
  else
    printf 'FAIL  %-58s expected %s, got %s\n' "$desc" "$want" "$got" | tee -a "$REPORT"
    FAIL=1
  fi
  printf '      %s\n' "$(echo "$out" | tr '\n' ' ' | cut -c1-300)" >>"$REPORT"
}

echo "TrustLine admission smoke test  $(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$REPORT"
expect deny "image from Docker Hub"                         "nginx:1.27"
expect deny "our registry, but tag only (no digest)"        "$REGISTRY_URL/vulnmart/api:latest"
expect deny "our registry + digest, but no signature"       "$REGISTRY_URL/smoke/does-not-exist@$FAKE_DIGEST"
[ -z "${UNSIGNED_IMAGE:-}" ] || expect deny "real image pushed without evidence" "$UNSIGNED_IMAGE"
if [ -n "${SIGNED_IMAGE:-}" ]; then
  expect allow "image with full TrustLine evidence"         "$SIGNED_IMAGE"
  digest="${SIGNED_IMAGE##*@}"
  bash "$TL_ROOT/infra/scripts/block-digest.sh" "$digest" --reason "admission smoke test" >/dev/null
  sleep 2
  expect deny "same image after block-digest.sh"            "$SIGNED_IMAGE"
  bash "$TL_ROOT/infra/scripts/unblock-digest.sh" "$digest" --reason "admission smoke test done" >/dev/null
  sleep 2
  expect allow "same image after unblock-digest.sh"         "$SIGNED_IMAGE"
else
  echo "SKIP  allow-path and blocklist checks (set SIGNED_IMAGE=registry:5000/...@sha256:...)" | tee -a "$REPORT"
fi

log "report: ${REPORT#"$TL_ROOT"/}"
exit "$FAIL"
