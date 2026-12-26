#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/apply-policies.sh  (WS4) - render and apply the admission policies.
#
# Usage:  infra/scripts/apply-policies.sh        (also: make policies)
#
# 1. render_policies.py fills the lab public key, the approved builder ID and
#    the Rekor settings into policies/admission/*.tpl -> infra/.generated/policies/
# 2. kubectl apply (00-... first: namespace + blocklist, then the policies)
# 3. waits until Kyverno reports every TrustLine policy as Ready
# Run it again after a key rotation or after changing a policy.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need kubectl python3

PUB="$TL_ROOT/${COSIGN_PUB_PATH:-evidence/keys/cosign.pub}"
case "${COSIGN_PUB_PATH:-}" in /*) PUB="$COSIGN_PUB_PATH" ;; esac
[ -f "$PUB" ] || die "public key $PUB not found. Run: make keys" 2
OUT="$TL_ROOT/infra/.generated/policies"

set -- --pub "$PUB" --out "$OUT" --builder-id "${APPROVED_BUILDER_ID:-https://trustline.lab/builders/ws3-secure-pipeline/v1}"
if [ -n "${REKOR_URL:-}" ]; then
  # Kyverno needs Rekor's public key; fetch it through the host port (REKOR_HOST_URL).
  mkdir -p "$TL_ROOT/infra/.generated"
  python3 - "${REKOR_HOST_URL:-http://localhost:3003}" "$TL_ROOT/infra/.generated/rekor.pub" <<'PY' ||
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1].rstrip("/") + "/api/v1/log/publicKey", timeout=10) as r, open(sys.argv[2], "wb") as f:
    f.write(r.read())
PY
    die "REKOR_URL is set but Rekor's public key could not be fetched (is the rekor profile up?)" 3
  set -- "$@" --rekor-url "$REKOR_URL" --rekor-pubkey "$TL_ROOT/infra/.generated/rekor.pub"
fi

python3 "$TL_ROOT/infra/scripts/render_policies.py" "$@" >/dev/null
# Right after Kyverno (re)starts its webhook can time out for a short while: retry.
tries=0
until kc apply -f "$OUT" >/dev/null; do
  tries=$((tries + 1))
  [ "$tries" -lt 6 ] || die "kubectl apply of the policies failed 6 times (is Kyverno running? kubectl -n kyverno get pods)"
  warn "apply failed (Kyverno webhook still starting?), retry $tries/5 in 10s"
  sleep 10
done
ok "policies applied: $(ls "$OUT" | tr '\n' ' ')"

for policy in $(kc get clusterpolicy -o name | grep '/trustline-'); do
  kc wait --for=condition=Ready "$policy" --timeout=120s >/dev/null || die "$policy is not Ready (kubectl describe $policy)" 4
done
ok "all TrustLine policies are Ready"
