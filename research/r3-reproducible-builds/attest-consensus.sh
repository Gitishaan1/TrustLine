#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# research/r3-reproducible-builds/attest-consensus.sh  (WS4, R3)
# An independent builder signs "I rebuilt this commit and got the same digest".
#
# Usage:  attest-consensus.sh <candidate-image@digest> <builder-name> <rebuilt.tar> <commit>
#   e.g.  attest-consensus.sh registry:5000/vulnmart/api@sha256:4f2a... builder-b results/b.tar 9c1e7b3...
#
# Uses the builder's OWN key infra/.secrets/<builder-name>.key (gen-lab-keys.sh --builders).
# If the rebuilt digest differs from the candidate, it REFUSES to sign and
# sends a critical finding instead. Policy 50 needs two builders to have signed.
# -----------------------------------------------------------------------------
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../../infra/scripts/lib.sh"
load_env
need cosign python3

IMAGE="${1:-}"; NAME="${2:-}"; TAR="${3:-}"; COMMIT="${4:-}"
[ -n "$IMAGE" ] && [ -n "$NAME" ] && [ -n "$TAR" ] && [ -n "$COMMIT" ] || { sed -n '5,7p' "$0" >&2; exit 2; }
KEY="$TL_ROOT/infra/.secrets/$NAME.key"
[ -f "$KEY" ] || die "no key for $NAME. Run: infra/scripts/gen-lab-keys.sh --builders" 2

CANDIDATE="${IMAGE##*@}"
REBUILT="$(cd "$HERE" && python3 -m r3 inspect "$TAR" | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')"
BUILDER_ID="https://trustline.lab/builders/r3-$NAME/v1"
OUT_DIR="$HERE/results/attest-$NAME-${CANDIDATE#sha256:}"
mkdir -p "$OUT_DIR"

if [ "$REBUILT" != "$CANDIDATE" ]; then
  (cd "$HERE" && python3 -m r3 consensus --candidate "$CANDIDATE" --rebuild "$BUILDER_ID=$REBUILT" --required 1 \
    --commit "$COMMIT" --send --out "$OUT_DIR") >/dev/null || true
  die "$NAME rebuilt $REBUILT, not $CANDIDATE: refusing to sign (finding sent)" 1
fi

(cd "$HERE" && python3 -m r3 predicate --builder-id "$BUILDER_ID" --candidate "$CANDIDATE" --rebuilt "$REBUILT" \
  --repo "${GITHUB_REPOSITORY:-trustline-group05/trustline}" --commit "$COMMIT" --score 100 --out "$OUT_DIR/consensus-predicate.json") >/dev/null

REG_FLAGS=""
[ "${REGISTRY_INSECURE:-true}" = "true" ] && REG_FLAGS="--allow-insecure-registry --allow-http-registry"
ACCESS="${REGISTRY_ACCESS_URL:-$REGISTRY_URL}"
# shellcheck disable=SC2086
cosign attest --yes --key "$KEY" --tlog-upload=false $REG_FLAGS \
  --type "https://trustline.lab/attestations/consensus/v1" --predicate "$OUT_DIR/consensus-predicate.json" \
  "${IMAGE/$REGISTRY_URL/$ACCESS}" >"$OUT_DIR/cosign.log" 2>&1 || { tail -5 "$OUT_DIR/cosign.log" >&2; die "cosign attest failed" 4; }
ok "$NAME signed the consensus attestation for $CANDIDATE"
