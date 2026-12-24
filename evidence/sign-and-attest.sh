#!/usr/bin/env bash
# =============================================================================
# evidence/sign-and-attest.sh  (WS4) - the "paperwork" step of TrustLine.
#
# Usage:   evidence/sign-and-attest.sh <image-reference-with-digest>
# Example: evidence/sign-and-attest.sh registry:5000/vulnmart/api@sha256:3f5c...
#
# Called by WS3's pipeline right after the image is pushed. In order it:
#   1. SBOM        syft makes the ingredient list (CycloneDX 1.5 JSON)
#   2. Provenance  SLSA v1 record: which builder, which commit, which workflow
#   3. VEX         OpenVEX document, only if VEX statements were given
#   4. Scan        WS3's scan summary + "how many criticals are NOT justified by VEX"
#   5. Sign        cosign signs the image digest with the lab key
#   6. Attest      cosign attaches 1-4 as signed in-toto attestations
#   7. Verify      checks its own work with the public key (fail fast)
#   8. Events      sbom_published, attestation_published, artifact_signed -> WS5
#
# Inputs are environment variables (see evidence/.env.example):
#   SCAN_SUMMARY_FILE    WS3's scan summary JSON (required; ALLOW_MOCK_SCAN=1 for local tests)
#   VEX_STATEMENTS_FILE  optional simple VEX statements  (or VEX_FILE = ready OpenVEX document)
#   COSIGN_KEY_REF       private key: file path, or env://COSIGN_PRIVATE_KEY in CI
#   COSIGN_PASSWORD      password of that key
#   COSIGN_PUB_PATH      public key (default evidence/keys/cosign.pub)
#   REGISTRY_URL         name used in image references (default registry:5000)
#   REGISTRY_ACCESS_URL  host:port used to reach the registry from here (default REGISTRY_URL)
#   REGISTRY_INSECURE    true = the lab registry speaks plain HTTP (default true)
#   REGISTRY_PUSH_USER / REGISTRY_PUSH_PASSWORD   push credentials (signatures are pushed too)
#   REKOR_URL            empty = key-based signing without transparency log (default)
#   TRUSTLINE_BUILDER_ID + GITHUB_* variables     used for the provenance
#   EVIDENCE_OUT_DIR     where the files are written (default evidence/out)
#
# Exit codes: 0 ok | 2 bad input | 3 missing tool | 4 signing failed | 5 self-check failed
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../infra/scripts/lib.sh
. "$HERE/../infra/scripts/lib.sh"
load_env

# Predicate types: must match evidence/trustline_evidence/predicates.py (a test checks this).
TYPE_SBOM="https://cyclonedx.org/bom"
TYPE_PROVENANCE="https://slsa.dev/provenance/v1"
TYPE_SCAN="https://trustline.lab/attestations/scan/v1"
TYPE_VEX="https://openvex.dev/ns"

usage() { sed -n '3,6p' "$0" >&2; }
[ "$#" -eq 1 ] || { usage; exit 2; }
need python3 cosign syft

# ---------------------------------------------------------------- 0. inputs
INPUT_REF="$1"
REGISTRY_ACCESS_URL="${REGISTRY_ACCESS_URL:-$REGISTRY_URL}"

REF_JSON="$(tl_py ref "$INPUT_REF")" || die "bad image reference: $INPUT_REF" 2
INPUT_REGISTRY="$(json_field "$REF_JSON" registry)"
if [ "$INPUT_REGISTRY" != "$REGISTRY_URL" ] && [ "$INPUT_REGISTRY" != "$REGISTRY_ACCESS_URL" ]; then
  die "image is not in the TrustLine registry ($REGISTRY_URL). Push it there first, by digest." 2
fi
REPOSITORY="$(json_field "$REF_JSON" repository)"
DIGEST="$(json_field "$REF_JSON" digest)"
CANONICAL="$REGISTRY_URL/$REPOSITORY@$DIGEST"         # what goes into documents and events
ACCESS_REF="$REGISTRY_ACCESS_URL/$REPOSITORY@$DIGEST"  # what the tools actually connect to

OUT="${EVIDENCE_OUT_DIR:-$TL_ROOT/evidence/out}/${DIGEST#sha256:}"
mkdir -p "$OUT"
log "image:  $CANONICAL"
log "output: $OUT"

KEY_REF="${COSIGN_KEY_REF:-${COSIGN_KEY_PATH:-$TL_ROOT/infra/.secrets/cosign.key}}"
case "$KEY_REF" in
  *://*) ;;  # env://, k8s://, ... : cosign resolves it
  /*) [ -f "$KEY_REF" ] || die "private key '$KEY_REF' not found. Run: make keys" 2 ;;
  *) KEY_REF="$TL_ROOT/$KEY_REF"  # relative paths in infra/.env are relative to the repo root
     [ -f "$KEY_REF" ] || die "private key '$KEY_REF' not found. Run: make keys" 2 ;;
esac
PUB="${COSIGN_PUB_PATH:-$TL_ROOT/evidence/keys/cosign.pub}"
case "$PUB" in /*) ;; *) PUB="$TL_ROOT/$PUB" ;; esac
[ -f "$PUB" ] || die "public key '$PUB' not found. Run: make keys" 2
[ -n "${COSIGN_PASSWORD+x}" ] || die "COSIGN_PASSWORD is not set (cosign would wait for keyboard input)" 2
export COSIGN_PASSWORD

# Plain-HTTP lab registry: tell cosign and syft (flags contain no spaces, so plain strings are fine).
REG_FLAGS=""
if [ "${REGISTRY_INSECURE:-true}" = "true" ]; then
  REG_FLAGS="--allow-insecure-registry --allow-http-registry"
  export SYFT_REGISTRY_INSECURE_USE_HTTP=true
fi

# Transparency log: off by default (key-based lab signing, see docs/ws4/SIGNING_MODES.md).
if [ -n "${REKOR_URL:-}" ]; then
  TLOG_SIGN="--tlog-upload=true --rekor-url=$REKOR_URL"
  TLOG_VERIFY="--rekor-url=$REKOR_URL"
  python3 - "$REKOR_URL" "$OUT/rekor.pub" <<'PY' || die "cannot fetch the Rekor public key from $REKOR_URL" 4
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1].rstrip("/") + "/api/v1/log/publicKey", timeout=10) as r, open(sys.argv[2], "wb") as f:
    f.write(r.read())
PY
  export SIGSTORE_REKOR_PUBLIC_KEY="$OUT/rekor.pub"
else
  TLOG_SIGN="--tlog-upload=false"
  TLOG_VERIFY="--insecure-ignore-tlog=true"
fi

# If we reach the registry under another name (localhost:5000 on a laptop), still record the
# canonical name inside the signature.
IDENTITY_FLAG=""
[ "$REGISTRY_ACCESS_URL" = "$REGISTRY_URL" ] || IDENTITY_FLAG="--sign-container-identity=$REGISTRY_URL/$REPOSITORY"

# Push credentials go into a throw-away Docker config, deleted when the script ends.
if [ -n "${REGISTRY_PUSH_USER:-}" ]; then
  DOCKER_CONFIG="$(mktemp -d)"
  export DOCKER_CONFIG
  trap 'rm -rf "$DOCKER_CONFIG"' EXIT
  python3 - "$REGISTRY_ACCESS_URL" "$DOCKER_CONFIG/config.json" <<'PY'
import base64, json, os, sys
auth = base64.b64encode(f"{os.environ['REGISTRY_PUSH_USER']}:{os.environ.get('REGISTRY_PUSH_PASSWORD', '')}".encode()).decode()
with open(sys.argv[2], "w") as f:
    json.dump({"auths": {sys.argv[1]: {"auth": auth}}}, f)
os.chmod(sys.argv[2], 0o600)
PY
fi

# ---------------------------------------------------------------- 1. SBOM
log "1/8 SBOM (syft, CycloneDX 1.5)"
syft scan "registry:$ACCESS_REF" -q -o "cyclonedx-json@1.5=$OUT/sbom.cdx.json" ||
  die "syft could not read the image (is the registry up and the digest correct?)" 4
SBOM_STATS="$(tl_py sbom-stats --sbom "$OUT/sbom.cdx.json")" || die "syft did not produce a CycloneDX SBOM" 4
log "    components: $(json_field "$SBOM_STATS" component_count)"

# ---------------------------------------------------------------- 2. provenance
log "2/8 SLSA provenance v1 (builder: ${TRUSTLINE_BUILDER_ID:-local-dev})"
tl_py provenance --out "$OUT/provenance.json" || die "could not build provenance (is GITHUB_SHA set?)" 2

# ---------------------------------------------------------------- 3. VEX
VEX_ARG=""
if [ -n "${VEX_FILE:-}" ]; then
  log "3/8 OpenVEX (given: $VEX_FILE)"
  cp "$VEX_FILE" "$OUT/openvex.json"
  VEX_ARG="--vex $OUT/openvex.json"
elif [ -n "${VEX_STATEMENTS_FILE:-}" ]; then
  log "3/8 OpenVEX (built from $VEX_STATEMENTS_FILE)"
  tl_py vex --image "$CANONICAL" --statements "$VEX_STATEMENTS_FILE" --out "$OUT/openvex.json" || die "invalid VEX statements" 2
  VEX_ARG="--vex $OUT/openvex.json"
else
  log "3/8 OpenVEX: no statements given, skipped"
fi

# ---------------------------------------------------------------- 4. scan summary
if [ -n "${SCAN_SUMMARY_FILE:-}" ]; then
  SCAN_IN="$SCAN_SUMMARY_FILE"
elif [ "${ALLOW_MOCK_SCAN:-0}" = "1" ]; then
  warn "no SCAN_SUMMARY_FILE: using a MOCK scan summary (local testing only)"
  SCAN_IN="$OUT/scan-summary.mock-input.json"
  tl_py mock-scan --out "$SCAN_IN" --run-id "${GITHUB_RUN_ID:-local-mock-run}"
else
  die "SCAN_SUMMARY_FILE is not set (WS3 provides it; ALLOW_MOCK_SCAN=1 for local tests)" 2
fi
log "4/8 scan summary"
# shellcheck disable=SC2086  # VEX_ARG is empty or "--vex <path without spaces>"
tl_py scan-summary --image "$CANONICAL" --in "$SCAN_IN" $VEX_ARG --out "$OUT/scan-summary.json" ||
  die "invalid scan summary from WS3 (see evidence/schemas/scan-summary-v1.schema.json)" 2

# ---------------------------------------------------------------- 5. sign
log "5/8 cosign sign"
# shellcheck disable=SC2086  # flag strings are split on purpose
cosign sign --yes --key "$KEY_REF" $TLOG_SIGN $REG_FLAGS $IDENTITY_FLAG \
  -a "trustline.lab/pipeline-run=${GITHUB_RUN_ID:-local}" "$ACCESS_REF" >"$OUT/cosign.log" 2>&1 ||
  { tail -20 "$OUT/cosign.log" >&2; die "cosign sign failed" 4; }

# ---------------------------------------------------------------- 6. attest
attest() {  # attest <predicate-type> <file>
  log "6/8 cosign attest  $1"
  # shellcheck disable=SC2086
  cosign attest --yes --key "$KEY_REF" --type "$1" --predicate "$2" $TLOG_SIGN $REG_FLAGS "$ACCESS_REF" \
    >>"$OUT/cosign.log" 2>&1 || { tail -20 "$OUT/cosign.log" >&2; die "cosign attest failed for $1" 4; }
  ATTESTED="$ATTESTED --attested $1=$2"
}
ATTESTED=""
attest "$TYPE_SBOM" "$OUT/sbom.cdx.json"
attest "$TYPE_PROVENANCE" "$OUT/provenance.json"
attest "$TYPE_SCAN" "$OUT/scan-summary.json"
[ -z "$VEX_ARG" ] || attest "$TYPE_VEX" "$OUT/openvex.json"

# ---------------------------------------------------------------- 7. verify our own work
log "7/8 self-check with the public key"
# shellcheck disable=SC2086
cosign verify --key "$PUB" $TLOG_VERIFY $REG_FLAGS "$ACCESS_REF" >"$OUT/verify-signature.json" 2>>"$OUT/cosign.log" ||
  die "signature does not verify with $PUB (wrong key pair?)" 5
for t in "$TYPE_SBOM" "$TYPE_PROVENANCE" "$TYPE_SCAN"; do
  # shellcheck disable=SC2086
  cosign verify-attestation --key "$PUB" --type "$t" $TLOG_VERIFY $REG_FLAGS "$ACCESS_REF" >/dev/null 2>>"$OUT/cosign.log" ||
    die "attestation $t does not verify" 5
done

# ---------------------------------------------------------------- 8. events
log "8/8 events to the control plane"
KEY_FPR="sha256:$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PUB")"
# shellcheck disable=SC2086  # ATTESTED is a list of "--attested type=path" pairs without spaces
tl_py publish-events --image "$CANONICAL" --out-dir "$OUT" \
  --signer "trustline-lab-key:${KEY_FPR}" --key-fingerprint "$KEY_FPR" --tlog "${REKOR_URL:-}" $ATTESTED >/dev/null ||
  warn "some events could not be sent; they are kept in $OUT/events.spool.jsonl"

ok "evidence attached to $CANONICAL"
ok "summary: $OUT/evidence-summary.json"
