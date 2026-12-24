#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# research/r3-reproducible-builds/rebuild.sh  (WS4, R3)
# Build one commit in an INDEPENDENT build environment and save the image as an OCI tar.
#
# Usage:  rebuild.sh <build-context-dir> <builder-name> <out.tar> [buildkit-version]
#   e.g.  rebuild.sh vulnmart/api builder-a results/a.tar v0.16.0
#         rebuild.sh vulnmart/api builder-b results/b.tar v0.17.0
#
# "Independent" here means: a separate BuildKit instance (own container, own
# cache, optionally another BuildKit version). On the shared VM, builder-b can
# also run on another machine. Reproducibility settings:
#   SOURCE_DATE_EPOCH      = time of the git commit (same for every builder)
#   rewrite-timestamp=true = every file time in the image becomes SOURCE_DATE_EPOCH
#   --no-cache, --provenance=false, --sbom=false  (those would add per-build data)
#   fixed --platform       (default linux/amd64; both builders must use the same)
# Prints: {"builder": ..., "digest": ..., "out": ...}
# -----------------------------------------------------------------------------
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../../infra/scripts/lib.sh"
need docker python3

CONTEXT="${1:-}"; NAME="${2:-}"; OUT="${3:-}"; BUILDKIT="${4:-v0.16.0}"
[ -n "$CONTEXT" ] && [ -n "$NAME" ] && [ -n "$OUT" ] || { sed -n '5,8p' "$0" >&2; exit 2; }
[ -f "$CONTEXT/Dockerfile" ] || die "no Dockerfile in $CONTEXT" 2
docker buildx version >/dev/null 2>&1 || die "docker buildx is required" 3

# A fresh BuildKit instance for every rebuild: no cache or version left over from
# an earlier run. It is removed afterwards (R3_KEEP_BUILDER=1 keeps it for debugging).
BUILDER="r3-$NAME"
docker buildx rm -f "$BUILDER" >/dev/null 2>&1 || true
docker buildx create --name "$BUILDER" --driver docker-container \
  --driver-opt "image=moby/buildkit:$BUILDKIT" >/dev/null
[ "${R3_KEEP_BUILDER:-0}" = 1 ] || trap 'docker buildx rm -f "$BUILDER" >/dev/null 2>&1 || true' EXIT

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH="$(git -C "$CONTEXT" log -1 --format=%ct 2>/dev/null || echo 0)"
fi
export SOURCE_DATE_EPOCH
mkdir -p "$(dirname "$OUT")"

log "building $CONTEXT with $BUILDER (BuildKit $BUILDKIT, SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
docker buildx build --builder "$BUILDER" --no-cache --pull \
  --platform "${R3_PLATFORM:-linux/amd64}" \
  --provenance=false --sbom=false \
  --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
  --output "type=oci,dest=$OUT,rewrite-timestamp=true" \
  "$CONTEXT" >&2

DIGEST="$(cd "$HERE" && python3 -m r3 inspect "$OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')"
python3 -c 'import json,sys; print(json.dumps({"builder": sys.argv[1], "digest": sys.argv[2], "out": sys.argv[3]}))' "$NAME" "$DIGEST" "$OUT"
