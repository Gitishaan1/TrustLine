#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# research/r3-reproducible-builds/demo.sh  (WS4, R3) - the R3 story in one run.
#
# Usage:  demo.sh --synthetic            no Docker needed (tiny images made in Python)
#         demo.sh [build-context-dir]    real rebuilds with two BuildKit builders
#                                        (default: research/r3-reproducible-builds/sample-app)
#
# Scenes
#   1. honest:   builder-a and builder-b build the same commit -> compare -> consensus PASS
#   2. tampered: builder-a is "compromised" (adds a harmless marker layer)
#                -> compare shows the extra file -> consensus FAIL -> critical finding event
# Results (JSON + Markdown) go to research/r3-reproducible-builds/results/<time>/
# -----------------------------------------------------------------------------
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../../infra/scripts/lib.sh"
load_env
need python3

MODE="real"
CONTEXT="$HERE/sample-app"
case "${1:-}" in
  --synthetic) MODE="synthetic" ;;
  "") ;;
  *) CONTEXT="$1" ;;
esac
OUT="${R3_RESULTS_DIR:-$HERE/results}/$(date -u +%Y%m%dT%H%M%SZ)-$MODE"
mkdir -p "$OUT"
r3() { (cd "$HERE" && python3 -m r3 "$@"); }
digest_of() { python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])'; }

echo "== Scene 1: two honest builders ($MODE)"
if [ "$MODE" = synthetic ]; then
  A="$(r3 synth "$OUT/builder-a.tar" | digest_of)"
  B="$(r3 synth "$OUT/builder-b.tar" | digest_of)"
  r3 synth "$OUT/builder-c-timestamps.tar" --variant timestamp >/dev/null
else
  A="$(bash "$HERE/rebuild.sh" "$CONTEXT" builder-a "$OUT/builder-a.tar" v0.16.0 | digest_of)"
  B="$(bash "$HERE/rebuild.sh" "$CONTEXT" builder-b "$OUT/builder-b.tar" v0.17.0 | digest_of)"
fi
r3 compare "$OUT/builder-a.tar" "$OUT/builder-b.tar" --names builder-a builder-b --out "$OUT" >/dev/null
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print("   score", r["reproducibility_score"], "| verdict", r["verdict"])' \
  "$OUT/compare-builder-a-vs-builder-b.json"
if r3 consensus --candidate "$A" --rebuild "builder-a=$A" --rebuild "builder-b=$B" >"$OUT/consensus-honest.json"; then
  echo "   consensus: PASS (both builders produced $A)"
else
  echo "   consensus: FAIL - the build is not reproducible yet; see compare-builder-a-vs-builder-b.md"
fi
if [ "$MODE" = synthetic ]; then
  r3 compare "$OUT/builder-a.tar" "$OUT/builder-c-timestamps.tar" --names builder-a builder-c-timestamps --out "$OUT" >/dev/null
  echo "   (extra) timestamps-only difference: see compare-builder-a-vs-builder-c-timestamps.md"
fi

echo "== Scene 2: builder-a is compromised"
T="$(r3 tamper "$OUT/builder-a.tar" "$OUT/builder-a-tampered.tar" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tampered_digest"])')"
r3 compare "$OUT/builder-a-tampered.tar" "$OUT/builder-b.tar" --names builder-a-tampered builder-b --out "$OUT" >/dev/null
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print("   score", r["reproducibility_score"], "| extra files:", r["files_only_in"]["builder-a-tampered"])' \
  "$OUT/compare-builder-a-tampered-vs-builder-b.json"
if r3 consensus --candidate "$T" --rebuild "builder-a=$T" --rebuild "builder-b=$B" --send --out "$OUT" >/dev/null; then
  echo "   consensus: PASS ?!  (this would be a bug)"; exit 1
else
  echo "   consensus: FAIL -> tampered image is NOT admitted for high-risk use; critical finding sent/spooled"
fi
rm -f "$OUT"/*.tar  # images are large and reproducible; keep only the reports
ok "reports in ${OUT#"$TL_ROOT"/}"
