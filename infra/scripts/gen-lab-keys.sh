#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/gen-lab-keys.sh  (WS4) - create the lab signing keys (guide 5.9)
#
# Usage:  infra/scripts/gen-lab-keys.sh [--force] [--builders]
#   --force     replace existing keys (normally you want rotate-lab-keys.sh instead)
#   --builders  also create builder-a / builder-b keys for R3 multi-builder consensus
#
# Result:
#   evidence/keys/cosign.pub     PUBLIC key  -> committed to git, used by admission
#   infra/.secrets/cosign.key    PRIVATE key -> NEVER committed (infra/.gitignore),
#                                encrypted with COSIGN_PASSWORD from infra/.env
# Existing keys are kept unless --force is given, so running it twice is safe.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need cosign python3

FORCE=0
BUILDERS=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --builders) BUILDERS=1 ;;
    *) sed -n '3,14p' "$0" >&2; exit 2 ;;
  esac
done

SECRETS="$TL_ROOT/infra/.secrets"
KEYS="$TL_ROOT/evidence/keys"
mkdir -p "$SECRETS" "$KEYS"
chmod 700 "$SECRETS"
[ -n "${COSIGN_PASSWORD:-}" ] || die "COSIGN_PASSWORD is empty. Set a lab-only value in infra/.env (make env)." 2

fingerprint() {
  python3 -c 'import hashlib,sys; print("sha256:" + hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}

make_pair() {  # make_pair <name>
  local name="$1" tmp
  if [ -f "$SECRETS/$name.key" ] && [ -f "$KEYS/$name.pub" ] && [ "$FORCE" != 1 ]; then
    log "$name key pair already exists, keeping it ($(fingerprint "$KEYS/$name.pub"))"
    return 0
  fi
  tmp="$(mktemp -d)"
  # cosign reads the password from COSIGN_PASSWORD and writes cosign.key + cosign.pub in the current folder.
  (cd "$tmp" && cosign generate-key-pair >/dev/null 2>&1) || { rm -rf "$tmp"; die "cosign generate-key-pair failed" 4; }
  mv "$tmp/cosign.key" "$SECRETS/$name.key"
  chmod 600 "$SECRETS/$name.key"
  mv "$tmp/cosign.pub" "$KEYS/$name.pub"
  rm -rf "$tmp"
  ok "$name: public key evidence/keys/$name.pub  private key infra/.secrets/$name.key"
  ok "$name fingerprint $(fingerprint "$KEYS/$name.pub")"
}

make_pair cosign
if [ "$BUILDERS" = 1 ]; then
  make_pair builder-a
  make_pair builder-b
fi

cat >&2 <<'EOF'
[ws4] Next steps
  * Commit ONLY the .pub files:   git add evidence/keys/*.pub
  * Give the private key to CI as secrets (never as a file in the repo):
        gh secret set COSIGN_PRIVATE_KEY < infra/.secrets/cosign.key
        gh secret set COSIGN_PASSWORD          (type the lab password)
    and in the workflow set COSIGN_KEY_REF=env://COSIGN_PRIVATE_KEY
  * Load the new public key into the cluster policies:  make policies
EOF
