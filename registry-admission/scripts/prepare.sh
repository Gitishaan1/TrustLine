#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# registry-admission/scripts/prepare.sh  (WS4) - run before the WS4 containers start.
#
# 1. Creates the registry password file infra/.secrets/registry/htpasswd
#    (bcrypt hashes; Zot checks pushes against it). Passwords come from
#    infra/.env: REGISTRY_PUSH_PASSWORD and REGISTRY_ADMIN_PASSWORD.
#    Set REGEN_HTPASSWD=1 to rebuild it after changing a password.
# 2. Creates the folder where cluster-up.sh puts the decision-reporter's
#    read-only kubeconfig (it must exist before Docker mounts it).
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/../../infra/scripts/lib.sh"
load_env
need docker

AUTH_DIR="$TL_ROOT/infra/.secrets/registry"
mkdir -p "$AUTH_DIR" "$TL_ROOT/infra/.secrets/reporter"
chmod 700 "$TL_ROOT/infra/.secrets"
HTPASSWD="$AUTH_DIR/htpasswd"

PUSH_USER="${REGISTRY_PUSH_USER:-ci-pusher}"
ADMIN_USER="${REGISTRY_ADMIN_USER:-lab-admin}"
# The user names are also written in registry-admission/zot/config.json (access rules).
[ "$PUSH_USER" = "ci-pusher" ] || warn "REGISTRY_PUSH_USER=$PUSH_USER but zot/config.json grants push to 'ci-pusher'"
[ "$ADMIN_USER" = "lab-admin" ] || warn "REGISTRY_ADMIN_USER=$ADMIN_USER but zot/config.json grants admin to 'lab-admin'"

if [ -f "$HTPASSWD" ] && [ "${REGEN_HTPASSWD:-0}" != 1 ]; then
  log "registry htpasswd exists (REGEN_HTPASSWD=1 to rebuild)"
  exit 0
fi

[ -n "${REGISTRY_PUSH_PASSWORD:-}" ] && [ -n "${REGISTRY_ADMIN_PASSWORD:-}" ] ||
  die "set REGISTRY_PUSH_PASSWORD and REGISTRY_ADMIN_PASSWORD in infra/.env" 2

hash_user() {  # the password goes in on stdin (-i), so it never shows up in a process list
  printf '%s' "$2" | docker run --rm -i "${HTPASSWD_IMAGE:-httpd:2.4.62-alpine}" htpasswd -niB "$1" | grep -v '^$'
}
{
  hash_user "$PUSH_USER" "$REGISTRY_PUSH_PASSWORD"
  hash_user "$ADMIN_USER" "$REGISTRY_ADMIN_PASSWORD"
} >"$HTPASSWD.tmp"
mv "$HTPASSWD.tmp" "$HTPASSWD"
chmod 644 "$HTPASSWD"  # read by the Zot container user; contains only bcrypt hashes
ok "registry htpasswd written for $PUSH_USER and $ADMIN_USER"
