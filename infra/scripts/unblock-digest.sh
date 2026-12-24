#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/unblock-digest.sh  (WS4) - response hook "Unblock an image" (guide 5.8)
#
# Usage:  infra/scripts/unblock-digest.sh <digest | image@digest> [--reason "text"]
#
# Removes the digest from ConfigMap trustline-system/trustline-blocklist.
# It reuses block-digest.sh (one copy of the logic) in "remove" mode.
# -----------------------------------------------------------------------------
exec bash "$(dirname "$0")/block-digest.sh" --unblock-mode "$@"
