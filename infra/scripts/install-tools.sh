#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/install-tools.sh  (WS4) - "make tools"
#
# Downloads the pinned lab CLIs (kind, cosign, syft, kyverno) into infra/.bin,
# checking every file against the checksum the project publishes. Nothing is
# installed system-wide; the Makefile and lib.sh add infra/.bin to the END of
# PATH, so a tool installed another way is used first.
# Works on macOS and Linux, amd64 and arm64. Already-present tools are skipped
# (use --force to download again). Same versions as infra/shared-vm/provision.sh.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"

KIND_VERSION="v0.25.0"
COSIGN_VERSION="v2.4.1"
SYFT_VERSION="1.16.0"
KYVERNO_CLI_VERSION="v1.13.2"

FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

need curl tar
case "$(uname -s)" in Darwin) OS=darwin ;; Linux) OS=linux ;; *) die "unsupported OS $(uname -s)" 2 ;; esac
case "$(uname -m)" in arm64 | aarch64) ARCH=arm64 ;; x86_64 | amd64) ARCH=amd64 ;; *) die "unsupported CPU $(uname -m)" 2 ;; esac
[ "$ARCH" = amd64 ] && KY_ARCH=x86_64 || KY_ARCH=arm64

BIN="$TL_ROOT/infra/.bin"
mkdir -p "$BIN"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }

# fetch <url> <expected sha256> <output file>
fetch() {
  local url="$1" want="$2" out="$3" got
  [ -n "$want" ] || die "no published checksum found for $url" 3
  curl -fsSL --retry 3 -o "$out" "$url" || die "download failed: $url" 3
  got="$(sha256 "$out")"
  [ "$got" = "$want" ] || die "checksum mismatch for $url (got $got, want $want)" 3
}
# checksum_from <checksums-file url> <asset name>
checksum_from() { curl -fsSL --retry 3 "$1" | awk -v f="$2" '$2 == f || $2 == "*"f {print $1}' | head -1; }

skip() { [ "$FORCE" = 0 ] && [ -x "$BIN/$1" ]; }

if skip kind; then log "kind already in infra/.bin"; else
  log "kind $KIND_VERSION ($OS/$ARCH)"
  fetch "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-$OS-$ARCH" \
    "$(curl -fsSL "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-$OS-$ARCH.sha256sum" | awk '{print $1}')" "$TMP/kind"
  install -m 0755 "$TMP/kind" "$BIN/kind"
fi

if skip cosign; then log "cosign already in infra/.bin"; else
  log "cosign $COSIGN_VERSION"
  fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-$OS-$ARCH" \
    "$(checksum_from "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign_checksums.txt" "cosign-$OS-$ARCH")" \
    "$TMP/cosign"
  install -m 0755 "$TMP/cosign" "$BIN/cosign"
fi

# tarball <name> <tar url> <checksums url> <asset name>
tarball() {
  fetch "$2" "$(checksum_from "$3" "$4")" "$TMP/$4"
  tar -xzf "$TMP/$4" -C "$TMP" "$1"
  install -m 0755 "$TMP/$1" "$BIN/$1"
}

if skip syft; then log "syft already in infra/.bin"; else
  log "syft $SYFT_VERSION"
  tarball syft \
    "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_${OS}_$ARCH.tar.gz" \
    "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_checksums.txt" \
    "syft_${SYFT_VERSION}_${OS}_$ARCH.tar.gz"
fi

if skip kyverno; then log "kyverno already in infra/.bin"; else
  log "kyverno CLI $KYVERNO_CLI_VERSION"
  tarball kyverno \
    "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_CLI_VERSION/kyverno-cli_${KYVERNO_CLI_VERSION}_${OS}_${KY_ARCH}.tar.gz" \
    "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_CLI_VERSION/checksums.txt" \
    "kyverno-cli_${KYVERNO_CLI_VERSION}_${OS}_${KY_ARCH}.tar.gz"
fi

ok "tools in infra/.bin: $(ls "$BIN" | tr '\n' ' ')"
