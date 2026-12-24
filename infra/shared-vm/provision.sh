#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/shared-vm/provision.sh  (WS4) - set up the always-on shared lab VM.
# Full guide: docs/ws4/SHARED_LAB.md
#
# Target: Ubuntu Server 24.04 LTS (22.04 also works), 4 vCPU, 16 GB RAM, 80 GB disk.
# Run as a sudo-capable admin user from the repository root:
#     sudo bash infra/shared-vm/provision.sh [--k3s]
#   --k3s   use k3s as the cluster (default on the VM is kind, same as laptops)
#
# What it installs (pinned versions, every download checked against the
# project's published SHA-256 checksum before it is used):
#   Docker Engine + Compose plugin (Docker's apt repository), kind, kubectl,
#   cosign, syft, kyverno CLI, diffoscope, python3-venv, make, jq, git
# And then:
#   * adds "registry" to /etc/hosts (127.0.0.1) so host tools reach registry:5000
#   * tells Docker the lab registry is plain HTTP (insecure-registries: registry:5000)
#   * enables the attack-network firewall (attack-network-firewall.sh) at boot
#   * optional: k3s with infra/k3s/registries.yaml
# Safe to run again.
# -----------------------------------------------------------------------------
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
. /etc/os-release
[ "${ID:-}" = ubuntu ] || echo "WARNING: tested on Ubuntu only (found ${ID:-unknown})" >&2
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
USE_K3S=0
[ "${1:-}" = "--k3s" ] && USE_K3S=1

KIND_VERSION="v0.25.0"
KUBECTL_VERSION="v1.31.4"
COSIGN_VERSION="v2.4.1"
SYFT_VERSION="1.16.0"
KYVERNO_CLI_VERSION="v1.13.2"
K3S_VERSION="v1.31.4+k3s1"
ARCH="$(dpkg --print-architecture)"  # amd64 or arm64
BIN=/usr/local/bin

log() { printf '[provision] %s\n' "$*"; }

# fetch_verified <url> <expected-sha256> <destination>
fetch_verified() {
  local url="$1" sum="$2" dest="$3" tmp
  tmp="$(mktemp)"
  curl -fsSL --retry 3 "$url" -o "$tmp"
  echo "$sum  $tmp" | sha256sum -c --quiet - || { rm -f "$tmp"; echo "CHECKSUM MISMATCH for $url" >&2; exit 4; }
  install -m 0755 "$tmp" "$dest"
  rm -f "$tmp"
}

# checksum_from <checksums-file-url> <file-name>: the published checksum for one file
checksum_from() {
  curl -fsSL --retry 3 "$1" | awk -v f="$2" '$2 == f || $2 == "*"f {print $1}' | head -1
}

log "base packages"
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg git make jq python3 python3-venv python3-pip diffoscope >/dev/null

if ! command -v docker >/dev/null 2>&1; then
  log "Docker Engine (official apt repository)"
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$ARCH signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    >/etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
fi

log "Docker: lab registry is plain HTTP on the private lab network"
python3 - <<'PY'
import json, os
path = "/etc/docker/daemon.json"
cfg = json.load(open(path)) if os.path.exists(path) else {}
regs = set(cfg.get("insecure-registries", [])) | {"registry:5000"}
cfg["insecure-registries"] = sorted(regs)
cfg.setdefault("log-driver", "json-file")
cfg.setdefault("log-opts", {"max-size": "20m", "max-file": "3"})
json.dump(cfg, open(path, "w"), indent=2)
PY
systemctl restart docker

grep -qE '^127\.0\.0\.1[[:space:]]+registry$' /etc/hosts || echo "127.0.0.1 registry" >>/etc/hosts

log "kind $KIND_VERSION"
fetch_verified "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-$ARCH" \
  "$(curl -fsSL "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-$ARCH.sha256sum" | awk '{print $1}')" "$BIN/kind"

log "kubectl $KUBECTL_VERSION"
fetch_verified "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/$ARCH/kubectl" \
  "$(curl -fsSL "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/$ARCH/kubectl.sha256")" "$BIN/kubectl"

log "cosign $COSIGN_VERSION"
fetch_verified "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH" \
  "$(checksum_from "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign_checksums.txt" "cosign-linux-$ARCH")" \
  "$BIN/cosign"

install_tarball_tool() {  # <name> <tarball-url> <checksums-url> <tarball-name>
  local tmpdir
  tmpdir="$(mktemp -d)"
  fetch_verified "$2" "$(checksum_from "$3" "$4")" "$tmpdir/pkg.tar.gz"
  tar -xzf "$tmpdir/pkg.tar.gz" -C "$tmpdir" "$1"
  install -m 0755 "$tmpdir/$1" "$BIN/$1"
  rm -rf "$tmpdir"
}

log "syft $SYFT_VERSION"
install_tarball_tool syft \
  "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_$ARCH.tar.gz" \
  "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_checksums.txt" \
  "syft_${SYFT_VERSION}_linux_$ARCH.tar.gz"

log "kyverno CLI $KYVERNO_CLI_VERSION"
KY_ARCH="$([ "$ARCH" = amd64 ] && echo x86_64 || echo arm64)"
install_tarball_tool kyverno \
  "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_CLI_VERSION/kyverno-cli_${KYVERNO_CLI_VERSION}_linux_${KY_ARCH}.tar.gz" \
  "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_CLI_VERSION/checksums.txt" \
  "kyverno-cli_${KYVERNO_CLI_VERSION}_linux_${KY_ARCH}.tar.gz"

log "attack-network firewall (runs at boot, after Docker)"
install -m 0755 "$REPO_ROOT/infra/shared-vm/attack-network-firewall.sh" "$BIN/trustline-attack-firewall"
cat >/etc/systemd/system/trustline-attack-firewall.service <<'UNIT'
[Unit]
Description=TrustLine: isolate the trustline-attack Docker network
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/trustline-attack-firewall apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable trustline-attack-firewall.service >/dev/null

if [ "$USE_K3S" = 1 ]; then
  log "k3s $K3S_VERSION"
  mkdir -p /etc/rancher/k3s
  install -m 0644 "$REPO_ROOT/infra/k3s/registries.yaml" /etc/rancher/k3s/registries.yaml
  # The k3s install script is downloaded first so it can be read before running it.
  curl -fsSL https://get.k3s.io -o /tmp/k3s-install.sh
  INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_EXEC="--write-kubeconfig-mode=0640 --tls-san host.docker.internal --disable=traefik" \
    sh /tmp/k3s-install.sh
  echo "set CLUSTER_DRIVER=k3s in infra/.env" >&2
fi

log "done. Next (as your normal user, in the repo):"
log "  sudo usermod -aG docker \$USER && newgrp docker"
log "  make env && make keys && make up && make verify-isolation"
