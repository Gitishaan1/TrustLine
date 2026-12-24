#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/shared-vm/attack-network-firewall.sh  (WS4) - extra wall around trustline-attack.
#
# Usage (Linux shared VM, as root):  attack-network-firewall.sh apply|remove|show
#
# Layer 1 (everywhere, also laptops): Docker creates trustline-attack with
#   --internal, which gives it no route out, and keeps it separate from
#   other Docker networks.
# Layer 2 (this script, shared VM only): iptables rules in Docker's DOCKER-USER
#   chain (FORWARD traffic) and in INPUT, so even if someone recreates the
#   network without --internal, or publishes a port by mistake:
#     * traffic FROM the attack subnet may only go TO the attack subnet
#     * the attack subnet cannot talk to the VM itself (no SSH, no Docker API, ...)
#     * every drop is logged with prefix "TL-ATTACK-DROP "
# Containers that are attached to BOTH networks (e.g. a VulnMart target for
# WS6) are still reachable from the attack side through their attack-network
# address, which is inside the attack subnet.
# -----------------------------------------------------------------------------
set -euo pipefail
ATTACK_SUBNET="${ATTACK_SUBNET:-172.29.0.0/24}"
CHAIN="TRUSTLINE-ATTACK"

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
command -v iptables >/dev/null || { echo "iptables not found" >&2; exit 3; }

# The subnet Docker really gave the network (it may differ if the default was taken).
REAL="$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' trustline-attack 2>/dev/null || true)"
[ -n "$REAL" ] && ATTACK_SUBNET="$REAL"

remove() {
  iptables -D DOCKER-USER -s "$ATTACK_SUBNET" -j "$CHAIN" 2>/dev/null || true
  iptables -D INPUT -s "$ATTACK_SUBNET" -j "$CHAIN-IN" 2>/dev/null || true
  for c in "$CHAIN" "$CHAIN-IN"; do
    iptables -F "$c" 2>/dev/null || true
    iptables -X "$c" 2>/dev/null || true
  done
}

apply() {
  remove
  # Traffic that passes THROUGH the VM (container -> elsewhere): only attack -> attack is allowed.
  iptables -N "$CHAIN"
  iptables -A "$CHAIN" -s "$ATTACK_SUBNET" -d "$ATTACK_SUBNET" -j RETURN
  iptables -A "$CHAIN" -m limit --limit 10/min -j LOG --log-prefix "TL-ATTACK-DROP "
  iptables -A "$CHAIN" -j DROP
  iptables -N DOCKER-USER 2>/dev/null || true  # exists once Docker has started
  iptables -I DOCKER-USER 1 -s "$ATTACK_SUBNET" -j "$CHAIN"
  # Traffic TO the VM itself: always dropped. (The VM's bridge address is inside the
  # attack subnet, so it must not share the "attack -> attack is fine" rule above.)
  iptables -N "$CHAIN-IN"
  iptables -A "$CHAIN-IN" -m limit --limit 10/min -j LOG --log-prefix "TL-ATTACK-DROP-HOST "
  iptables -A "$CHAIN-IN" -j DROP
  iptables -I INPUT 1 -s "$ATTACK_SUBNET" -j "$CHAIN-IN"
  echo "[firewall] trustline-attack ($ATTACK_SUBNET) confined to itself; VM not reachable from it"
}

case "${1:-show}" in
  apply) apply ;;
  remove) remove; echo "[firewall] removed" ;;
  show) { iptables -S "$CHAIN" && iptables -S "$CHAIN-IN"; } 2>/dev/null || echo "[firewall] not active" ;;
  *) sed -n '3,5p' "$0" >&2; exit 2 ;;
esac
