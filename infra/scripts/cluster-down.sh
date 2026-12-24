#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/cluster-down.sh  (WS4) - delete the kind lab cluster.
# On the shared VM (CLUSTER_DRIVER=k3s) the cluster is left running on purpose;
# use 'sudo /usr/local/bin/k3s-uninstall.sh' there if you really want it gone.
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env

if [ "$CLUSTER_DRIVER" = "kind" ]; then
  need kind
  if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
    kind delete cluster --name "$CLUSTER_NAME"
    ok "deleted kind cluster $CLUSTER_NAME"
  else
    log "kind cluster $CLUSTER_NAME does not exist"
  fi
  rm -f "$TL_ROOT/infra/.secrets/reporter/kubeconfig"
else
  log "CLUSTER_DRIVER=$CLUSTER_DRIVER: not deleting the shared k3s cluster"
fi
