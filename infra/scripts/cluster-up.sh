#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# infra/scripts/cluster-up.sh  (WS4) - the lab Kubernetes cluster with admission control.
#
# Usage:  infra/scripts/cluster-up.sh        (also: make cluster-up)
#
# Steps (each one is skipped if already done, so it is safe to run again):
#   1. networks trustline-lab / trustline-attack
#   2. kind cluster "trustline" on trustline-lab  (CLUSTER_DRIVER=k3s: use the VM's k3s)
#   3. tell containerd that registry:5000 is plain HTTP
#   4. install Kyverno (pinned KYVERNO_VERSION) and allow it to read the HTTP registry
#   5. trustline-system namespace, blocklist ConfigMap, policies  (apply-policies.sh)
#   6. read-only kubeconfig for the decision-reporter container
# -----------------------------------------------------------------------------
set -euo pipefail
. "$(dirname "$0")/lib.sh"
load_env
need kubectl python3
KYVERNO_VERSION="${KYVERNO_VERSION:-v1.13.2}"

# ---------------------------------------------------------------- 1 + 2
if [ "$CLUSTER_DRIVER" = "kind" ]; then
  need docker kind
  bash "$TL_ROOT/infra/scripts/create-networks.sh"
  if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
    log "kind cluster $CLUSTER_NAME exists"
  else
    log "creating kind cluster $CLUSTER_NAME (1-2 minutes)"
    KIND_EXPERIMENTAL_DOCKER_NETWORK="$LAB_NETWORK" kind create cluster --name "$CLUSTER_NAME" \
      --config "$TL_ROOT/infra/kind/kind-config.yaml" --image "${KIND_NODE_IMAGE:-kindest/node:v1.31.2}" --wait 120s
  fi

  # ---------------------------------------------------------------- 3
  for node in $(kind get nodes --name "$CLUSTER_NAME"); do
    docker exec "$node" mkdir -p "/etc/containerd/certs.d/$REGISTRY_URL"
    printf 'server = "http://%s"\n\n[host."http://%s"]\n  capabilities = ["pull", "resolve"]\n' "$REGISTRY_URL" "$REGISTRY_URL" |
      docker exec -i "$node" sh -c "cat > /etc/containerd/certs.d/$REGISTRY_URL/hosts.toml"
  done
  ok "containerd on the nodes pulls $REGISTRY_URL over HTTP"
elif [ "$CLUSTER_DRIVER" = "k3s" ]; then
  kc get nodes >/dev/null 2>&1 || die "k3s is not reachable. On the shared VM run infra/shared-vm/provision.sh first." 3
else
  die "CLUSTER_DRIVER must be kind or k3s" 2
fi
kc get nodes >/dev/null || die "cluster API not reachable" 3

# ---------------------------------------------------------------- 4
if kc -n kyverno get deployment kyverno-admission-controller >/dev/null 2>&1; then
  log "Kyverno already installed"
else
  log "installing Kyverno $KYVERNO_VERSION"
  kc create -f "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_VERSION/install.yaml" >/dev/null
fi
# Kyverno fetches signatures from the registry itself; the lab registry is plain HTTP.
# Kyverno's install.yaml already sets --allowInsecureRegistry=false, so replace
# that argument (or add it if a future release drops it).
ARGS="$(kc -n kyverno get deployment kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].args}')"
PATCH="$(python3 -c '
import json, sys
args = json.loads(sys.argv[1] or "[]")
want = "--allowInsecureRegistry=true"
idx = [i for i, a in enumerate(args) if a.startswith("--allowInsecureRegistry")]
if idx and args[idx[0]] == want:
    print("")
elif idx:
    print(json.dumps([{"op": "replace", "path": "/spec/template/spec/containers/0/args/%d" % idx[0], "value": want}]))
else:
    print(json.dumps([{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": want}]))
' "$ARGS")"
if [ -n "$PATCH" ]; then
  log "Kyverno: allowing the plain-HTTP lab registry (--allowInsecureRegistry=true)"
  kc -n kyverno patch deployment kyverno-admission-controller --type json -p "$PATCH" >/dev/null
fi
log "waiting for Kyverno to be ready"
for d in kyverno-admission-controller kyverno-background-controller kyverno-reports-controller; do
  kc -n kyverno rollout status "deployment/$d" --timeout=240s >/dev/null 2>&1 || warn "$d not ready yet"
done

# ---------------------------------------------------------------- 5
bash "$TL_ROOT/infra/scripts/apply-policies.sh"

# ---------------------------------------------------------------- 6
TOKEN_B64=""
for _ in $(seq 1 30); do
  TOKEN_B64="$(kc -n trustline-system get secret decision-reporter-token -o jsonpath='{.data.token}' 2>/dev/null || true)"
  [ -n "$TOKEN_B64" ] && break
  sleep 1
done
[ -n "$TOKEN_B64" ] || die "decision-reporter token was not created" 4
CA_B64="$(kc -n trustline-system get secret decision-reporter-token -o jsonpath='{.data.ca\.crt}')"
if [ "$CLUSTER_DRIVER" = "kind" ]; then
  SERVER="https://${CLUSTER_NAME}-control-plane:6443"  # reachable from containers on trustline-lab
else
  SERVER="${K3S_API_SERVER:-https://host.docker.internal:6443}"
fi
mkdir -p "$TL_ROOT/infra/.secrets/reporter"
python3 - "$SERVER" "$CA_B64" "$TOKEN_B64" "$TL_ROOT/infra/.secrets/reporter/kubeconfig" <<'PY'
import base64, os, sys
server, ca, token_b64, path = sys.argv[1:5]
token = base64.b64decode(token_b64).decode()
text = f"""apiVersion: v1
kind: Config
clusters:
- name: trustline
  cluster: {{server: "{server}", certificate-authority-data: "{ca}"}}
users:
- name: decision-reporter
  user: {{token: "{token}"}}
contexts:
- name: decision-reporter
  context: {{cluster: trustline, user: decision-reporter}}
current-context: decision-reporter
"""
with open(path + ".tmp", "w") as f:
    f.write(text)
os.chmod(path + ".tmp", 0o644)  # read by the reporter container user; the token is read-only
os.replace(path + ".tmp", path)
PY
ok "decision-reporter kubeconfig: infra/.secrets/reporter/kubeconfig (read-only service account)"
ok "cluster $CLUSTER_NAME is up with TrustLine admission control"
