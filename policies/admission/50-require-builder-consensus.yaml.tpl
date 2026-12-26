# -----------------------------------------------------------------------------
# 50-require-builder-consensus.yaml.tpl  (WS4, Tier 2 research R3)   ** TEMPLATE **
# Rendered only when both R3 builder public keys exist
# (evidence/keys/builder-a.pub and evidence/keys/builder-b.pub, made by gen-lab-keys.sh --builders).
#
# For HIGH-RISK workloads (namespace label trustline.lab/risk=high) one
# builder is not enough: two independent builders must have rebuilt the same
# commit, got the SAME digest, and each signed a consensus attestation with
# its own key. A single rogue or tampered builder (attack 13) can then not
# get its image admitted, because the honest builder will not sign.
# "count: 2" = both entries (both keys) must verify.
# -----------------------------------------------------------------------------
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: trustline-require-builder-consensus
  annotations:
    policies.kyverno.io/title: High-risk images need two matching builders
    policies.kyverno.io/category: TrustLine R3 reproducible builds
    policies.kyverno.io/severity: critical
spec:
  validationFailureAction: Enforce
  background: false
  failurePolicy: Fail
  webhookTimeoutSeconds: 30
  rules:
    - name: require-two-builder-consensus
      match:
        any:
          - resources:
              kinds: ["Pod"]
              namespaceSelector:
                matchLabels:
                  trustline.lab/risk: high
      verifyImages:
        - imageReferences: ["registry:5000/*"]
          mutateDigest: false
          verifyDigest: true
          required: false
          useCache: true
          attestations:
            - type: https://trustline.lab/attestations/consensus/v1
              attestors:
                __R3_CONSENSUS_ATTESTORS__
              conditions:
                - all:
                    - key: "{{ matched }}"
                      operator: Equals
                      value: true
                      message: "an independent rebuild did not reproduce this image digest"
