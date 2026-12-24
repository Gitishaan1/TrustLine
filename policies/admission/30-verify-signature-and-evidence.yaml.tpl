# -----------------------------------------------------------------------------
# 30-verify-signature-and-evidence.yaml.tpl  (WS4)   ** TEMPLATE **
# Rendered by infra/scripts/render_policies.py, which fills in:
#   __TRUSTLINE_ATTESTORS__   the lab public key (evidence/keys/cosign.pub) + Rekor settings
#   __APPROVED_BUILDER_ID__   the only builder whose provenance is accepted
#
# Admission rule, parts 2 to 5 (guide 5.4). For every image from registry:5000:
#   verify-signature     signed with the lab key
#   verify-provenance    SLSA provenance v1, signed with the lab key, from the approved builder
#   verify-sbom          a CycloneDX SBOM attestation, signed with the lab key
#   verify-scan-summary  a scan summary whose critical findings are all justified by VEX
#                        (vex.unjustified_critical == 0; computed by evidence/sign-and-attest.sh)
# Kyverno downloads the signatures/attestations from the registry and checks
# them with cosign's code. If anything is missing or wrong, the Pod is refused.
# -----------------------------------------------------------------------------
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: trustline-verify-evidence
  annotations:
    policies.kyverno.io/title: Images must carry valid TrustLine evidence
    policies.kyverno.io/category: TrustLine admission rule (guide 5.4)
    policies.kyverno.io/severity: critical
    policies.kyverno.io/description: >-
      Every image needs a lab-key signature, SLSA provenance from the approved builder,
      a CycloneDX SBOM and a scan summary with zero unjustified critical findings.
spec:
  validationFailureAction: Enforce
  background: false          # signatures are checked when a Pod is created
  failurePolicy: Fail        # if Kyverno cannot check, the Pod is refused (fail closed)
  webhookTimeoutSeconds: 30
  rules:
    - name: verify-signature
      match:
        any:
          - resources:
              kinds: ["Pod"]
      exclude:
        any:
          - resources:
              namespaces: ["kube-system", "kube-public", "kube-node-lease", "kyverno", "local-path-storage", "trustline-system", "trustline-runtime"]
      verifyImages:
        - imageReferences: ["registry:5000/*"]
          mutateDigest: false    # policy 20 already demands digests; never rewrite the user's spec
          verifyDigest: true
          required: true
          useCache: true
          attestors:
            __TRUSTLINE_ATTESTORS__

    - name: verify-provenance
      match:
        any:
          - resources:
              kinds: ["Pod"]
      exclude:
        any:
          - resources:
              namespaces: ["kube-system", "kube-public", "kube-node-lease", "kyverno", "local-path-storage", "trustline-system", "trustline-runtime"]
      verifyImages:
        - imageReferences: ["registry:5000/*"]
          mutateDigest: false
          verifyDigest: true
          required: false
          useCache: true
          attestations:
            - type: https://slsa.dev/provenance/v1
              attestors:
                __TRUSTLINE_ATTESTORS__
              conditions:
                - all:
                    - key: "{{ runDetails.builder.id }}"
                      operator: Equals
                      value: "__APPROVED_BUILDER_ID__"
                      message: "provenance was not produced by the approved builder (__APPROVED_BUILDER_ID__)"

    - name: verify-sbom
      match:
        any:
          - resources:
              kinds: ["Pod"]
      exclude:
        any:
          - resources:
              namespaces: ["kube-system", "kube-public", "kube-node-lease", "kyverno", "local-path-storage", "trustline-system", "trustline-runtime"]
      verifyImages:
        - imageReferences: ["registry:5000/*"]
          mutateDigest: false
          verifyDigest: true
          required: false
          useCache: true
          attestations:
            - type: https://cyclonedx.org/bom
              attestors:
                __TRUSTLINE_ATTESTORS__
              conditions:
                - all:
                    - key: "{{ bomFormat }}"
                      operator: Equals
                      value: CycloneDX
                      message: "the SBOM attestation is not a CycloneDX document"

    - name: verify-scan-summary
      match:
        any:
          - resources:
              kinds: ["Pod"]
      exclude:
        any:
          - resources:
              namespaces: ["kube-system", "kube-public", "kube-node-lease", "kyverno", "local-path-storage", "trustline-system", "trustline-runtime"]
      verifyImages:
        - imageReferences: ["registry:5000/*"]
          mutateDigest: false
          verifyDigest: true
          required: false
          useCache: true
          attestations:
            - type: https://trustline.lab/attestations/scan/v1
              attestors:
                __TRUSTLINE_ATTESTORS__
              conditions:
                - all:
                    - key: "{{ vex.unjustified_critical }}"
                      operator: Equals
                      value: 0
                      message: "the image has critical findings that are not justified by a VEX statement"
