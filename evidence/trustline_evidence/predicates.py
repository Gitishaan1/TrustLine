"""Attestation predicate types used by TrustLine.

A "predicate type" is a URI that says what kind of statement an attestation
is (an SBOM, a provenance record, a scan summary...). The signing script
(cosign --type) and the admission policy (Kyverno attestations[].type) must
use exactly the same strings, otherwise the policy never finds the
attestation. Keep them here and nowhere else; a test checks that the shell
script and the policy templates use these values.
"""

SBOM_CYCLONEDX = "https://cyclonedx.org/bom"
SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
SCAN_SUMMARY_V1 = "https://trustline.lab/attestations/scan/v1"  # fixed by guide 5.4
OPENVEX = "https://openvex.dev/ns"
BUILDER_CONSENSUS_V1 = "https://trustline.lab/attestations/consensus/v1"  # R3 (Tier 2)

ALL = {
    "sbom": SBOM_CYCLONEDX,
    "provenance": SLSA_PROVENANCE_V1,
    "scan": SCAN_SUMMARY_V1,
    "vex": OPENVEX,
    "consensus": BUILDER_CONSENSUS_V1,
}
