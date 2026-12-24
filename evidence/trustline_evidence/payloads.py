"""Payloads of the events WS4 sends (the part inside the envelope).

The guide (5.6) names the WS4 event types and says what they carry, but not
the exact field names. They are fixed here, in one place, and documented in
docs/ws4/INTERFACE.md so WS5 can store and display them.

    sbom_published         SBOM created for an image digest, with component count
    attestation_published  an attestation was attached (type, digest)
    artifact_signed        image signed, with signer identity
    policy_decision        admission allowed or denied a workload, with the reason
"""

from __future__ import annotations

from typing import Optional

from .refs import ImageRef

DECISIONS = ("allow", "deny")
ACTIONS = ("admission", "blocklist-add", "blocklist-remove")


def sbom_published(image: ImageRef, stats: dict, sbom_ref: Optional[str] = None) -> dict:
    return {
        "image": image.canonical,
        "digest": image.digest,
        "format": stats.get("format", "CycloneDX"),
        "spec_version": stats.get("spec_version"),
        "component_count": stats.get("component_count", 0),
        "components_with_purl": stats.get("components_with_purl"),
        "generator": "syft",
        "sbom_ref": sbom_ref,
    }


def attestation_published(image: ImageRef, predicate_type: str, predicate_ref: Optional[str] = None,
                          signer_identity: Optional[str] = None) -> dict:
    return {
        "image": image.canonical,
        "digest": image.digest,
        "attestation_type": predicate_type,
        "format": "in-toto/cosign",
        "signer_identity": signer_identity,
        "predicate_ref": predicate_ref,
    }


def artifact_signed(image: ImageRef, signer_identity: str, key_fingerprint: Optional[str],
                    transparency_log: Optional[str]) -> dict:
    return {
        "image": image.canonical,
        "digest": image.digest,
        "signer_identity": signer_identity,
        "key_fingerprint": key_fingerprint,
        "signature_format": "cosign",
        "transparency_log": transparency_log,  # null = key-based signing without Rekor (see docs/ws4/SIGNING_MODES.md)
    }


def policy_decision(
    *,
    decision: str,
    reason: str,
    action: str = "admission",
    policy: Optional[str] = None,
    rule: Optional[str] = None,
    image: Optional[str] = None,
    digest: Optional[str] = None,
    resource: Optional[dict] = None,
    enforcement: str = "enforce",
    source: str = "kyverno",
) -> dict:
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {DECISIONS}")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")
    return {
        "decision": decision,
        "action": action,
        "policy": policy,
        "rule": rule,
        "reason": reason,
        "image": image,
        "digest": digest,
        "resource": resource,  # {"kind": "Pod", "namespace": "vulnmart", "name": "api-..."} or null
        "enforcement": enforcement,  # enforce (blocked) | audit (reported only)
        "source": source,  # kyverno | kyverno-policyreport | blocklist
    }
