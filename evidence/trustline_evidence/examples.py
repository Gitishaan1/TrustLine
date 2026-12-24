"""Write the sample files that other workstreams can integrate against (guide 5.9 "mock first").

All IDs, digests and times are fixed so the files do not change on every run.
Everything is fake and lab-only.
"""

from __future__ import annotations

import json
import os

from . import events, payloads, predicates
from .provenance import build_provenance
from .refs import parse_image_ref
from .sbom import sbom_stats
from .scan_summary import enrich_scan_summary, mock_scan_summary
from .vex import build_openvex

DIGEST = "sha256:" + "4f2a9c1e7b3d5a60" * 4
IMAGE = parse_image_ref(f"registry:5000/vulnmart/api:9c1e7b3d5a604f2a9c1e7b3d5a604f2a9c1e7b3d@{DIGEST}")
TIME = "2026-12-25T10:30:00Z"
COMMIT = "9c1e7b3d5a604f2a9c1e7b3d5a604f2a9c1e7b3d"
BUILDER = "https://trustline.lab/builders/ws3-secure-pipeline/v1"
SIGNER = "trustline-lab-key:evidence/keys/cosign.pub"


def _uuid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:" + _uuid(1),
    "version": 1,
    "metadata": {
        "timestamp": TIME,
        "tools": {"components": [{"type": "application", "name": "syft", "version": "1.x"}]},
        "component": {"type": "container", "name": IMAGE.canonical, "version": DIGEST},
    },
    "components": [
        {"type": "library", "name": "fastapi", "version": "0.95.0", "purl": "pkg:pypi/fastapi@0.95.0"},
        {"type": "library", "name": "requests", "version": "2.25.0", "purl": "pkg:pypi/requests@2.25.0"},
        {"type": "library", "name": "pyyaml", "version": "5.3", "purl": "pkg:pypi/pyyaml@5.3"},
        {"type": "operating-system", "name": "debian", "version": "12"},
    ],
}


def build_all() -> dict:
    """Return {relative_path: document}."""
    provenance = build_provenance(
        builder_id=BUILDER, source_repo="trustline-group05/trustline", commit=COMMIT,
        git_ref="refs/heads/main", workflow_path=".github/workflows/secure-pipeline.yml",
        run_id="1234567890", run_attempt="1", started_on="2026-12-25T10:21:00Z", finished_on="2026-12-25T10:29:30Z",
    )
    vex_doc = build_openvex(IMAGE, [{
        "vulnerability": "CVE-2020-14343",
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "VulnMart only calls yaml.safe_load; the unsafe full_load path is never used.",
    }], doc_id="https://trustline.lab/vex/" + _uuid(2), timestamp=TIME)
    raw_scan = mock_scan_summary("1234567890", {"critical": 1, "high": 3, "medium": 5, "low": 2}, ["CVE-2020-14343"])
    raw_scan["generated_at"] = TIME
    raw_scan["gate_result"] = "pass"  # WS3's gate also honours VEX
    scan = enrich_scan_summary(raw_scan, IMAGE, vex_doc)

    # What cosign v2.4 builds and signs around the provenance predicate (for teaching).
    # cosign still writes in-toto Statement v0.1 (seen live on 2026-12-24); the
    # subject name is the address cosign was given (localhost:5050/... on a laptop),
    # verification matches on the digest.
    statement = {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{"name": f"{IMAGE.registry}/{IMAGE.repository}", "digest": {"sha256": IMAGE.digest_hex}}],
        "predicateType": predicates.SLSA_PROVENANCE_V1,
        "predicate": provenance,
    }

    def ev(n, event_type, payload, producer="ws4-evidence"):
        return events.new_event(event_type, producer, "artifact", DIGEST, payload, event_id=_uuid(n), timestamp=TIME)

    stats = sbom_stats(SBOM)
    out = {
        "sbom.cdx.json": SBOM,
        "provenance.slsa-v1.json": provenance,
        "in-toto-statement.provenance.json": statement,
        "scan-summary.input-from-ws3.json": raw_scan,
        "scan-summary.attested.json": scan,
        "openvex.json": vex_doc,
        "vex-statements.input.json": {"statements": [{
            "vulnerability": "CVE-2020-14343", "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "impact_statement": "VulnMart only calls yaml.safe_load; the unsafe full_load path is never used.",
        }]},
        "events/sbom_published.json": ev(10, "sbom_published", payloads.sbom_published(IMAGE, stats, "evidence/out/<digest>/sbom.cdx.json")),
        "events/attestation_published.json": ev(11, "attestation_published", payloads.attestation_published(
            IMAGE, predicates.SLSA_PROVENANCE_V1, "evidence/out/<digest>/provenance.json", SIGNER)),
        "events/artifact_signed.json": ev(12, "artifact_signed", payloads.artifact_signed(
            IMAGE, SIGNER, "sha256:" + "0" * 64, None)),
        "events/policy_decision.allow.json": ev(13, "policy_decision", payloads.policy_decision(
            decision="allow", reason="all TrustLine admission rules passed", policy="trustline-verify-evidence",
            image=IMAGE.canonical, digest=DIGEST, resource={"kind": "Pod", "namespace": "vulnmart", "name": "vulnmart-api-7d9f"},
            source="kyverno-policyreport"), producer="ws4-admission"),
        "events/policy_decision.deny.json": events.new_event("policy_decision", "ws4-admission", "artifact", DIGEST,
            payloads.policy_decision(decision="deny", policy="trustline-verify-evidence", rule="verify-signature",
                reason="image signature verification failed: no matching signatures",
                image=IMAGE.canonical, digest=DIGEST, resource={"kind": "Deployment", "namespace": "vulnmart", "name": "vulnmart-api"}),
            event_id=_uuid(14), timestamp=TIME),
        "events/policy_decision.blocklist.json": events.new_event("policy_decision", "ws4-admission", "artifact", DIGEST,
            payloads.policy_decision(decision="deny", action="blocklist-add", reason="kill switch: compromised package pkg:pypi/requests@2.25.0",
                digest=DIGEST, source="blocklist"), event_id=_uuid(15), timestamp=TIME),
        "events/finding.registry-tag-overwrite.json": events.new_event("finding", "ws4-registry-guard", "artifact", DIGEST,
            events.new_finding(source="registry-guard", type="policy-violation", severity="high",
                title="Attempt to overwrite an immutable image tag",
                description="A push tried to point vulnmart/api:9c1e7b3 at a different image. TrustLine tags are immutable, so the push was refused.",
                artifact=DIGEST, evidence_ref="registry-guard log", finding_id=_uuid(16), detected_at=TIME),
            event_id=_uuid(17), timestamp=TIME),
        "events/finding.r3-builder-disagreement.json": events.new_event("finding", "ws4-r3", "build", "1234567890",
            events.new_finding(source="r3-consensus", type="policy-violation", severity="critical",
                title="Independent builders produced different images",
                description="builder-a and builder-b built the same commit but got different digests; one builder may be compromised.",
                artifact=DIGEST, commit=COMMIT, evidence_ref="research/r3-reproducible-builds/results/", finding_id=_uuid(18), detected_at=TIME),
            event_id=_uuid(19), timestamp=TIME),
    }
    for name, doc in out.items():
        if name.startswith("events/"):
            problems = events.validate_event(doc)
            if problems:
                raise AssertionError(f"{name}: {problems}")
    return out


def write_examples(out_dir: str) -> list:
    written = []
    for rel, doc in build_all().items():
        path = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, sort_keys=True)
            fh.write("\n")
        written.append(path)
    return written
