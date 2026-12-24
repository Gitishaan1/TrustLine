"""The scan summary attestation (predicate type https://trustline.lab/attestations/scan/v1).

WS3's pipeline gives us a small JSON file that summarises its scanners:
tool names, counts per severity, pipeline run ID and gate result (guide 5.4).
Before attaching it, this module:
  1. checks that the file has the required fields,
  2. adds the canonical image reference,
  3. adds a "vex" block that says how many critical findings are justified by
     an OpenVEX statement and how many are not ("unjustified_critical").

The admission policy then only needs one simple check:
  vex.unjustified_critical == 0
Full field list: evidence/schemas/scan-summary-v1.schema.json
"""

from __future__ import annotations

from typing import Optional

from .events import SEVERITIES, utc_now
from .refs import ImageRef
from .vex import CLEARING_STATUSES, status_for

GATE_RESULTS = ("pass", "fail")


def validate_scan_summary(doc) -> list[str]:
    if not isinstance(doc, dict):
        return ["scan summary must be a JSON object"]
    errors = []
    tools = doc.get("tools")
    if not isinstance(tools, list) or not tools or not all(isinstance(t, str) and t for t in tools):
        errors.append("tools must be a non-empty list of tool names, e.g. ['trivy', 'grype']")
    counts = doc.get("counts")
    if not isinstance(counts, dict):
        errors.append(f"counts must be an object with the keys {list(SEVERITIES)}")
    else:
        for sev in SEVERITIES:
            value = counts.get(sev)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                errors.append(f"counts.{sev} must be a whole number >= 0")
        extra = set(counts) - set(SEVERITIES)
        if extra:
            errors.append(f"counts has unknown severities {sorted(extra)}; only {list(SEVERITIES)} are allowed")
    if not isinstance(doc.get("pipeline_run_id"), str) or not doc.get("pipeline_run_id"):
        errors.append("pipeline_run_id must be a non-empty string")
    if doc.get("gate_result") not in GATE_RESULTS:
        errors.append("gate_result must be 'pass' or 'fail'")
    cves = doc.get("critical_cves", [])
    if not isinstance(cves, list) or not all(isinstance(c, str) for c in cves):
        errors.append("critical_cves must be a list of CVE IDs (strings)")
    return errors


def enrich_scan_summary(doc: dict, image: ImageRef, vex_doc: Optional[dict] = None) -> dict:
    """Return a copy with image, schema_version and the vex block filled in."""
    problems = validate_scan_summary(doc)
    if problems:
        raise ValueError("invalid scan summary: " + "; ".join(problems))
    out = dict(doc)
    out["schema_version"] = "1.0"
    out["image"] = image.canonical
    out.setdefault("generated_at", utc_now())
    critical_cves = sorted(set(out.get("critical_cves") or []))
    out["critical_cves"] = critical_cves

    justified = [c for c in critical_cves if status_for(vex_doc, c, image.digest_hex) in CLEARING_STATUSES]
    critical = out["counts"]["critical"]
    out["vex"] = {
        "applied": vex_doc is not None,
        "document_id": (vex_doc or {}).get("@id"),
        "justified_critical": len(justified),
        "justified_cves": justified,
        # Criticals without a CVE ID can never be justified, so they always count here.
        "unjustified_critical": max(critical - len(justified), 0),
    }
    return out


def mock_scan_summary(run_id: str = "local-mock-run", counts: Optional[dict] = None, critical_cves=None) -> dict:
    """A realistic stand-in for WS3's file, for local tests and demos."""
    base = {sev: 0 for sev in SEVERITIES}
    base.update(counts or {})
    return {
        "schema_version": "1.0",
        "tools": ["trivy", "grype", "osv-scanner"],
        "counts": base,
        "critical_cves": list(critical_cves or []),
        "pipeline_run_id": run_id,
        "gate_result": "pass" if base["critical"] == 0 else "fail",
        "generated_at": utc_now(),
    }
