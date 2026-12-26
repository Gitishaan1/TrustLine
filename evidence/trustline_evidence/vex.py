"""Build and read OpenVEX documents.

VEX = "Vulnerability Exploitability eXchange". A scanner may report a CVE in
a library that is inside the image but never used. A VEX statement records,
with a reason, whether that CVE really affects our product. The admission
policy lets an image with critical CVEs run only if every one of them is
justified by such a statement (guide 5.4).

Spec: https://github.com/openvex/spec (version 0.2.0)
"""

from __future__ import annotations

import uuid
from typing import Optional

from .events import utc_now
from .refs import ImageRef

CONTEXT = "https://openvex.dev/ns/v0.2.0"
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
# Statuses that mean "this CVE does not need to block the release".
CLEARING_STATUSES = ("not_affected", "fixed")


def validate_statement(stmt: dict) -> list[str]:
    errors = []
    name = stmt.get("vulnerability")
    if isinstance(name, dict):
        name = name.get("name")
    if not name:
        errors.append("statement needs 'vulnerability' (e.g. CVE-2021-23337)")
    status = stmt.get("status")
    if status not in STATUSES:
        errors.append(f"status must be one of {list(STATUSES)}")
    if status == "not_affected":
        if stmt.get("justification") not in JUSTIFICATIONS and not stmt.get("impact_statement"):
            errors.append(f"not_affected needs a justification from {list(JUSTIFICATIONS)} or an impact_statement")
    if status == "affected" and not stmt.get("action_statement"):
        errors.append("affected needs an action_statement (what users should do)")
    return errors


def build_openvex(
    image: ImageRef,
    statements: list,
    *,
    author: str = "TrustLine WS4 evidence step",
    doc_id: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> dict:
    """Turn simple statements into an OpenVEX document about this image."""
    timestamp = timestamp or utc_now()
    out = []
    for index, stmt in enumerate(statements):
        problems = validate_statement(stmt)
        if problems:
            raise ValueError(f"VEX statement {index}: " + "; ".join(problems))
        vuln = stmt["vulnerability"]
        entry = {
            "vulnerability": vuln if isinstance(vuln, dict) else {"name": vuln},
            "products": [{"@id": image.purl}],
            "status": stmt["status"],
        }
        for key in ("justification", "impact_statement", "action_statement", "status_notes"):
            if stmt.get(key):
                entry[key] = stmt[key]
        out.append(entry)
    return {
        "@context": CONTEXT,
        "@id": doc_id or f"https://trustline.lab/vex/{uuid.uuid4()}",
        "author": author,
        "timestamp": timestamp,
        "version": 1,
        "statements": out,
    }


def _vuln_names(stmt: dict) -> set:
    vuln = stmt.get("vulnerability") or {}
    if isinstance(vuln, str):
        return {vuln}
    names = {vuln.get("name")} | set(vuln.get("aliases") or [])
    return {n for n in names if n}


def _applies_to(stmt: dict, digest_hex: str) -> bool:
    products = stmt.get("products") or []
    return any(digest_hex in str(p.get("@id", "")) for p in products if isinstance(p, dict))


def status_for(vex_doc: Optional[dict], cve: str, digest_hex: str) -> Optional[str]:
    """Status of one CVE for one image digest. The last matching statement wins."""
    if not vex_doc:
        return None
    status = None
    for stmt in vex_doc.get("statements") or []:
        if cve in _vuln_names(stmt) and _applies_to(stmt, digest_hex):
            status = stmt.get("status")
    return status
