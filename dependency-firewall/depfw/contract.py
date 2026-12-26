"""The platform's shared data formats, built exactly as the integration guide defines them.

  * finding()          section 5.5, the common finding format
  * envelope()         section 5.6, the event envelope the control plane accepts
  * decision_payload() payload of our `package_decision` events (section 5.6 table)

The control plane (workstream 5) rejects anything that does not match, so every
event leaving the firewall is built here and nowhere else.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .models import Decision, Ecosystem, Finding, Verdict

SCHEMA_VERSION = "1.0"
PRODUCER = "ws2-depfw"
SOURCE = "depfw"
WORKSTREAM = 2
SEVERITIES = ("info", "low", "medium", "high", "critical")

# Event types we are allowed to send (guide 5.6). Anything else stays in our own log.
CONTROL_PLANE_TYPES = {"package_decision", "finding"}

# Checks whose results are security findings, with their finding `type` and a short title.
# Cooldown, trust score and "not found" are decisions, not findings: they appear in
# package_decision events only.
REPORTED_CHECKS = {
    "typosquat": ("malicious-package", "Possible typosquat package"),
    "dependency-confusion": ("malicious-package", "Dependency confusion attempt"),
    "known-malicious": ("malicious-package", "Known malicious package version"),
    "integrity": ("malicious-package", "Package file does not match its published hash"),
    "capability-diff": ("malicious-package", "Risky capabilities in package version"),
    "archive": ("malicious-package", "Unsafe package archive"),
}

# Bookkeeping findings that are not a reason for a decision.
_NOT_A_RULE = {"quarantine"}


def now_utc() -> str:
    """ISO 8601 in UTC with a Z suffix, e.g. 2026-12-25T10:30:00Z (guide 5.4)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_reported(f: Finding) -> bool:
    """Suspicious results become `finding` events: anything that changes the verdict,
    plus high/critical alerts (e.g. a public package shadowing an internal name)."""
    return f.check in REPORTED_CHECKS and (f.verdict != Verdict.ALLOW or f.severity in ("high", "critical"))


def envelope(event_type: str, subject_type: str, subject_id: str, payload: dict, event_id: str | None = None) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id or str(uuid.uuid4()),
        "event_type": event_type,
        "timestamp": now_utc(),
        "producer": PRODUCER,
        "subject": {"type": subject_type, "id": subject_id},
        "payload": payload,
    }


def _label(name: str, version: str | None) -> str:
    return name if not version or version == "*" else f"{name}@{version}"


def finding_doc(ftype: str, severity: str, title: str, description: str, component: str | None = None,
                location: dict | None = None, repo: str | None = None, commit: str | None = None,
                evidence_ref: str | None = None, ground_truth_id: str | None = None) -> dict:
    """The common finding format (guide 5.5). Fields that do not apply are null."""
    return {
        "schema_version": SCHEMA_VERSION,
        "id": str(uuid.uuid4()),
        "source": SOURCE,
        "workstream": WORKSTREAM,
        "type": ftype,
        "severity": severity if severity in SEVERITIES else "medium",
        "title": title,
        "description": description,
        "component": component,
        "artifact": None,          # image digests are not known at package level
        "repo": repo,
        "commit": commit,
        "location": location,
        "cve": None,
        "evidence_ref": evidence_ref,
        "detected_at": now_utc(),
        "ground_truth_id": ground_truth_id,
    }


def finding(f: Finding, purl: str, name: str, version: str | None,
            ground_truth_id: str | None = None, evidence_ref: str | None = None) -> dict:
    """One firewall check result as a common-format finding."""
    ftype, title = REPORTED_CHECKS[f.check]
    return finding_doc(ftype, f.severity, f"{title}: {_label(name, version)}", f.message, component=purl,
                       evidence_ref=evidence_ref, ground_truth_id=ground_truth_id)


def _rule_of_override(overridden_by: str | None) -> str | None:
    if not overridden_by:
        return None
    prefix = overridden_by.split(":", 1)[0]
    return {"approval": "manual-approval", "rejected": "manual-rejection"}.get(prefix, prefix)


def decision_payload(d: Decision, purl: str, enforced: bool, actor: str = SOURCE) -> dict:
    """allow / quarantine / block, with the rule that fired and the reason in plain words."""
    fired = [f for f in d.findings if f.verdict != Verdict.ALLOW and f.check not in _NOT_A_RULE]
    deciding = [f for f in fired if f.verdict == d.verdict]
    rule = deciding[0].check if deciding else _rule_of_override(d.overridden_by)
    reason = "; ".join(f.message for f in deciding) or d.overridden_by or "all checks passed"
    qid = next((f.evidence.get("quarantine_id") for f in d.findings if f.check == "quarantine"), None)
    return {
        "purl": purl,
        "ecosystem": d.ecosystem.value,
        "name": d.name,
        "version": None if d.version == "*" else d.version,
        "decision": d.verdict.value,
        "rule": rule,
        "reason": reason,
        "rules_fired": sorted({f.check for f in fired}),
        "severity": max((f.severity for f in fired), key=_sev_rank, default="info"),
        "trust_score": d.trust_score,
        "overridden_by": d.overridden_by,
        "quarantine_id": qid,
        "enforced": enforced,
        "actor": actor,
        "findings": [f.to_dict() for f in d.findings],
    }


def manual_decision_payload(eco: Ecosystem, name: str, version: str | None, purl: str, decision: str,
                            rule: str, reason: str, actor: str, enforced: bool = True) -> dict:
    """package_decision for a human or automated action (approve, block, quarantine, release)."""
    d = Decision(eco, name, version or "*", Verdict(decision))
    payload = decision_payload(d, purl, enforced, actor)
    payload.update(rule=rule, reason=reason, severity="info" if decision == "allow" else "high")
    return payload


def _sev_rank(s: str) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else 0
