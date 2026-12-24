"""Build, check and send events in the TrustLine common format.

Guide 5.6: everything sent to the control plane (WS5) is wrapped in an
"envelope": schema_version, event_id, event_type, timestamp, producer,
subject and payload. Guide 5.5 defines the finding format used as payload
when event_type is "finding".

Sending never crashes the caller. If the control plane is down, the event is
appended to a "spool" file (one JSON object per line) so it can be sent later
with:  python3 -m trustline_evidence replay --spool <file>
The API token is never printed or logged.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

SCHEMA_VERSION = "1.0"

EVENT_TYPES = {
    "finding",
    "package_decision",
    "build_completed",
    "sbom_published",
    "attestation_published",
    "artifact_signed",
    "policy_decision",
    "runtime_alert",
    "response_action",
    "attack_run",
}
SUBJECT_TYPES = {"artifact", "package", "commit", "build"}
SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_TYPES = {
    "vulnerability",
    "secret",
    "misconfiguration",
    "license",
    "malicious-package",
    "policy-violation",
    "runtime-alert",
}
FINDING_FIELDS = (
    "schema_version", "id", "source", "workstream", "type", "severity", "title",
    "description", "component", "artifact", "repo", "commit", "location", "cve",
    "evidence_ref", "detected_at", "ground_truth_id",
)

PRODUCER_RE = re.compile(r"^ws[1-6]-[a-z0-9-]+$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
GROUND_TRUTH_RE = re.compile(r"^VM-\d{3,}$")


def utc_now() -> str:
    """Current time as ISO 8601 UTC, e.g. 2026-12-25T10:30:00Z (guide 5.4)."""
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_uuid4(value: Any) -> bool:
    try:
        return uuid.UUID(str(value)).version == 4
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------- builders


def new_finding(
    *,
    source: str,
    type: str,
    severity: str,
    title: str,
    description: str,
    workstream: int = 4,
    component: Optional[str] = None,
    artifact: Optional[str] = None,
    repo: Optional[str] = None,
    commit: Optional[str] = None,
    location: Optional[dict] = None,
    cve: Optional[list] = None,
    evidence_ref: Optional[str] = None,
    ground_truth_id: Optional[str] = None,
    detected_at: Optional[str] = None,
    finding_id: Optional[str] = None,
) -> dict:
    """A finding in the common format (guide 5.5). Unused fields stay null."""
    return {
        "schema_version": SCHEMA_VERSION,
        "id": finding_id or str(uuid.uuid4()),
        "source": source,
        "workstream": workstream,
        "type": type,
        "severity": severity,
        "title": title,
        "description": description,
        "component": component,
        "artifact": artifact,
        "repo": repo,
        "commit": commit,
        "location": location,
        "cve": cve,
        "evidence_ref": evidence_ref,
        "detected_at": detected_at or utc_now(),
        "ground_truth_id": ground_truth_id,
    }


def new_event(
    event_type: str,
    producer: str,
    subject_type: str,
    subject_id: str,
    payload: dict,
    *,
    event_id: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> dict:
    """An event envelope (guide 5.6)."""
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id or str(uuid.uuid4()),
        "event_type": event_type,
        "timestamp": timestamp or utc_now(),
        "producer": producer,
        "subject": {"type": subject_type, "id": subject_id},
        "payload": payload,
    }


# ---------------------------------------------------------------- checks


def validate_finding(finding: Any) -> list[str]:
    """Return a list of problems (empty list = valid)."""
    if not isinstance(finding, dict):
        return ["finding must be a JSON object"]
    errors = [f"finding.{k} is missing (use null if it does not apply)" for k in FINDING_FIELDS if k not in finding]
    if errors:
        return errors
    if finding["schema_version"] != SCHEMA_VERSION:
        errors.append("finding.schema_version must be '1.0'")
    if not _is_uuid4(finding["id"]):
        errors.append("finding.id must be a UUID v4")
    if finding["type"] not in FINDING_TYPES:
        errors.append(f"finding.type must be one of {sorted(FINDING_TYPES)}")
    if finding["severity"] not in SEVERITIES:
        errors.append(f"finding.severity must be one of {list(SEVERITIES)}")
    if not isinstance(finding["workstream"], int) or not 1 <= finding["workstream"] <= 6:
        errors.append("finding.workstream must be a number from 1 to 6")
    if not TIMESTAMP_RE.match(str(finding["detected_at"])):
        errors.append("finding.detected_at must be ISO 8601 UTC like 2026-12-25T10:30:00Z")
    if finding["cve"] is not None and not isinstance(finding["cve"], list):
        errors.append("finding.cve must be a list or null")
    gt = finding["ground_truth_id"]
    if gt is not None and not GROUND_TRUTH_RE.match(str(gt)):
        errors.append("finding.ground_truth_id must look like VM-001 or be null")
    for key in ("source", "title", "description"):
        if not isinstance(finding[key], str) or not finding[key]:
            errors.append(f"finding.{key} must be a non-empty string")
    return errors


def validate_event(event: Any) -> list[str]:
    """Return a list of problems (empty list = valid)."""
    if not isinstance(event, dict):
        return ["event must be a JSON object"]
    errors = []
    for key in ("schema_version", "event_id", "event_type", "timestamp", "producer", "subject", "payload"):
        if key not in event:
            errors.append(f"event.{key} is missing")
    if errors:
        return errors
    if event["schema_version"] != SCHEMA_VERSION:
        errors.append("event.schema_version must be '1.0'")
    if not _is_uuid4(event["event_id"]):
        errors.append("event.event_id must be a UUID v4")
    if event["event_type"] not in EVENT_TYPES:
        errors.append(f"event.event_type must be one of {sorted(EVENT_TYPES)}")
    if not TIMESTAMP_RE.match(str(event["timestamp"])):
        errors.append("event.timestamp must be ISO 8601 UTC like 2026-12-25T10:30:00Z")
    if not PRODUCER_RE.match(str(event["producer"])):
        errors.append("event.producer must look like ws<N>-<component>, e.g. ws4-evidence")
    subject = event["subject"]
    if not isinstance(subject, dict) or subject.get("type") not in SUBJECT_TYPES or not subject.get("id"):
        errors.append(f"event.subject must be {{'type': one of {sorted(SUBJECT_TYPES)}, 'id': '...'}}")
    if not isinstance(event["payload"], dict):
        errors.append("event.payload must be a JSON object")
    elif event["event_type"] == "finding":
        errors.extend(validate_finding(event["payload"]))
    return errors


# ---------------------------------------------------------------- sending


@dataclass
class SendResult:
    status: str  # accepted | rejected | spooled | disabled | invalid
    http_status: Optional[int] = None
    detail: str = ""


def _log(msg: str) -> None:
    print(f"[ws4-events] {msg}", file=sys.stderr)


def _spool(event: dict, spool_path: Optional[str]) -> None:
    if not spool_path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(spool_path)), exist_ok=True)
    with open(spool_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, sort_keys=True) + "\n")


def send_event(
    event: dict,
    *,
    api_url: Optional[str] = None,
    token: Optional[str] = None,
    timeout: float = 5.0,
    spool_path: Optional[str] = None,
) -> SendResult:
    """POST one event to {TRUSTLINE_API_URL}/api/v1/events. Never raises."""
    problems = validate_event(event)
    if problems:
        _log("not sending invalid event: " + "; ".join(problems))
        return SendResult("invalid", detail="; ".join(problems))

    spool_path = spool_path or os.environ.get("TRUSTLINE_EVENT_SPOOL") or None
    if os.environ.get("TRUSTLINE_EVENTS_DISABLED", "").lower() in ("1", "true", "yes"):
        _spool(event, spool_path)
        return SendResult("disabled", detail="TRUSTLINE_EVENTS_DISABLED is set; event spooled only")

    api_url = (api_url or os.environ.get("TRUSTLINE_API_URL") or "http://control-plane:8000").rstrip("/")
    token = token if token is not None else os.environ.get("TRUSTLINE_API_TOKEN", "")
    request = urllib.request.Request(
        f"{api_url}/api/v1/events",
        data=json.dumps(event).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return SendResult("accepted", http_status=response.status)
    except urllib.error.HTTPError as exc:
        body = exc.read(500).decode("utf-8", "replace")
        if exc.code == 422:  # the control plane says the event is malformed: retrying will not help
            _log(f"control plane rejected {event['event_type']} event (422): {body}")
            return SendResult("rejected", http_status=422, detail=body)
        _log(f"control plane answered HTTP {exc.code}; event spooled for later")
        _spool(event, spool_path)
        return SendResult("spooled", http_status=exc.code, detail=body)
    except (urllib.error.URLError, OSError) as exc:
        _log(f"control plane not reachable at {api_url} ({exc.__class__.__name__}); event spooled for later")
        _spool(event, spool_path)
        return SendResult("spooled", detail=str(exc))


def replay(spool_path: str, **send_kwargs) -> tuple[int, int]:
    """Re-send spooled events. Keeps the ones that still fail. Returns (sent, left)."""
    if not os.path.exists(spool_path):
        return (0, 0)
    with open(spool_path, encoding="utf-8") as fh:
        lines = [line for line in fh if line.strip()]
    left = []
    sent = 0
    for line in lines:
        event = json.loads(line)
        result = send_event(event, spool_path=None, **send_kwargs)
        if result.status in ("accepted", "rejected"):
            sent += 1
        else:
            left.append(line)
    with open(spool_path, "w", encoding="utf-8") as fh:
        fh.writelines(left)
    return (sent, len(left))
