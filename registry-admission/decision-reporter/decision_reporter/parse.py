"""Read Kyverno's output and turn it into decisions. Pure functions: no cluster needed.

Kyverno tells the world about its decisions in two places:

1. Kubernetes Events. When Kyverno BLOCKS a request it records an Event
   (reason "PolicyViolation") on the policy, with a message such as
     "Deployment vulnmart/api: [verify-signature] fail (blocked); image verification failed for registry:5000/..."
   A blocked Pod never exists, so this is the only trace of a deny.

2. PolicyReports. For every resource that DOES exist (a running Pod),
   Kyverno keeps a report with one result per rule: pass or fail. This is
   where "allow" decisions come from, and where we notice that a running
   Pod now fails a rule (for example its digest was just added to the blocklist).

Kyverno's message wording changes a little between versions, so parsing is
deliberately forgiving: we only rely on the policy name, the rule name in
[brackets], the word "blocked" and sha256 digests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

OUR_POLICY_PREFIX = "trustline-"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::\d+)?/[a-z0-9._/-]+(?::[\w.-]+)?@sha256:[0-9a-f]{64}")
RESOURCE_RE = re.compile(r"^(?P<kind>[A-Z][A-Za-z]+) (?:(?P<namespace>[a-z0-9.-]+)/)?(?P<name>[a-z0-9.-]+):")
RULE_RE = re.compile(r"\[(?P<rule>[A-Za-z0-9.-]+)\]")
POLICY_IN_MESSAGE_RE = re.compile(r"policy (?P<policy>[a-z0-9-]+)/(?P<rule>[A-Za-z0-9.-]+)")
MAX_REASON = 500


@dataclass
class Decision:
    key: str  # unique id used to avoid sending the same decision twice
    decision: str  # allow | deny
    policy: Optional[str]
    rule: Optional[str]
    reason: str
    enforcement: str  # enforce (request was blocked) | audit (reported only)
    source: str  # kyverno | kyverno-policyreport
    image: Optional[str] = None
    digest: Optional[str] = None
    resource: Optional[dict] = field(default=None)


def _unique(items):
    seen, out = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def images_in_text(text: str) -> list:
    """[(image or None, digest)] for every digest mentioned in a message."""
    images = _unique(IMAGE_RE.findall(text or ""))
    found = [(img, DIGEST_RE.search(img).group(0)) for img in images]
    known = {d for _, d in found}
    found += [(None, d) for d in _unique(DIGEST_RE.findall(text or "")) if d not in known]
    return found


def _resource(event: dict, message: str) -> Optional[dict]:
    related = event.get("related") or {}
    if related.get("kind"):
        return {"kind": related.get("kind"), "namespace": related.get("namespace"), "name": related.get("name")}
    match = RESOURCE_RE.match(message)
    if match:
        return match.groupdict()
    involved = event.get("involvedObject") or {}
    if involved.get("kind") and involved.get("kind") not in ("ClusterPolicy", "Policy"):
        return {"kind": involved.get("kind"), "namespace": involved.get("namespace"), "name": involved.get("name")}
    return None


def parse_kyverno_event(event: dict) -> list:
    """Decisions from one Kubernetes Event (as a plain dict). [] if it is not about our policies."""
    reason = event.get("reason")
    if reason not in ("PolicyViolation", "PolicyApplied", "PolicyError"):
        return []
    message = event.get("message") or ""
    involved = event.get("involvedObject") or {}
    rule_match = RULE_RE.search(message)
    rule = rule_match.group("rule") if rule_match else None
    if involved.get("kind") in ("ClusterPolicy", "Policy"):
        policy = involved.get("name")
    else:
        found = POLICY_IN_MESSAGE_RE.search(message)
        policy = found.group("policy") if found else None
        rule = rule or (found.group("rule") if found else None)
    if not policy or not policy.startswith(OUR_POLICY_PREFIX):
        return []

    decision = "allow" if reason == "PolicyApplied" else "deny"
    blocked = event.get("action") == "Resource Blocked" or "blocked" in message.lower()
    enforcement = "enforce" if (blocked or decision == "allow") else "audit"
    uid = (event.get("metadata") or {}).get("uid", "")
    count = event.get("count") or (event.get("series") or {}).get("count") or 1
    resource = _resource(event, message)
    found = images_in_text(message) or [(None, None)]
    return [
        Decision(key=f"event:{uid}:{count}:{digest}", decision=decision, policy=policy, rule=rule,
                 reason=message[:MAX_REASON], enforcement=enforcement, source="kyverno",
                 image=image, digest=digest, resource=resource)
        for image, digest in found
    ]


def pod_images(pod: dict) -> list:
    """Image references of a Pod, preferring the resolved digest Kubernetes reports in status."""
    spec = pod.get("spec") or {}
    status = pod.get("status") or {}
    refs = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        refs += [c.get("image") for c in spec.get(key) or [] if c.get("image")]
    for key in ("initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses"):
        refs += [c.get("imageID") for c in status.get(key) or [] if c.get("imageID")]
    with_digest = [r.split("://", 1)[-1] for r in refs if DIGEST_RE.search(r or "")]
    return _unique(with_digest) or _unique(refs)


def parse_policy_report(report: dict, images: list) -> list:
    """Decisions from one PolicyReport about a Pod. `images` = pod_images(pod)."""
    scope = report.get("scope") or {}
    if scope.get("kind") != "Pod":
        return []  # Deployments/ReplicaSets would only repeat what their Pods say
    results = [r for r in report.get("results") or [] if str(r.get("policy", "")).startswith(OUR_POLICY_PREFIX)]
    if not results:
        return []
    failed = [r for r in results if r.get("result") in ("fail", "error")]
    if failed:
        decision, rule, policy = "deny", failed[0].get("rule"), failed[0].get("policy")
        reason = (failed[0].get("message") or "rule failed")[:MAX_REASON]
    else:
        decision, rule, policy = "allow", None, ",".join(sorted({r["policy"] for r in results}))
        reason = "all TrustLine admission rules passed"
    resource = {"kind": "Pod", "namespace": scope.get("namespace"), "name": scope.get("name")}
    entries = [(img, (DIGEST_RE.search(img) or [None])[0]) for img in images] or [(None, None)]
    return [
        Decision(key=f"report:{scope.get('uid')}:{decision}:{rule}:{digest or image}", decision=decision,
                 policy=policy, rule=rule, reason=reason,
                 enforcement="audit" if failed else "enforce", source="kyverno-policyreport",
                 image=image, digest=digest, resource=resource)
        for image, digest in entries
    ]


def decision_payload(d: Decision) -> dict:
    """Payload in the WS4 policy_decision format (evidence/trustline_evidence/payloads.py)."""
    return {
        "decision": d.decision, "action": "admission", "policy": d.policy, "rule": d.rule, "reason": d.reason,
        "image": d.image, "digest": d.digest, "resource": d.resource, "enforcement": d.enforcement, "source": d.source,
    }


def subject_id(d: Decision) -> str:
    return d.digest or d.image or "unknown-image"
