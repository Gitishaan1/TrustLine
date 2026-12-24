#!/usr/bin/env python3
"""Pure helpers behind block-digest.sh / unblock-digest.sh (WS4, guide 5.8).

The blocklist lives in ConfigMap trustline-system/trustline-blocklist:
    data.digests  JSON list of image digests, e.g. ["sha256:4f2a..."]
    data.reasons  JSON object digest -> {"reason": "...", "at": "...", "by": "..."}

Commands (all print JSON to stdout, nothing touches the cluster here):
    normalize <digest-or-image-ref>                     -> "sha256:..."
    patch add|remove <digest> <configmap-json> [reason] -> JSON Patch for kubectl patch --type json
    pods-using <digest>   (kubectl get pods -A -o json on stdin) -> lines "namespace/name"
    payload add|remove <digest> [reason]                -> policy_decision event payload

The JSON Patch starts with a "test" operation on the current value. If
someone else changed the blocklist in the meantime, kubectl refuses the
patch and the shell script simply retries: no change is ever lost.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import sys
from datetime import datetime, timezone

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def normalize(value: str) -> str:
    """Accept 'sha256:...' or a full image reference and return the digest."""
    match = DIGEST_RE.search((value or "").strip().lower())
    if not match or (("@" not in value) and value.strip().lower() != match.group(0)):
        raise ValueError(f"'{value}' is not a sha256 digest or an image reference with @sha256:...")
    return match.group(0)


def _load(configmap: dict):
    data = (configmap or {}).get("data") or {}
    raw_digests = data.get("digests") or "[]"
    raw_reasons = data.get("reasons") or "{}"
    digests = json.loads(raw_digests)
    reasons = json.loads(raw_reasons)
    if not isinstance(digests, list) or not isinstance(reasons, dict):
        raise ValueError("blocklist ConfigMap is malformed (digests must be a JSON list, reasons a JSON object)")
    return raw_digests, raw_reasons, digests, reasons


def make_patch(action: str, digest: str, configmap: dict, reason: str = "", actor: str = "") -> list:
    """JSON Patch that adds/removes one digest, guarded by a test on the current value."""
    digest = normalize(digest)
    raw_digests, raw_reasons, digests, reasons = _load(configmap)
    if action == "add":
        new_digests = sorted(set(digests) | {digest})
        reasons[digest] = {"reason": reason or "no reason given",
                           "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "by": actor or "unknown"}
    elif action == "remove":
        new_digests = sorted(set(digests) - {digest})
        reasons.pop(digest, None)
    else:
        raise ValueError("action must be add or remove")
    has_data = bool((configmap or {}).get("data"))
    ops = []
    if has_data and "digests" in configmap["data"]:
        ops.append({"op": "test", "path": "/data/digests", "value": raw_digests})
    if not has_data:
        ops.append({"op": "add", "path": "/data", "value": {}})
    ops.append({"op": "add", "path": "/data/digests", "value": json.dumps(new_digests)})
    ops.append({"op": "add", "path": "/data/reasons", "value": json.dumps(reasons, sort_keys=True)})
    return ops


def pods_using(digest: str, pod_list: dict) -> list:
    """'namespace/name' of every Pod whose spec or status mentions the digest."""
    digest = normalize(digest)
    hits = []
    for pod in pod_list.get("items") or []:
        if digest in json.dumps({"spec": pod.get("spec"), "status": pod.get("status")}):
            meta = pod.get("metadata") or {}
            hits.append(f"{meta.get('namespace')}/{meta.get('name')}")
    return hits


def decision_payload(action: str, digest: str, reason: str = "") -> dict:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "evidence"))
    from trustline_evidence import payloads

    adding = action == "add"
    return payloads.policy_decision(
        decision="deny" if adding else "allow",
        action="blocklist-add" if adding else "blocklist-remove",
        policy="trustline-deny-blocklisted", rule="deny-blocklisted-digest",
        reason=reason or ("digest added to the blocklist" if adding else "digest removed from the blocklist"),
        digest=normalize(digest), source="blocklist",
    )


def main(argv) -> int:
    try:
        if len(argv) >= 2 and argv[0] == "normalize":
            print(normalize(argv[1]))
        elif len(argv) >= 4 and argv[0] == "patch":
            reason = argv[4] if len(argv) > 4 else ""
            print(json.dumps(make_patch(argv[1], argv[2], json.loads(argv[3] or "{}"), reason, getpass.getuser())))
        elif len(argv) >= 2 and argv[0] == "pods-using":
            hits = pods_using(argv[1], json.load(sys.stdin))
            if hits:
                print("\n".join(hits))
        elif len(argv) >= 3 and argv[0] == "payload":
            print(json.dumps(decision_payload(argv[1], argv[2], argv[3] if len(argv) > 3 else "")))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"[ws4] ERROR {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
