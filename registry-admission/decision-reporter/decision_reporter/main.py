"""decision-reporter main loop.

Every POLL_SECONDS it:
  1. reads Kyverno Events and PolicyReports from the cluster (read-only account),
  2. turns them into decisions (parse.py),
  3. sends each NEW decision once as a policy_decision event to the control plane,
  4. re-sends events that were spooled while the control plane was down,
  5. touches a heartbeat file (used by the Docker health check; no port needed).

Settings (environment variables):
  KUBECONFIG_PATH   kubeconfig of the read-only service account (default /kube/kubeconfig)
  STATE_DIR         where "already sent" keys and the heartbeat live (default /state)
  POLL_SECONDS      default 10
  TRUSTLINE_API_URL / TRUSTLINE_API_TOKEN
"""

from __future__ import annotations

import json
import logging
import os
import time

from trustline_evidence import events

from .parse import decision_payload, parse_kyverno_event, parse_policy_report, pod_images, subject_id

log = logging.getLogger("decision-reporter")
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(levelname)s %(message)s")

STATE_DIR = os.environ.get("STATE_DIR", "/state")
KUBECONFIG_PATH = os.environ.get("KUBECONFIG_PATH", "/kube/kubeconfig")
POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "10"))
MAX_KEYS = 20000


class SentKeys:
    """Remembers which decisions were already sent, also across restarts."""

    def __init__(self, path: str):
        self.path = path
        self.keys = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self.keys = json.load(fh)
        self._set = set(self.keys)

    def __contains__(self, key):
        return key in self._set

    def add(self, key):
        self.keys.append(key)
        self._set.add(key)

    def save(self):
        self.keys = self.keys[-MAX_KEYS:]
        self._set = set(self.keys)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.keys, fh)
        os.replace(tmp, self.path)


def collect_decisions(core, custom, serialize) -> list:
    """Read the cluster and return all decisions we can see right now."""
    decisions = []
    for item in core.list_event_for_all_namespaces(limit=1000).items:
        decisions += parse_kyverno_event(serialize(item))
    reports = custom.list_cluster_custom_object("wgpolicyk8s.io", "v1alpha2", "policyreports")
    for report in reports.get("items", []):
        scope = report.get("scope") or {}
        if scope.get("kind") != "Pod":
            continue
        try:
            pod = serialize(core.read_namespaced_pod(scope["name"], scope["namespace"]))
        except Exception:  # the Pod is gone already: nothing to report
            continue
        decisions += parse_policy_report(report, pod_images(pod))
    return decisions


def send_new(decisions, sent: SentKeys, spool: str, send=events.send_event) -> int:
    count = 0
    for d in decisions:
        if d.key in sent:
            continue
        event = events.new_event("policy_decision", "ws4-admission", "artifact", subject_id(d), decision_payload(d))
        result = send(event, spool_path=spool)
        if result.status in ("accepted", "rejected", "spooled", "disabled"):
            sent.add(d.key)  # spooled ones are re-sent by events.replay(), not by us
            count += 1
            log.info("%s %s %s (%s)", d.decision.upper(), d.digest or d.image, d.rule or d.policy, result.status)
    return count


def load_clients():
    """Kubernetes API clients, or None while the cluster is not there yet."""
    from kubernetes import client, config  # imported here so parse.py tests need no kubernetes package

    if os.path.exists(KUBECONFIG_PATH):
        config.load_kube_config(config_file=KUBECONFIG_PATH)
    elif os.environ.get("KUBERNETES_SERVICE_HOST"):
        config.load_incluster_config()
    else:
        return None
    api = client.ApiClient()
    return client.CoreV1Api(api), client.CustomObjectsApi(api), api.sanitize_for_serialization


def main() -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    sent = SentKeys(os.path.join(STATE_DIR, "sent-keys.json"))
    spool = os.path.join(STATE_DIR, "events.spool.jsonl")
    heartbeat = os.path.join(STATE_DIR, "heartbeat")
    waiting_logged = False
    while True:
        try:
            clients = load_clients()
            if clients is None:
                if not waiting_logged:
                    log.info("waiting for the cluster (no kubeconfig at %s yet; run make cluster-up)", KUBECONFIG_PATH)
                    waiting_logged = True
            else:
                waiting_logged = False
                if send_new(collect_decisions(*clients), sent, spool):
                    sent.save()
                events.replay(spool)
            # Heartbeat only after a good round, so the Docker health check
            # turns "unhealthy" when every poll fails.
            with open(heartbeat, "w", encoding="utf-8") as fh:
                fh.write(events.utc_now())
        except Exception as exc:  # keep running: the cluster or control plane may come back
            log.warning("poll failed: %s: %s", exc.__class__.__name__, str(exc)[:200])
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
