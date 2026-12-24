"""Decision reporter: parsing Kyverno output and sending each decision once."""

import os
import sys
from types import SimpleNamespace

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..", "evidence")))

from decision_reporter.main import SentKeys, collect_decisions, send_new  # noqa: E402
from decision_reporter.parse import (  # noqa: E402
    images_in_text, parse_kyverno_event, parse_policy_report, pod_images,
)
from trustline_evidence import events  # noqa: E402

D1 = "sha256:" + "a1" * 32
D2 = "sha256:" + "b2" * 32
IMG1 = f"registry:5000/vulnmart/api@{D1}"


def blocked_event(message, policy="trustline-verify-evidence", uid="u1", count=1, related=None):
    ev = {"metadata": {"uid": uid}, "reason": "PolicyViolation", "action": "Resource Blocked", "count": count,
          "involvedObject": {"kind": "ClusterPolicy", "name": policy}, "message": message}
    if related:
        ev["related"] = related
    return ev


def test_blocked_signature_failure_becomes_deny_with_digest():
    msg = f"Deployment vulnmart/vulnmart-api: [verify-signature] fail (blocked); failed to verify image {IMG1}: no signatures"
    [d] = parse_kyverno_event(blocked_event(msg))
    assert (d.decision, d.enforcement, d.rule, d.policy) == ("deny", "enforce", "verify-signature", "trustline-verify-evidence")
    assert d.digest == D1 and d.image == IMG1
    assert d.resource == {"kind": "Deployment", "namespace": "vulnmart", "name": "vulnmart-api"}


def test_related_object_wins_over_message_for_resource():
    msg = "[require-trustline-registry] fail (blocked); validation error"
    [d] = parse_kyverno_event(blocked_event(msg, related={"kind": "Pod", "namespace": "attack", "name": "evil"}))
    assert d.resource == {"kind": "Pod", "namespace": "attack", "name": "evil"} and d.digest is None


def test_one_decision_per_image_in_the_message():
    msg = f"Pod x/y: [deny-blocklisted-digest] fail (blocked); workload digests: {D1}, {D2}"
    decisions = parse_kyverno_event(blocked_event(msg, policy="trustline-deny-blocklisted"))
    assert [d.digest for d in decisions] == [D1, D2]


def test_other_policies_and_reasons_are_ignored():
    assert parse_kyverno_event(blocked_event("Pod a/b: [x] fail (blocked)", policy="someone-elses-policy")) == []
    assert parse_kyverno_event({"reason": "Scheduled", "message": "ok", "involvedObject": {"kind": "Pod"}}) == []


def test_policy_name_found_in_message_when_event_is_on_the_pod():
    ev = {"metadata": {"uid": "u9"}, "reason": "PolicyViolation", "involvedObject": {"kind": "Pod", "name": "p", "namespace": "n"},
          "message": "policy trustline-deny-blocklisted/deny-blocklisted-digest fail: digest is blocked"}
    [d] = parse_kyverno_event(ev)
    assert d.policy == "trustline-deny-blocklisted" and d.rule == "deny-blocklisted-digest"
    assert d.enforcement == "enforce"  # message says "blocked"


def test_repeated_event_count_gives_new_key():
    msg = f"Pod a/b: [verify-signature] fail (blocked); {IMG1}"
    k1 = parse_kyverno_event(blocked_event(msg, count=1))[0].key
    k2 = parse_kyverno_event(blocked_event(msg, count=2))[0].key
    assert k1 != k2


def test_pod_images_prefers_resolved_digests():
    pod = {"spec": {"containers": [{"image": "registry:5000/vulnmart/api:9c1e7b3"}]},
           "status": {"containerStatuses": [{"imageID": f"docker-pullable://{IMG1}"}]}}
    assert pod_images(pod) == [IMG1]


def report(results, uid="pod-uid-1"):
    return {"scope": {"kind": "Pod", "name": "api-1", "namespace": "vulnmart", "uid": uid}, "results": results}


def test_report_all_pass_is_allow():
    [d] = parse_policy_report(report([{"policy": "trustline-verify-evidence", "rule": "verify-signature", "result": "pass"},
                                      {"policy": "trustline-require-registry", "rule": "r", "result": "pass"}]), [IMG1])
    assert d.decision == "allow" and d.digest == D1 and d.source == "kyverno-policyreport"


def test_report_fail_on_running_pod_is_audit_deny():
    [d] = parse_policy_report(report([{"policy": "trustline-deny-blocklisted", "rule": "deny-blocklisted-digest",
                                       "result": "fail", "message": "digest on blocklist"}]), [IMG1])
    assert (d.decision, d.enforcement, d.rule) == ("deny", "audit", "deny-blocklisted-digest")


def test_report_ignores_non_pods_and_foreign_policies():
    assert parse_policy_report({"scope": {"kind": "ReplicaSet"}, "results": [{"policy": "trustline-x", "result": "pass"}]}, []) == []
    assert parse_policy_report(report([{"policy": "pod-security", "result": "fail"}]), [IMG1]) == []


def test_images_in_text_without_full_reference():
    assert images_in_text(f"digest {D2} blocked") == [(None, D2)]


# ------------------------------------------------------------ loop logic

class FakeCore:
    def __init__(self, items, pods):
        self.items, self.pods = items, pods

    def list_event_for_all_namespaces(self, limit):
        return SimpleNamespace(items=self.items)

    def read_namespaced_pod(self, name, namespace):
        if (namespace, name) not in self.pods:
            raise RuntimeError("404")
        return self.pods[(namespace, name)]


class FakeCustom:
    def __init__(self, reports):
        self.reports = reports

    def list_cluster_custom_object(self, group, version, plural):
        assert (group, version, plural) == ("wgpolicyk8s.io", "v1alpha2", "policyreports")
        return {"items": self.reports}


def test_each_decision_is_sent_once_and_remembered(tmp_path):
    msg = f"Pod a/b: [verify-signature] fail (blocked); {IMG1}"
    pod = {"spec": {"containers": [{"image": IMG1}]}}
    core = FakeCore([blocked_event(msg)], {("vulnmart", "api-1"): pod, })
    custom = FakeCustom([report([{"policy": "trustline-verify-evidence", "rule": "verify-signature", "result": "pass"}]),
                         report([{"policy": "trustline-verify-evidence", "result": "pass"}], uid="gone")
                         | {"scope": {"kind": "Pod", "name": "deleted", "namespace": "vulnmart", "uid": "gone"}}])
    decisions = collect_decisions(core, custom, serialize=lambda x: x)
    assert [d.decision for d in decisions] == ["deny", "allow"]

    sent_events = []
    def fake_send(event, spool_path=None):
        assert events.validate_event(event) == []
        sent_events.append(event)
        return events.SendResult("accepted", 202)

    keys = SentKeys(str(tmp_path / "keys.json"))
    assert send_new(decisions, keys, str(tmp_path / "spool"), send=fake_send) == 2
    keys.save()
    again = SentKeys(str(tmp_path / "keys.json"))  # simulate a restart
    assert send_new(decisions, again, str(tmp_path / "spool"), send=fake_send) == 0
    assert sent_events[0]["event_type"] == "policy_decision"
    assert sent_events[0]["subject"] == {"type": "artifact", "id": D1}
    assert sent_events[0]["payload"]["decision"] == "deny"


def test_invalid_send_is_retried_next_time(tmp_path):
    msg = f"Pod a/b: [verify-signature] fail (blocked); {IMG1}"
    decisions = parse_kyverno_event(blocked_event(msg))
    keys = SentKeys(str(tmp_path / "k.json"))
    assert send_new(decisions, keys, "s", send=lambda e, spool_path=None: events.SendResult("invalid")) == 0
    assert decisions[0].key not in keys
