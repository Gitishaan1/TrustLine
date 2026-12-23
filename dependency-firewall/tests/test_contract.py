"""The firewall's output follows the platform contracts (integration guide section 5):
purl identifiers, the common finding format (5.5) and the event envelope (5.6)."""
import json
import re
import uuid

import httpx
import pytest
from conftest import base_policy, findings_of, run

from depfw import contract
from depfw.config import policy_from_dict, service_url
from depfw.groundtruth import GroundTruth
from depfw.models import Ecosystem, Verdict
from depfw.purl import PurlError, parse_purl, to_purl
from depfw.server import build_firewall

PY, NPM, GO = Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ENVELOPE_KEYS = {"schema_version", "event_id", "event_type", "timestamp", "producer", "subject", "payload"}
FINDING_KEYS = {"schema_version", "id", "source", "workstream", "type", "severity", "title", "description",
                "component", "artifact", "repo", "commit", "location", "cve", "evidence_ref", "detected_at",
                "ground_truth_id"}
FINDING_TYPES = {"vulnerability", "secret", "misconfiguration", "license", "malicious-package",
                 "policy-violation", "runtime-alert"}


def assert_envelope(e: dict):
    assert set(e) - {"_local"} == ENVELOPE_KEYS
    assert e["schema_version"] == "1.0" and e["producer"] == "ws2-depfw"
    uuid.UUID(e["event_id"], version=4)
    assert TIMESTAMP.match(e["timestamp"])
    assert e["subject"]["type"] == "package" and e["subject"]["id"].startswith("pkg:")


def assert_finding(f: dict):
    assert set(f) == FINDING_KEYS
    assert f["workstream"] == 2 and f["source"] == "depfw" and f["type"] in FINDING_TYPES
    assert f["severity"] in ("critical", "high", "medium", "low", "info")
    assert f["component"].startswith("pkg:") and TIMESTAMP.match(f["detected_at"])
    uuid.UUID(f["id"], version=4)


# ---------------------------------------------------------------- purl
@pytest.mark.parametrize("eco,name,version,purl,parsed", [
    (PY, "Requests", "2.31.0", "pkg:pypi/requests@2.31.0", (PY, "requests", "2.31.0")),
    (NPM, "lodash", "4.17.20", "pkg:npm/lodash@4.17.20", (NPM, "lodash", "4.17.20")),
    (NPM, "@vulnmart/auth", "1.0.0", "pkg:npm/%40vulnmart/auth@1.0.0", (NPM, "@vulnmart/auth", "1.0.0")),
    (GO, "github.com/acme/lib", "v1.2.0", "pkg:golang/github.com/acme/lib@v1.2.0", (GO, "github.com/acme/lib", "v1.2.0")),
    (PY, "vulnmart-utils", "*", "pkg:pypi/vulnmart-utils", (PY, "vulnmart-utils", None)),
])
def test_purl_round_trip(eco, name, version, purl, parsed):
    assert to_purl(eco, name, version) == purl
    assert parse_purl(purl) == parsed


def test_parse_purl_variants():
    assert parse_purl("pkg:npm/@acme/tool@1.0.0") == (NPM, "@acme/tool", "1.0.0")    # unencoded scope
    assert parse_purl("pkg:pypi/Foo_Bar@1.0?repository_url=x#sub") == (PY, "foo-bar", "1.0")
    for bad in ("requests", "pkg:maven/a/b@1", "pkg:pypi/", "pkg:npm/../x", 42):
        with pytest.raises(PurlError):
            parse_purl(bad)


def test_service_url_uses_shared_depfw_url(monkeypatch):
    assert service_url(8100) == "http://depfw:8100"
    monkeypatch.setenv("DEPFW_URL", "http://localhost")
    assert service_url(8101) == "http://localhost:8101"
    monkeypatch.setenv("DEPFW_URL", "http://localhost:9000/")
    assert service_url(8101) == "http://localhost:9000"


# ---------------------------------------------------------------- events
def established(registry, name="tinyjs"):
    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        registry.add_npm(name, v, days_old=600 - i * 10)


def test_every_recorded_decision_is_a_package_decision_event(make_fw, registry):
    established(registry)
    registry.add_npm("tinyjs", "2.0.0", days_old=1)      # in cooldown
    fw = make_fw()
    assert run(fw.evaluate(NPM, "tinyjs", "1.2.0")).verdict == Verdict.ALLOW
    assert run(fw.evaluate(NPM, "tinyjs", "2.0.0")).verdict == Verdict.QUARANTINE
    events = [e["payload"] for e in fw.store.events_since(0) if e["type"] == "package_decision"]
    by_version = {e["payload"]["version"]: e for e in events}
    for e in events:
        assert_envelope(e)
        assert e["subject"]["id"] == e["payload"]["purl"]
    assert by_version["1.2.0"]["payload"]["decision"] == "allow"
    q = by_version["2.0.0"]["payload"]
    assert q["decision"] == "quarantine" and q["rule"] == "cooldown" and q["purl"] == "pkg:npm/tinyjs@2.0.0"
    assert q["quarantine_id"] and "cooldown" in q["rules_fired"]


def test_suspicious_results_are_findings_in_common_format(make_fw, registry):
    established(registry, name="lodahs")
    fw = make_fw()
    run(fw.evaluate(NPM, "lodahs", "1.2.0"))
    [event] = findings_of(fw.store, "typosquat")
    assert_envelope(event)
    f = event["payload"]
    assert_finding(f)
    assert f["type"] == "malicious-package" and f["component"] == "pkg:npm/lodahs"
    assert f["title"].startswith("Possible typosquat package") and "lodash" in f["description"]
    assert f["evidence_ref"] == f"http://depfw:8100/api/events/{event['event_id']}"
    assert f["ground_truth_id"] is None
    # cooldown alone is a decision, not a finding
    assert not findings_of(fw.store, "cooldown")


def test_evidence_ref_resolves_to_stored_event(make_client, registry):
    established(registry, name="lodahs")
    c = make_client()
    c.get("/npm/lodahs")
    event = [e for e in c.get("/api/events").json() if e["type"] == "finding"][0]["payload"]
    stored = c.get(f"/api/events/{event['event_id']}").json()
    assert stored["payload"]["_local"]["evidence"]["target"] == "lodash"
    assert c.get(f"/api/events/{uuid.uuid4()}").status_code == 404


def test_ground_truth_id_is_attached(tmp_path, registry, monkeypatch):
    gt = tmp_path / "ground_truth.json"
    gt.write_text(json.dumps([
        {"id": "VM-004", "category": "dependency-confusion", "component": "pkg:pypi/vulnmart-utils"},
        {"id": "VM-001", "category": "secret", "file": "app/config.py"},       # not a package: ignored
    ]))
    monkeypatch.setenv("DEPFW_GROUND_TRUTH", str(gt))
    registry.add_pypi("vulnmart-utils", "99.0.0")
    fw = build_firewall(policy_from_dict(base_policy(tmp_path), base_dir=tmp_path),
                        transport=httpx.MockTransport(registry.handler))
    run(fw.evaluate(PY, "vulnmart-utils", "99.0.0"))
    assert {e["payload"]["ground_truth_id"] for e in findings_of(fw.store, "dependency-confusion")} == {"VM-004"}


def test_ground_truth_loader_is_tolerant(tmp_path):
    p = tmp_path / "gt.json"
    p.write_text(json.dumps({"issues": [{"ground_truth_id": "VM-009", "package": "evil-pkg"}, "junk", {"id": 3}]}))
    gt = GroundTruth.load(p)
    assert gt.lookup(NPM, "evil-pkg", "1.0.0") == "VM-009"
    assert GroundTruth.load(tmp_path / "missing.json").lookup(NPM, "evil-pkg", None) is None


def test_contract_events_are_sent_to_control_plane(tmp_path, registry, monkeypatch):
    sent = []

    def control_plane(request: httpx.Request):
        sent.append((str(request.url), request.headers.get("authorization"), json.loads(request.content)))
        return httpx.Response(202)

    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "lab-token")
    established(registry, name="lodahs")
    fw = build_firewall(policy_from_dict(base_policy(tmp_path), base_dir=tmp_path),
                        transport=httpx.MockTransport(registry.handler),
                        events_transport=httpx.MockTransport(control_plane))

    async def go():
        await fw.evaluate(NPM, "lodahs", "1.2.0")
        fw.events.emit("firewall_state", "depfw", {"killswitch": {}}, subject_type="service")  # local only
        await fw.events.flush()
    run(go())
    assert {event["event_type"] for _, _, event in sent} == {"finding", "package_decision"}
    for url, auth, event in sent:
        assert url == "http://control-plane:8000/api/v1/events" and auth == "Bearer lab-token"
        assert "_local" not in event
        assert_envelope(event)


def test_rejected_event_is_logged_not_fatal(tmp_path, registry, monkeypatch, caplog):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "lab-token")
    established(registry)
    fw = build_firewall(policy_from_dict(base_policy(tmp_path), base_dir=tmp_path),
                        transport=httpx.MockTransport(registry.handler),
                        events_transport=httpx.MockTransport(lambda r: httpx.Response(422, text="bad subject")))

    async def go():
        d = await fw.evaluate(NPM, "tinyjs", "1.2.0")
        await fw.events.flush()
        return d
    assert run(go()).verdict == Verdict.ALLOW
    assert "refused event" in caplog.text and "bad subject" in caplog.text


def test_no_token_means_nothing_is_sent(make_fw, registry):
    established(registry)
    fw = make_fw()
    assert fw.events.api_token is None
    run(fw.evaluate(NPM, "tinyjs", "1.2.0"))
    assert fw.store.events_since(0)          # still logged locally


def test_decision_payload_rule_for_human_overrides():
    from depfw.models import Decision, Finding
    d = Decision(NPM, "x", "1.0.0", Verdict.ALLOW,
                 [Finding("cooldown", "medium", Verdict.QUARANTINE, "too new")], overridden_by="approval:3 by bob")
    p = contract.decision_payload(d, "pkg:npm/x@1.0.0", enforced=True)
    assert p["decision"] == "allow" and p["rule"] == "manual-approval" and p["rules_fired"] == ["cooldown"]
