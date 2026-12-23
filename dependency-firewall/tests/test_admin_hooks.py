"""Response hooks used by the kill switch (integration guide section 5.8):

    POST http://depfw:8100/admin/quarantine  {"purl": "...", "reason": "..."}
    POST http://depfw:8100/admin/release     {"purl": "..."}
"""
from conftest import ADMIN


def setup_npm(registry):
    for i, v in enumerate(("1.0.0", "1.1.0")):
        registry.add_npm("tinyjs", v, days_old=600 - i * 10)


def test_health_endpoint(make_client):
    r = make_client().get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["admin_holds"] == 0


def test_quarantine_whole_package_stops_serving_and_lists_it(make_client, registry):
    setup_npm(registry)
    c = make_client()
    assert c.get("/npm/tinyjs").status_code == 200
    r = c.post("/admin/quarantine", json={"purl": "pkg:npm/tinyjs", "reason": "kill switch IR-12"}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["status"] == "quarantined"
    assert c.get("/npm/tinyjs").status_code == 403
    assert c.get("/npm/tinyjs/-/tinyjs-1.1.0.tgz").status_code in (403, 404)
    [hold] = c.get("/admin/quarantine").json()
    assert hold["name"] == "tinyjs" and hold["version"] == "*" and hold["created_by"] == "reviewer1"
    decision = c.get("/api/evaluate", params={"ecosystem": "npm", "name": "tinyjs", "version": "1.1.0"}).json()
    assert decision["verdict"] == "quarantine"
    assert any(f["check"] == "admin-quarantine" for f in decision["findings"])


def test_quarantine_one_version_only(make_client, registry):
    setup_npm(registry)
    c = make_client()
    c.post("/admin/quarantine", json={"purl": "pkg:npm/tinyjs@1.1.0", "reason": "backdoored"}, headers=ADMIN)
    assert list(c.get("/npm/tinyjs").json()["versions"]) == ["1.0.0"]


def test_quarantine_wins_over_earlier_approval(make_client, registry):
    setup_npm(registry)
    registry.add_npm("tinyjs", "2.0.0", days_old=1)          # in cooldown
    c = make_client()
    c.post("/api/approve", json={"ecosystem": "npm", "name": "tinyjs", "version": "2.0.0", "note": "urgent fix"},
           headers=ADMIN)
    assert "2.0.0" in c.get("/npm/tinyjs").json()["versions"]
    c.post("/admin/quarantine", json={"purl": "pkg:npm/tinyjs@2.0.0", "reason": "compromised maintainer"},
           headers=ADMIN)
    assert "2.0.0" not in c.get("/npm/tinyjs").json()["versions"]


def test_release_lifts_hold_but_normal_checks_still_apply(make_client, registry):
    setup_npm(registry)
    registry.add_npm("tinyjs", "2.0.0", days_old=1)
    c = make_client()
    c.post("/admin/quarantine", json={"purl": "pkg:npm/tinyjs", "reason": "drill"}, headers=ADMIN)
    r = c.post("/admin/release", json={"purl": "pkg:npm/tinyjs"}, headers=ADMIN)
    assert r.json()["status"] == "released" and len(r.json()["released"]) == 1
    versions = c.get("/npm/tinyjs").json()["versions"]
    assert "1.1.0" in versions and "2.0.0" not in versions    # cooldown still holds 2.0.0
    assert c.get("/admin/quarantine").json() == []
    assert c.post("/admin/release", json={"purl": "pkg:npm/tinyjs"}, headers=ADMIN).json()["status"] == "not-held"


def test_quarantine_is_idempotent(make_client, registry):
    c = make_client()
    body = {"purl": "pkg:pypi/requests@2.31.0", "reason": "drill"}
    first = c.post("/admin/quarantine", json=body, headers=ADMIN).json()["hold"]
    second = c.post("/admin/quarantine", json=body, headers=ADMIN).json()["hold"]
    assert first["id"] == second["id"] and len(c.get("/admin/quarantine").json()) == 1


def test_hooks_emit_package_decisions(make_client):
    c = make_client()
    c.post("/admin/quarantine", json={"purl": "pkg:npm/%40vulnmart/auth", "reason": "drill"}, headers=ADMIN)
    c.post("/admin/release", json={"purl": "pkg:npm/%40vulnmart/auth"}, headers=ADMIN)
    decisions = [e["payload"] for e in c.get("/api/events").json() if e["type"] == "package_decision"]
    assert [(d["payload"]["decision"], d["payload"]["rule"]) for d in decisions] == [
        ("quarantine", "admin-quarantine"), ("allow", "admin-release")]
    assert all(d["subject"]["id"] == "pkg:npm/%40vulnmart/auth" for d in decisions)
    assert decisions[0]["payload"]["actor"] == "reviewer1"


def test_hooks_accept_shared_lab_token(make_client, monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "shared-lab-token")
    c = make_client()
    r = c.post("/admin/quarantine", json={"purl": "pkg:npm/tinyjs", "reason": "R9"},
               headers={"Authorization": "Bearer shared-lab-token", "X-Depfw-User": "ws6-killswitch"})
    assert r.status_code == 200 and r.json()["hold"]["created_by"] == "ws6-killswitch"
    # the shared token is only for the two guide hooks, not for the other admin actions
    assert c.post("/api/killswitch", json={"enabled": True},
                  headers={"Authorization": "Bearer shared-lab-token"}).status_code == 401


def test_hooks_reject_bad_input_and_missing_token(make_client, monkeypatch):
    c = make_client()
    assert c.post("/admin/quarantine", json={"purl": "pkg:npm/x", "reason": "r"}).status_code == 401
    assert c.post("/admin/quarantine", json={"purl": "lodash", "reason": "r"}, headers=ADMIN).status_code == 422
    assert c.post("/admin/quarantine", json={"purl": "pkg:npm/x"}, headers=ADMIN).status_code == 422
    assert c.post("/admin/release", json={"purl": "pkg:maven/a/b"}, headers=ADMIN).status_code == 422
    monkeypatch.delenv("DEPFW_ADMIN_TOKEN")
    assert c.post("/admin/quarantine", json={"purl": "pkg:npm/x", "reason": "r"}, headers=ADMIN).status_code == 403
