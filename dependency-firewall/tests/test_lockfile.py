"""Lockfile enforcement against the on-disk fixtures in fixtures/lockfiles/."""
from pathlib import Path

import httpx
import pytest

from depfw import lockfile
from depfw.cli import main

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "lockfiles"
INDEX = "http://depfw:8101/simple/"
REGISTRY = "http://depfw:8102/"

EXPECTED = {
    "nc01-py-unpinned": "PY-UNPINNED",
    "nc02-py-no-hash": "PY-NO-HASH",
    "nc03-py-extra-index": "PY-EXTRA-INDEX",
    "nc04-py-vcs": "PY-DIRECT-URL",
    "nc05-npm-no-lock": "NPM-NO-LOCK",
    "nc06-npm-no-integrity": "NPM-NO-INTEGRITY",
    "nc07-npm-git-dep": "NPM-NON-REGISTRY",
    "nc08-npm-foreign-registry": "NPM-FOREIGN-REGISTRY",
    "nc09-go-no-sum": "GO-NO-SUM",
    "nc10-go-replace-local": "GO-REPLACE",
    "nc11-go-missing-sum": "GO-MISSING-SUM",
    "nc12-npm-out-of-sync": "NPM-OUT-OF-SYNC",
    "nc13-py-editable": "PY-EDITABLE",
}


def check(name):
    return lockfile.check_path(FIX / name, allowed_index=INDEX, allowed_registry=REGISTRY)


def test_every_noncompliant_fixture_is_covered():
    assert sorted(EXPECTED) == sorted(p.name for p in FIX.glob("nc*"))


@pytest.mark.parametrize("fixture,rule", sorted(EXPECTED.items()))
def test_noncompliant_fixture_detected(fixture, rule):
    res = check(fixture)
    assert rule in {f.rule for f in res.findings}, [f.rule for f in res.findings]


@pytest.mark.parametrize("fixture", ["ok-python", "ok-npm", "ok-go"])
def test_compliant_fixture_passes(fixture):
    res = check(fixture)
    assert not res.failed("low"), [(f.rule, f.message) for f in res.findings]
    assert res.packages


def test_locked_packages_extracted():
    pk = {(e, n, v) for e, n, v, _ in check("ok-go").packages}
    assert ("go", "github.com/google/uuid", "v1.6.0") in pk


def test_policy_check_marks_refused_packages():
    def handler(req):
        name = req.url.params["name"]
        if name == "urllib3":
            return httpx.Response(200, json={"verdict": "quarantine", "findings": [
                {"verdict": "quarantine", "message": "cooldown"}]})
        return httpx.Response(200, json={"verdict": "allow", "findings": []})
    res = check("ok-python")
    lockfile.check_policy(res, "http://depfw:8100", client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert [f.rule for f in res.findings] == ["POLICY-QUARANTINE"]


def test_policy_check_fails_closed_when_firewall_down():
    res = check("ok-python")
    lockfile.check_policy(res, "http://depfw:8100",
                          client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    assert res.failed() and all(f.rule == "POLICY-UNAVAILABLE" for f in res.findings)


def test_sarif_output_shape():
    sarif = lockfile.to_sarif(check("nc03-py-extra-index"))
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["results"][0]["ruleId"] == "PY-EXTRA-INDEX"
    assert run["results"][0]["level"] == "error"


def test_cli_exit_codes(capsys):
    assert main(["lockcheck", str(FIX / "ok-python"), "--index", INDEX]) == 0
    assert main(["lockcheck", str(FIX / "nc02-py-no-hash")]) == 1
    assert "RESULT: FAIL" in capsys.readouterr().out


def test_findings_output_uses_common_format():
    res = lockfile.check_path(FIX / "nc01-py-unpinned", allowed_index=INDEX)
    docs = lockfile.to_findings(res, repo="group05/trustline", commit="abc123")
    assert docs and all(d["type"] == "policy-violation" and d["workstream"] == 2 for d in docs)
    assert docs[0]["location"]["file"].endswith("requirements.txt") and docs[0]["location"]["line"] >= 1
    assert docs[0]["repo"] == "group05/trustline" and docs[0]["commit"] == "abc123"
