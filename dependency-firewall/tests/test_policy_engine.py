"""Policy engine decisions (Firewall.evaluate). Each test = one policy rule."""
from conftest import run

from depfw.models import Ecosystem, Verdict

PY, NPM, GO = Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO


def established_npm(reg, name="leftpad-lite", versions=("1.0.0", "1.1.0", "1.2.0")):
    for i, v in enumerate(versions):
        reg.add_npm(name, v, days_old=600 - i * 100)


# ---- cooldown -------------------------------------------------------------------------
def test_old_version_of_established_package_is_allowed(make_fw, registry):
    established_npm(registry)
    d = run(make_fw().evaluate(NPM, "leftpad-lite", "1.2.0"))
    assert d.verdict == Verdict.ALLOW, d.to_dict()


def test_version_inside_cooldown_is_quarantined(make_fw, registry):
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    d = run(make_fw().evaluate(NPM, "leftpad-lite", "1.3.0"))
    assert d.verdict == Verdict.QUARANTINE
    assert any(f.check == "cooldown" for f in d.findings)


def test_cooldown_is_configurable_per_ecosystem(make_fw, registry):
    registry.add_go("github.com/acme/lib", "v1.0.0", days_old=500)
    registry.add_go("github.com/acme/lib", "v1.1.0", days_old=4)
    fw = make_fw(cooldown={"days": 7, "per_ecosystem": {"go": 3}})
    assert run(fw.evaluate(GO, "github.com/acme/lib", "v1.1.0")).verdict == Verdict.ALLOW


def test_quarantine_creates_a_pending_queue_entry(make_fw, registry):
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    fw = make_fw()
    run(fw.evaluate(NPM, "leftpad-lite", "1.3.0"))
    q = fw.store.get_quarantine_entry("npm", "leftpad-lite", "1.3.0")
    assert q["status"] == "pending" and q["reasons"]


# ---- human decisions ------------------------------------------------------------------
def test_approval_releases_a_quarantined_version(make_fw, registry):
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    fw = make_fw()
    run(fw.evaluate(NPM, "leftpad-lite", "1.3.0"))
    q = fw.store.get_quarantine_entry("npm", "leftpad-lite", "1.3.0")
    fw.store.decide(q["id"], "approved", "reviewer1", "urgent CVE fix")
    d = run(fw.evaluate(NPM, "leftpad-lite", "1.3.0"))
    assert d.verdict == Verdict.ALLOW and d.overridden_by.startswith("approval:")


def test_rejection_turns_quarantine_into_block(make_fw, registry):
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    fw = make_fw()
    run(fw.evaluate(NPM, "leftpad-lite", "1.3.0"))
    q = fw.store.get_quarantine_entry("npm", "leftpad-lite", "1.3.0")
    fw.store.decide(q["id"], "rejected", "reviewer1", "suspicious diff")
    assert run(fw.evaluate(NPM, "leftpad-lite", "1.3.0")).verdict == Verdict.BLOCK


def test_approval_cannot_override_a_denylist_block(make_fw, registry):
    established_npm(registry, name="event-stream", versions=("3.3.4", "3.3.5", "3.3.6"))
    fw = make_fw(deny=[{"ecosystem": "npm", "name": "event-stream", "versions": ["3.3.6"], "reason": "backdoor"}])
    q = fw.store.quarantine("npm", "event-stream", "3.3.6", [], None)
    fw.store.decide(q["id"], "approved", "someone", "please")
    d = run(fw.evaluate(NPM, "event-stream", "3.3.6"))
    assert d.verdict == Verdict.BLOCK
    assert run(fw.evaluate(NPM, "event-stream", "3.3.5")).verdict == Verdict.ALLOW


# ---- deny / allow lists ------------------------------------------------------------------
def test_denylist_glob_blocks_every_version(make_fw, registry):
    established_npm(registry, name="@evil/pkg")
    fw = make_fw(deny=[{"ecosystem": "npm", "name": "@evil/*", "reason": "malicious scope"}])
    assert run(fw.evaluate(NPM, "@evil/pkg", "1.0.0")).verdict == Verdict.BLOCK


def test_runtime_deny_blocks_immediately(make_fw, registry):
    established_npm(registry)
    fw = make_fw()
    fw.store.add_runtime_deny("npm", "leftpad-lite", "*", "IR-42 compromised maintainer", "soc")
    d = run(fw.evaluate(NPM, "leftpad-lite", "1.2.0"))
    assert d.verdict == Verdict.BLOCK and d.findings[0].check == "runtime-deny"


def test_exact_version_allowlist_skips_cooldown(make_fw, registry):
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    fw = make_fw(allow=[{"ecosystem": "npm", "name": "leftpad-lite", "versions": ["1.3.0"]}])
    assert run(fw.evaluate(NPM, "leftpad-lite", "1.3.0")).verdict == Verdict.ALLOW


def test_name_allowlist_does_not_skip_cooldown(make_fw, registry):
    """Trusting a name must not let a hijacked new release through instantly."""
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    fw = make_fw(allow=[{"ecosystem": "npm", "name": "leftpad-lite", "versions": ["*"]}])
    assert run(fw.evaluate(NPM, "leftpad-lite", "1.3.0")).verdict == Verdict.QUARANTINE


# ---- typosquatting ----------------------------------------------------------------------
def test_typosquat_is_quarantined(make_fw, registry):
    established_npm(registry, name="lodahs")
    d = run(make_fw().evaluate(NPM, "lodahs", "1.2.0"))
    assert d.verdict == Verdict.QUARANTINE
    assert any(f.check == "typosquat" and f.evidence["target"] == "lodash" for f in d.findings)


def test_typosquat_action_block(make_fw, registry):
    for i, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        registry.add_pypi("reqeusts", v, days_old=600 - i)
    d = run(make_fw(typosquat={"action": "block"}).evaluate(PY, "reqeusts", "1.2.0"))
    assert d.verdict == Verdict.BLOCK


def test_typosquat_emits_alert_event(make_fw, registry):
    established_npm(registry, name="expresss")
    fw = make_fw()
    run(fw.evaluate(NPM, "expresss", "1.2.0"))
    assert any(e["type"] == "alert.typosquat" for e in fw.store.events_since(0))


# ---- dependency confusion ----------------------------------------------------------------
def test_internal_name_missing_from_internal_registry_is_blocked(make_fw, registry):
    registry.add_pypi("vulnmart-utils", "99.0.0", days_old=400)   # attacker's public package
    fw = make_fw()
    d = run(fw.evaluate(PY, "vulnmart-utils", "99.0.0"))
    assert d.verdict == Verdict.BLOCK
    assert any(e["type"] == "alert.dependency_confusion" for e in fw.store.events_since(0))


def test_internal_package_served_and_public_shadow_alerted(make_fw, registry, tmp_path):
    d = tmp_path / "internal-registry" / "pypi" / "vulnmart-utils"
    d.mkdir(parents=True)
    from conftest import make_wheel
    (d / "vulnmart_utils-1.0.0-py3-none-any.whl").write_bytes(make_wheel("vulnmart-utils", "1.0.0"))
    registry.add_pypi("vulnmart-utils", "99.0.0")                    # higher public version
    fw = make_fw()
    assert run(fw.evaluate(PY, "vulnmart-utils", "1.0.0")).verdict == Verdict.ALLOW
    assert run(fw.evaluate(PY, "vulnmart-utils", "99.0.0")).verdict == Verdict.BLOCK
    alerts = [e for e in fw.store.events_since(0) if e["type"] == "alert.dependency_confusion"]
    assert alerts and "99.0.0" in alerts[0]["payload"]["finding"]["evidence"]["public_versions"]


# ---- trust score / OSV ------------------------------------------------------------------
def test_brand_new_single_release_package_with_install_script_is_quarantined(make_fw, registry):
    registry.add_npm("helpful-colors-util", "1.0.0", days_old=8, scripts={"postinstall": "node x.js"},
                     repository=None)
    d = run(make_fw().evaluate(NPM, "helpful-colors-util", "1.0.0"))
    assert d.trust_score < 50 and d.verdict in (Verdict.QUARANTINE, Verdict.BLOCK)


def test_osv_malicious_advisory_blocks(make_fw, registry):
    established_npm(registry)
    registry.osv[("npm", "leftpad-lite", "1.2.0")] = [{"id": "MAL-2025-1234", "summary": "malicious code"}]
    d = run(make_fw().evaluate(NPM, "leftpad-lite", "1.2.0", deep=True))
    assert d.verdict == Verdict.BLOCK and any(f.check == "known-malicious" for f in d.findings)


# ---- modes and kill switch ----------------------------------------------------------------
def test_monitor_mode_records_but_serves(make_fw, registry):
    established_npm(registry)
    registry.add_npm("leftpad-lite", "1.3.0", days_old=1)
    fw = make_fw(mode="monitor")
    d = run(fw.evaluate(NPM, "leftpad-lite", "1.3.0"))
    assert d.verdict == Verdict.QUARANTINE and fw.allows(d)


def test_kill_switch_blocks_new_but_keeps_approved(make_fw, registry):
    established_npm(registry)
    fw = make_fw()
    q = fw.store.quarantine("npm", "leftpad-lite", "1.1.0", [], None)
    fw.store.decide(q["id"], "approved", "r", "known good")
    fw.store.set_setting("killswitch", {"enabled": True, "reason": "drill"})
    assert run(fw.evaluate(NPM, "leftpad-lite", "1.2.0")).verdict == Verdict.BLOCK
    assert run(fw.evaluate(NPM, "leftpad-lite", "1.1.0")).verdict == Verdict.ALLOW


def test_unknown_version_is_blocked(make_fw, registry):
    established_npm(registry)
    assert run(make_fw().evaluate(NPM, "leftpad-lite", "9.9.9")).verdict == Verdict.BLOCK
