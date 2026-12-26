"""Admission policies: rendering, structure, and that every file agrees on the same names."""

import fnmatch
import glob
import os
import re
import sys

import pytest
import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "infra", "scripts"))
sys.path.insert(0, os.path.join(ROOT, "evidence"))

import render_policies  # noqa: E402
from trustline_evidence import predicates  # noqa: E402

FAKE_PEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\nFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE==\n-----END PUBLIC KEY-----\n"
OTHER_PEM = FAKE_PEM.replace("FAKE", "OLDK")
BUILDER = "https://trustline.lab/builders/ws3-secure-pipeline/v1"
EXCLUDED = ["kube-system", "kube-public", "kube-node-lease", "kyverno", "local-path-storage", "trustline-system", "trustline-runtime"]


@pytest.fixture
def keys(tmp_path):
    paths = {}
    for name, pem in (("cosign", FAKE_PEM), ("previous", OTHER_PEM), ("builder-a", FAKE_PEM), ("builder-b", OTHER_PEM)):
        paths[name] = tmp_path / f"{name}.pub"
        paths[name].write_text(pem)
    return paths


def render(tmp_path, keys, **kw):
    out = tmp_path / "out"
    render_policies.render_all(os.path.join(ROOT, "policies", "admission"), str(out), pub=str(keys["cosign"]),
                               builder_id=BUILDER, **kw)
    docs = {}
    for path in sorted(out.glob("*.yaml")):
        docs[path.name] = [d for d in yaml.safe_load_all(path.read_text()) if d]
    return docs


def policies(docs):
    return {d["metadata"]["name"]: d for items in docs.values() for d in items if d["kind"] == "ClusterPolicy"}


def test_renders_valid_yaml_without_placeholders(tmp_path, keys):
    docs = render(tmp_path, keys)
    assert set(docs) == {"00-trustline-system.yaml", "10-require-trustline-registry.yaml", "20-require-image-digest.yaml",
                         "30-verify-signature-and-evidence.yaml", "40-deny-blocklisted-digests.yaml"}
    for path in (tmp_path / "out").glob("*.yaml"):
        code = "\n".join(line for line in path.read_text().splitlines() if not line.strip().startswith("#"))
        assert not re.search(r"__[A-Z0-9_]+__", code)


def test_every_policy_enforces_and_excludes_the_same_namespaces(tmp_path, keys):
    for name, pol in policies(render(tmp_path, keys)).items():
        assert pol["spec"]["validationFailureAction"] == "Enforce", name
        for rule in pol["spec"]["rules"]:
            assert rule["match"]["any"][0]["resources"]["kinds"] == ["Pod"]
            if name != "trustline-require-builder-consensus":
                assert rule["exclude"]["any"][0]["resources"]["namespaces"] == EXCLUDED, (name, rule["name"])


def test_verify_policy_has_the_four_checks_with_the_lab_key(tmp_path, keys):
    pol = policies(render(tmp_path, keys))["trustline-verify-evidence"]
    rules = {r["name"]: r["verifyImages"][0] for r in pol["spec"]["rules"]}
    assert list(rules) == ["verify-signature", "verify-provenance", "verify-sbom", "verify-scan-summary"]
    assert pol["spec"]["failurePolicy"] == "Fail"
    sig = rules["verify-signature"]["attestors"][0]
    assert sig["count"] == 1 and sig["entries"][0]["keys"]["publicKeys"].strip() == FAKE_PEM.strip()
    assert sig["entries"][0]["keys"]["rekor"] == {"ignoreTlog": True}
    types = {name: v["attestations"][0]["type"] for name, v in rules.items() if "attestations" in v}
    assert types == {"verify-provenance": predicates.SLSA_PROVENANCE_V1, "verify-sbom": predicates.SBOM_CYCLONEDX,
                     "verify-scan-summary": predicates.SCAN_SUMMARY_V1}
    cond = rules["verify-provenance"]["attestations"][0]["conditions"][0]["all"][0]
    assert cond["key"] == "{{ runDetails.builder.id }}" and cond["value"] == BUILDER
    scan = rules["verify-scan-summary"]["attestations"][0]["conditions"][0]["all"][0]
    assert scan["key"] == "{{ vex.unjustified_critical }}" and scan["value"] == 0
    for v in rules.values():
        assert v["imageReferences"] == ["registry:5000/*"] and v["mutateDigest"] is False and v["verifyDigest"] is True


def test_previous_key_is_accepted_during_rotation(tmp_path, keys):
    pol = policies(render(tmp_path, keys, previous_pub=str(keys["previous"])))["trustline-verify-evidence"]
    entries = pol["spec"]["rules"][0]["verifyImages"][0]["attestors"][0]["entries"]
    assert [e["keys"]["publicKeys"].strip() for e in entries] == [FAKE_PEM.strip(), OTHER_PEM.strip()]


def test_rekor_mode_sets_url_instead_of_ignoring_the_log(tmp_path, keys):
    pol = policies(render(tmp_path, keys, rekor_url="http://rekor:3003", rekor_pubkey_file=str(keys["previous"])))
    rekor = pol["trustline-verify-evidence"]["spec"]["rules"][0]["verifyImages"][0]["attestors"][0]["entries"][0]["keys"]["rekor"]
    assert rekor["url"] == "http://rekor:3003" and "ignoreTlog" not in rekor


def test_consensus_policy_needs_both_builder_keys(tmp_path, keys):
    docs = render(tmp_path, keys, consensus_pubs=[str(keys["builder-a"]), str(keys["builder-b"])])
    pol = policies(docs)["trustline-require-builder-consensus"]
    att = pol["spec"]["rules"][0]["verifyImages"][0]["attestations"][0]
    assert att["type"] == predicates.BUILDER_CONSENSUS_V1
    assert att["attestors"][0]["count"] == 2 and len(att["attestors"][0]["entries"]) == 2
    assert pol["spec"]["rules"][0]["match"]["any"][0]["resources"]["namespaceSelector"]["matchLabels"] == {"trustline.lab/risk": "high"}
    assert "50-require-builder-consensus.yaml" not in render(tmp_path, keys)  # skipped without R3 keys


# The private-key header is assembled at runtime so secret scanners (Gitleaks/TruffleHog) do not flag this test.
PRIVATE_HEADER = "-----BEGIN " + "PRIVATE" + " KEY-----"


@pytest.mark.parametrize("bad", ["not a key", PRIVATE_HEADER + "\nAAAA\n" + PRIVATE_HEADER.replace("BEGIN", "END") + "\n"],
                         ids=["garbage", "private-key-header"])
def test_refuses_anything_but_a_public_key(tmp_path, bad):
    (tmp_path / "bad.pub").write_text(bad)
    with pytest.raises(ValueError):
        render_policies.render_all(os.path.join(ROOT, "policies", "admission"), str(tmp_path / "o"),
                                   pub=str(tmp_path / "bad.pub"), builder_id=BUILDER)


def test_blocklist_configmap_and_reporter_rbac_are_read_only(tmp_path, keys):
    items = render(tmp_path, keys)["00-trustline-system.yaml"]
    cm = next(d for d in items if d["kind"] == "ConfigMap")
    assert (cm["metadata"]["name"], cm["metadata"]["namespace"], cm["data"]["digests"]) == ("trustline-blocklist", "trustline-system", "[]")
    role = next(d for d in items if d["kind"] == "ClusterRole")
    verbs = {v for rule in role["rules"] for v in rule["verbs"]}
    assert verbs == {"get", "list", "watch"}


# ------------------------------------------------------------ the wildcard patterns mean what we think

@pytest.mark.parametrize("image,registry_ok,digest_ok", [
    ("registry:5000/vulnmart/api@sha256:" + "a" * 64, True, True),
    ("registry:5000/vulnmart/api:9c1e7b3", True, False),
    ("registry:5000.evil.example/vulnmart/api@sha256:" + "a" * 64, False, True),
    ("docker.io/library/nginx:1.27", False, False),
    ("evil/registry:5000/x@sha256:" + "a" * 64, False, True),
])
def test_image_patterns(image, registry_ok, digest_ok):
    # Kyverno wildcards: * = any characters. fnmatchcase follows the same rule for these patterns.
    assert fnmatch.fnmatchcase(image, "registry:5000/*") is registry_ok
    assert fnmatch.fnmatchcase(image, "*@sha256:*") is digest_ok


# ------------------------------------------------------------ one source of truth for names

def test_predicate_types_are_identical_everywhere():
    script = open(os.path.join(ROOT, "evidence", "sign-and-attest.sh")).read()
    for value in (predicates.SBOM_CYCLONEDX, predicates.SLSA_PROVENANCE_V1, predicates.SCAN_SUMMARY_V1, predicates.OPENVEX):
        assert f'"{value}"' in script
    template = open(os.path.join(ROOT, "policies", "admission", "30-verify-signature-and-evidence.yaml.tpl")).read()
    for value in (predicates.SBOM_CYCLONEDX, predicates.SLSA_PROVENANCE_V1, predicates.SCAN_SUMMARY_V1):
        assert f"type: {value}" in template


def test_kyverno_cli_test_suite_references_existing_files():
    suite = yaml.safe_load(open(os.path.join(ROOT, "policies", "admission", "tests", "kyverno-test.yaml")))
    base = os.path.join(ROOT, "policies", "admission", "tests")
    for rel in suite["policies"] + suite["resources"] + [suite["variables"]]:
        assert os.path.exists(os.path.join(base, rel)), rel
    resources = {d["metadata"]["name"] for d in yaml.safe_load_all(open(os.path.join(base, "resources.yaml"))) if d}
    for result in suite["results"]:
        assert set(result["resources"]) <= resources


def test_all_shell_scripts_have_valid_syntax():
    scripts = [p for p in glob.glob(os.path.join(ROOT, "**", "*.sh"), recursive=True) if "/.venv" not in p]
    assert len(scripts) >= 10
    import subprocess
    for path in scripts:
        result = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
        assert result.returncode == 0, f"{path}: {result.stderr}"
