"""Provenance, scan summary, VEX and SBOM documents."""

import pytest

from trustline_evidence.provenance import DEFAULT_LOCAL_BUILDER, build_provenance, provenance_from_env
from trustline_evidence.refs import parse_image_ref
from trustline_evidence.sbom import sbom_stats
from trustline_evidence.scan_summary import enrich_scan_summary, mock_scan_summary, validate_scan_summary
from trustline_evidence.vex import build_openvex, status_for

IMAGE = parse_image_ref("registry:5000/vulnmart/api@sha256:" + "cd" * 32)
OTHER = parse_image_ref("registry:5000/vulnmart/api@sha256:" + "ef" * 32)
COMMIT = "9c1e7b3d5a604f2a9c1e7b3d5a604f2a9c1e7b3d"


# ------------------------------------------------------------ provenance

def test_provenance_has_builder_and_source():
    p = build_provenance(builder_id="https://trustline.lab/builders/ws3-secure-pipeline/v1",
                         source_repo="group/repo", commit=COMMIT, run_id="42")
    assert p["runDetails"]["builder"]["id"] == "https://trustline.lab/builders/ws3-secure-pipeline/v1"
    assert p["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] == COMMIT
    assert p["runDetails"]["metadata"]["invocationId"].endswith("/actions/runs/42")
    assert p["buildDefinition"]["internalParameters"]["pipeline_run_id"] == "42"


@pytest.mark.parametrize("kwargs", [
    {"builder_id": "http://insecure", "source_repo": "g/r", "commit": COMMIT},
    {"builder_id": "https://b", "source_repo": "norepo", "commit": COMMIT},
    {"builder_id": "https://b", "source_repo": "g/r", "commit": "not-a-sha"},
    {"builder_id": "https://b", "source_repo": "g/r", "commit": COMMIT, "started_on": "yesterday"},
])
def test_provenance_rejects_bad_input(kwargs):
    with pytest.raises(ValueError):
        build_provenance(**kwargs)


def test_provenance_from_github_env():
    env = {"TRUSTLINE_BUILDER_ID": "https://trustline.lab/builders/ws3-secure-pipeline/v1",
           "GITHUB_REPOSITORY": "group/trustline", "GITHUB_SHA": COMMIT.upper(), "GITHUB_REF": "refs/heads/main",
           "GITHUB_WORKFLOW_REF": "group/trustline/.github/workflows/secure-pipeline.yml@refs/heads/main",
           "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "2"}
    p = provenance_from_env(env)
    assert p["buildDefinition"]["externalParameters"]["workflow"]["path"] == ".github/workflows/secure-pipeline.yml"
    assert p["runDetails"]["metadata"]["invocationId"].endswith("/runs/7/attempts/2")


def test_local_builds_use_a_builder_id_admission_does_not_trust():
    p = provenance_from_env({"GITHUB_SHA": COMMIT})
    assert p["runDetails"]["builder"]["id"] == DEFAULT_LOCAL_BUILDER


# ------------------------------------------------------------ VEX

def test_openvex_document_shape():
    doc = build_openvex(IMAGE, [{"vulnerability": "CVE-2020-14343", "status": "not_affected",
                                 "justification": "vulnerable_code_not_in_execute_path"}])
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert doc["statements"][0]["products"][0]["@id"] == IMAGE.purl
    assert status_for(doc, "CVE-2020-14343", IMAGE.digest_hex) == "not_affected"
    assert status_for(doc, "CVE-2020-14343", OTHER.digest_hex) is None  # a VEX for one image does not clear another


@pytest.mark.parametrize("stmt", [
    {"vulnerability": "CVE-1", "status": "not_affected"},              # no justification
    {"vulnerability": "CVE-1", "status": "affected"},                  # no action statement
    {"vulnerability": "CVE-1", "status": "maybe"},                     # unknown status
    {"status": "fixed"},                                               # no vulnerability
])
def test_openvex_rejects_incomplete_statements(stmt):
    with pytest.raises(ValueError):
        build_openvex(IMAGE, [stmt])


def test_last_vex_statement_wins():
    doc = build_openvex(IMAGE, [
        {"vulnerability": "CVE-1", "status": "not_affected", "justification": "component_not_present"},
        {"vulnerability": "CVE-1", "status": "affected", "action_statement": "upgrade"},
    ])
    assert status_for(doc, "CVE-1", IMAGE.digest_hex) == "affected"


# ------------------------------------------------------------ scan summary

def test_clean_scan_has_zero_unjustified_criticals():
    s = enrich_scan_summary(mock_scan_summary("r1"), IMAGE)
    assert s["vex"]["unjustified_critical"] == 0
    assert s["image"] == IMAGE.canonical


def test_critical_without_vex_is_unjustified():
    s = enrich_scan_summary(mock_scan_summary("r1", {"critical": 1}, ["CVE-1"]), IMAGE)
    assert s["vex"]["unjustified_critical"] == 1


def test_vex_justifies_only_matching_critical_cves():
    vex = build_openvex(IMAGE, [{"vulnerability": "CVE-1", "status": "not_affected",
                                 "justification": "vulnerable_code_not_present"}])
    s = enrich_scan_summary(mock_scan_summary("r1", {"critical": 2}, ["CVE-1", "CVE-2"]), IMAGE, vex)
    assert s["vex"] == {"applied": True, "document_id": vex["@id"], "justified_critical": 1,
                        "justified_cves": ["CVE-1"], "unjustified_critical": 1}


def test_critical_without_cve_id_can_never_be_justified():
    vex = build_openvex(IMAGE, [{"vulnerability": "CVE-1", "status": "fixed"}])
    s = enrich_scan_summary(mock_scan_summary("r1", {"critical": 2}, ["CVE-1"]), IMAGE, vex)
    assert s["vex"]["unjustified_critical"] == 1


def test_vex_for_another_image_does_not_help():
    vex = build_openvex(OTHER, [{"vulnerability": "CVE-1", "status": "fixed"}])
    s = enrich_scan_summary(mock_scan_summary("r1", {"critical": 1}, ["CVE-1"]), IMAGE, vex)
    assert s["vex"]["unjustified_critical"] == 1


@pytest.mark.parametrize("change", [
    {"tools": []},
    {"counts": {"critical": -1, "high": 0, "medium": 0, "low": 0, "info": 0}},
    {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0}},
    {"counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "urgent": 1}},
    {"pipeline_run_id": ""},
    {"gate_result": "ok"},
    {"critical_cves": "CVE-1"},
])
def test_scan_summary_validation(change):
    doc = mock_scan_summary("r1")
    doc.update(change)
    assert validate_scan_summary(doc)
    with pytest.raises(ValueError):
        enrich_scan_summary(doc, IMAGE)


# ------------------------------------------------------------ SBOM

def test_sbom_stats_counts_nested_components():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "a", "purl": "pkg:pypi/a@1", "components": [{"name": "a-sub", "purl": "pkg:pypi/b@1"}]},
        {"name": "debian"},
    ]}
    assert sbom_stats(doc)["component_count"] == 3
    assert sbom_stats(doc)["components_with_purl"] == 2


def test_sbom_stats_rejects_other_formats():
    with pytest.raises(ValueError):
        sbom_stats({"spdxVersion": "SPDX-2.3"})
