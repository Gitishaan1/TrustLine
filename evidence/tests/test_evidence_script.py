"""Runs evidence/sign-and-attest.sh end to end with stand-in cosign and syft programs.

The stand-ins record how they were called and write the files the real tools
would write. This checks the script's logic (order of steps, flags, files,
events, error handling) without Docker or a registry. The real tools are
exercised on the lab machine (docs/ws4/evidence/).
"""

import json
import os
import re
import stat
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from test_evidence_events import FakeControlPlane, control_plane  # noqa: E402,F401  (pytest fixture)

from trustline_evidence import predicates  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPT = os.path.join(ROOT, "evidence", "sign-and-attest.sh")
DIGEST = "sha256:" + "5e" * 32
IMAGE = f"registry:5000/vulnmart/api@{DIGEST}"
COMMIT = "9c1e7b3d5a604f2a9c1e7b3d5a604f2a9c1e7b3d"

FAKE_COSIGN = """#!/bin/sh
echo "cosign $*" >> "$FAKE_LOG"
case "$1" in verify) echo '[]' ;; esac
[ "$1" = "sign" ] && [ -n "$FAKE_COSIGN_FAIL" ] && exit 1
exit 0
"""
FAKE_SYFT = """#!/bin/sh
echo "syft $*" >> "$FAKE_LOG"
for a in "$@"; do case "$a" in cyclonedx-json@1.5=*) out="${a#cyclonedx-json@1.5=}" ;; esac; done
printf '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"requests","purl":"pkg:pypi/requests@2.25.0"}]}' > "$out"
"""


def _exe(path, text):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def env(tmp_path, control_plane):  # noqa: F811
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _exe(bin_dir / "cosign", FAKE_COSIGN)
    _exe(bin_dir / "syft", FAKE_SYFT)
    (tmp_path / "cosign.key").write_text("FAKE PRIVATE KEY (test only)\n")
    (tmp_path / "cosign.pub").write_text("-----BEGIN PUBLIC KEY-----\nFAKE\n-----END PUBLIC KEY-----\n")
    (tmp_path / "empty.env").write_text("")
    return {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "TL_LOCAL_BIN": "0",  # only the fake tools, never infra/.bin
        "HOME": str(tmp_path),
        "ENV_FILE": str(tmp_path / "empty.env"),
        "FAKE_LOG": str(tmp_path / "calls.log"),
        "COSIGN_KEY_REF": str(tmp_path / "cosign.key"),
        "COSIGN_PUB_PATH": str(tmp_path / "cosign.pub"),
        "COSIGN_PASSWORD": "lab-test",
        "ALLOW_MOCK_SCAN": "1",
        "GITHUB_SHA": COMMIT,
        "GITHUB_REPOSITORY": "group/trustline",
        "GITHUB_RUN_ID": "77",
        "TRUSTLINE_BUILDER_ID": "https://trustline.lab/builders/ws3-secure-pipeline/v1",
        "TRUSTLINE_API_URL": control_plane,
        "TRUSTLINE_API_TOKEN": "lab-test-token",
        "EVIDENCE_OUT_DIR": str(tmp_path / "out"),
        "REGISTRY_PUSH_USER": "ci-pusher",
        "REGISTRY_PUSH_PASSWORD": "lab-test",
    }


def run(env, *args):
    return subprocess.run(["bash", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=60)


def calls(env):
    return open(env["FAKE_LOG"]).read().splitlines()


def test_full_run_signs_attests_verifies_and_reports(env, tmp_path):
    result = run(env, IMAGE)
    assert result.returncode == 0, result.stderr
    out = tmp_path / "out" / DIGEST.split(":")[1]
    for name in ("sbom.cdx.json", "provenance.json", "scan-summary.json", "evidence-summary.json"):
        assert (out / name).exists(), name

    log = calls(env)
    order = [line.split()[1] for line in log]
    assert order[:2] == ["scan", "sign"]  # syft first, then cosign sign
    assert order.count("attest") == 3 and order.count("verify-attestation") == 3
    attested_types = [re.search(r"--type (\S+)", line).group(1) for line in log if line.startswith("cosign attest")]
    assert attested_types == [predicates.SBOM_CYCLONEDX, predicates.SLSA_PROVENANCE_V1, predicates.SCAN_SUMMARY_V1]
    sign_line = next(line for line in log if line.startswith("cosign sign"))
    assert "--tlog-upload=false" in sign_line and "--allow-http-registry" in sign_line
    assert all(line.endswith(IMAGE) for line in log if line.startswith("cosign"))

    sent = [body["event_type"] for _, _, body in FakeControlPlane.received]
    assert sent == ["sbom_published", "attestation_published", "attestation_published",
                    "attestation_published", "artifact_signed"]
    assert all(body["subject"] == {"type": "artifact", "id": DIGEST} for _, _, body in FakeControlPlane.received)
    assert json.loads((out / "scan-summary.json").read_text())["vex"]["unjustified_critical"] == 0


def test_vex_statements_add_a_fourth_attestation(env, tmp_path):
    statements = tmp_path / "vex.json"
    statements.write_text(json.dumps([{"vulnerability": "CVE-1", "status": "fixed"}]))
    env["VEX_STATEMENTS_FILE"] = str(statements)
    assert run(env, IMAGE).returncode == 0
    assert sum(predicates.OPENVEX in line for line in calls(env) if line.startswith("cosign attest")) == 1


def test_localhost_access_keeps_canonical_name_in_documents(env, tmp_path):
    env["REGISTRY_ACCESS_URL"] = "localhost:5000"
    result = run(env, f"localhost:5000/vulnmart/api@{DIGEST}")
    assert result.returncode == 0, result.stderr
    sign_line = next(line for line in calls(env) if line.startswith("cosign sign"))
    assert "--sign-container-identity=registry:5000/vulnmart/api" in sign_line
    summary = json.loads((tmp_path / "out" / DIGEST.split(":")[1] / "scan-summary.json").read_text())
    assert summary["image"] == IMAGE


@pytest.mark.parametrize("ref", ["registry:5000/vulnmart/api:latest", f"docker.io/library/nginx@{DIGEST}"])
def test_refuses_tags_and_foreign_registries(env, ref):
    result = run(env, ref)
    assert result.returncode == 2
    assert not os.path.exists(env["FAKE_LOG"])  # nothing was signed


def test_missing_scan_summary_is_an_error_outside_mock_mode(env):
    env["ALLOW_MOCK_SCAN"] = "0"
    result = run(env, IMAGE)
    assert result.returncode == 2 and "SCAN_SUMMARY_FILE" in result.stderr


def test_signing_failure_stops_before_events(env):
    env["FAKE_COSIGN_FAIL"] = "1"
    result = run(env, IMAGE)
    assert result.returncode == 4
    assert FakeControlPlane.received == []


def test_missing_tool_exit_code(env, tmp_path):
    os.remove(tmp_path / "bin" / "syft")
    env["PATH"] = f"{tmp_path / 'bin'}:/usr/bin:/bin"
    assert run(env, IMAGE).returncode == 3


def test_password_never_appears_in_output(env):
    result = run(env, IMAGE)
    assert "lab-test" not in result.stdout + result.stderr.replace("lab-test-token", "")
    assert "lab-test-token" not in result.stdout + result.stderr
