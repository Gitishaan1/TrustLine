"""R3: OCI parsing, comparison score, tampering, consensus, and the demo script."""

import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(__file__)
R3_DIR = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, R3_DIR)
sys.path.insert(0, os.path.abspath(os.path.join(R3_DIR, "..", "..", "evidence")))

from r3 import consensus  # noqa: E402
from r3.__main__ import SAMPLE_FILES  # noqa: E402
from r3.compare import compare_layouts, to_markdown  # noqa: E402
from r3.oci import Layout, filesystem, make_layer, synth_image  # noqa: E402
from r3.tamper import MARKER_PATH, tamper  # noqa: E402
from trustline_evidence import events  # noqa: E402


def test_same_input_gives_same_digest_and_roundtrips_through_tar(tmp_path):
    a, b = synth_image(SAMPLE_FILES), synth_image(SAMPLE_FILES)
    assert a.image_digest == b.image_digest
    a.write_tar(str(tmp_path / "a.tar"))
    again = Layout.from_tar(str(tmp_path / "a.tar"))
    assert again.image_digest == a.image_digest
    assert set(filesystem(again)) == set(SAMPLE_FILES)
    a.write_tar(str(tmp_path / "a2.tar"))
    assert (tmp_path / "a.tar").read_bytes() == (tmp_path / "a2.tar").read_bytes()  # tar writer is deterministic


def test_identical_builds_score_100_bit_for_bit():
    r = compare_layouts(synth_image(SAMPLE_FILES), synth_image(SAMPLE_FILES))
    assert r["bit_for_bit"] and r["reproducibility_score"] == 100.0 and r["verdict"] == "reproducible"


def test_timestamp_only_difference_keeps_score_but_not_digest():
    r = compare_layouts(synth_image(SAMPLE_FILES), synth_image(SAMPLE_FILES, layer_mtime=1767225600))
    assert not r["bit_for_bit"]
    assert r["reproducibility_score"] == 100.0 and r["verdict"] == "same-files"
    assert r["timestamp_only_differences"] == len(SAMPLE_FILES)


def test_changed_file_lowers_score():
    changed = dict(SAMPLE_FILES, **{"/app/main.py": b"print('different')\n"})
    r = compare_layouts(synth_image(SAMPLE_FILES), synth_image(changed))
    assert r["verdict"] == "different"
    assert r["reproducibility_score"] == round(100 * 2 / 3, 2)
    assert r["files_changed"] == [{"path": "/app/main.py", "differs_in": ["sha256"]}]


def test_mode_change_is_detected():
    changed = dict(SAMPLE_FILES, **{"/app/main.py": (SAMPLE_FILES["/app/main.py"], 0o4755)})  # setuid!
    r = compare_layouts(synth_image(SAMPLE_FILES), synth_image(changed))
    assert r["files_changed"][0]["differs_in"] == ["mode"]


def test_tampered_builder_adds_marker_and_changes_digest():
    honest = synth_image(SAMPLE_FILES)
    evil = tamper(honest)
    assert evil.image_digest != honest.image_digest
    assert honest.image_digest == synth_image(SAMPLE_FILES).image_digest  # input not modified
    assert MARKER_PATH in filesystem(evil)
    assert len(evil.config()["rootfs"]["diff_ids"]) == len(evil.manifest()["layers"]) == 2
    r = compare_layouts(evil, honest, name_a="evil", name_b="honest")
    assert r["files_only_in"]["evil"] == [MARKER_PATH]
    assert r["reproducibility_score"] < 100
    assert MARKER_PATH in to_markdown(r)


def test_tamper_through_nested_index(tmp_path):
    honest = synth_image(SAMPLE_FILES)
    manifest_desc = dict(honest.index["manifests"][0], platform={"os": "linux", "architecture": "amd64"})
    nested = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [manifest_desc]}
    from r3.oci import canonical_json, sha256
    nb = canonical_json(nested)
    honest.blobs[sha256(nb)] = nb
    honest.index = {"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json",
                                                       "digest": sha256(nb), "size": len(nb)}]}
    evil = tamper(honest)
    assert evil.image_digest != honest.image_digest and MARKER_PATH in filesystem(evil)


def test_whiteouts_remove_files_from_lower_layers():
    from r3.oci import canonical_json, sha256
    image = synth_image(SAMPLE_FILES)
    blob, _ = make_layer({"/app/.wh.main.py": b""})  # OCI way to say "main.py was deleted in this layer"
    manifest = image.manifest()
    manifest["layers"].append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                               "digest": sha256(blob), "size": len(blob)})
    mb = canonical_json(manifest)
    image.blobs.update({sha256(blob): blob, sha256(mb): mb})
    image.index["manifests"][0] = {"mediaType": manifest["mediaType"], "digest": sha256(mb), "size": len(mb)}
    assert "/app/main.py" not in filesystem(image)
    assert "/app/run" in filesystem(image)


def test_consensus_needs_two_distinct_matching_builders():
    d, x = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    assert consensus.decide(d, [{"builder_id": "A", "digest": d}, {"builder_id": "B", "digest": d}])["result"] == "pass"
    assert consensus.decide(d, [{"builder_id": "A", "digest": d}, {"builder_id": "A", "digest": d}])["result"] == "fail"
    fail = consensus.decide(d, [{"builder_id": "A", "digest": d}, {"builder_id": "B", "digest": x}])
    assert fail["result"] == "fail" and fail["disagreeing_builders"] == ["B"]
    assert events.validate_event(consensus.disagreement_finding_event(fail, commit="9c1e7b3")) == []


def test_builder_predicate_matched_flag():
    d = "sha256:" + "a" * 64
    p = consensus.builder_predicate(builder_id="https://b", candidate_digest=d, rebuilt_digest=d,
                                    source_repo="g/r", commit="9c1e7b3", reproducibility_score=100.0)
    assert p["matched"] is True


def test_synthetic_demo_runs_end_to_end(tmp_path):
    env = dict(os.environ, ENV_FILE=str(tmp_path / "none.env"), TRUSTLINE_EVENTS_DISABLED="1",
               R3_RESULTS_DIR=str(tmp_path / "results"))
    (tmp_path / "none.env").write_text("")
    result = subprocess.run(["bash", os.path.join(R3_DIR, "demo.sh"), "--synthetic"], env=env,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "consensus: PASS" in result.stdout and "consensus: FAIL -> tampered image" in result.stdout
    [out_dir] = os.listdir(tmp_path / "results")
    report = json.load(open(tmp_path / "results" / out_dir / "consensus.json"))
    assert (tmp_path / "results" / out_dir / "compare-builder-a-tampered-vs-builder-b.md").exists()
    assert report["result"] == "fail" and report["finding_event"]["status"] == "disabled"
