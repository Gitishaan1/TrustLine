"""Blocklist helpers and block-digest.sh / unblock-digest.sh against a fake kubectl."""

import json
import os
import stat
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "infra", "scripts"))

import blocklist  # noqa: E402

D1 = "sha256:" + "1a" * 32
D2 = "sha256:" + "2b" * 32


def cm(digests=None, reasons=None):
    return {"data": {"digests": json.dumps(digests or []), "reasons": json.dumps(reasons or {})}}


def apply_patch(doc, ops):
    """Tiny JSON Patch (test/add only), enough for our patches; mirrors what the API server does."""
    for op in ops:
        parts = op["path"].strip("/").split("/")
        parent = doc
        for p in parts[:-1]:
            parent = parent[p]
        if op["op"] == "test" and parent.get(parts[-1]) != op["value"]:
            raise ValueError("test failed")
        if op["op"] == "add":
            parent[parts[-1]] = op["value"]
    return doc


def test_normalize_accepts_digest_or_reference():
    assert blocklist.normalize(D1) == D1
    assert blocklist.normalize(f"registry:5000/vulnmart/api@{D1}") == D1
    for bad in ("sha256:123", "registry:5000/vulnmart/api:latest", f"x{D1}"):
        with pytest.raises(ValueError):
            blocklist.normalize(bad)


def test_add_and_remove_keep_a_sorted_unique_list_with_reasons():
    doc = apply_patch(cm([D2]), blocklist.make_patch("add", D1, cm([D2]), "kill switch", "ws6"))
    assert json.loads(doc["data"]["digests"]) == sorted([D1, D2])
    assert json.loads(doc["data"]["reasons"])[D1]["reason"] == "kill switch"
    again = apply_patch(json.loads(json.dumps(doc)), blocklist.make_patch("add", D1, doc))
    assert json.loads(again["data"]["digests"]) == sorted([D1, D2])  # no duplicates
    removed = apply_patch(doc, blocklist.make_patch("remove", D1, doc))
    assert json.loads(removed["data"]["digests"]) == [D2] and D1 not in json.loads(removed["data"]["reasons"])


def test_patch_fails_if_someone_changed_the_list_meanwhile():
    patch = blocklist.make_patch("add", D1, cm([]))
    with pytest.raises(ValueError):
        apply_patch(cm([D2]), patch)  # the "test" operation protects the concurrent change


def test_malformed_configmap_is_refused():
    with pytest.raises(ValueError):
        blocklist.make_patch("add", D1, {"data": {"digests": '{"not": "a list"}'}})


def test_pods_using_finds_spec_and_status_digests():
    pods = {"items": [
        {"metadata": {"namespace": "vulnmart", "name": "api-1"}, "spec": {"containers": [{"image": f"registry:5000/vulnmart/api@{D1}"}]}},
        {"metadata": {"namespace": "vulnmart", "name": "web-1"}, "status": {"containerStatuses": [{"imageID": f"x@{D1}"}]}},
        {"metadata": {"namespace": "vulnmart", "name": "db-1"}, "spec": {"containers": [{"image": f"registry:5000/vulnmart/db@{D2}"}]}},
    ]}
    assert blocklist.pods_using(D1, pods) == ["vulnmart/api-1", "vulnmart/web-1"]


# ------------------------------------------------------------ the shell scripts

FAKE_KUBECTL = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]
args = [a for a in sys.argv[1:]]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
doc = json.load(open(state))
if "get" in args and "configmap" in args:
    if os.environ.get("FAKE_NO_CLUSTER"):
        sys.exit(1)
    print(json.dumps(doc["configmap"])); sys.exit(0)
if "get" in args and "pods" in args:
    print(json.dumps(doc["pods"])); sys.exit(0)
if "patch" in args:
    if doc.get("conflicts", 0) > 0:
        doc["conflicts"] -= 1; json.dump(doc, open(state, "w")); sys.exit(1)
    ops = json.loads(args[args.index("-p") + 1])
    target = doc["configmap"]
    for op in ops:
        parts = op["path"].strip("/").split("/")
        parent = target
        for p in parts[:-1]:
            parent = parent[p]
        if op["op"] == "test" and parent.get(parts[-1]) != op["value"]:
            sys.exit(1)
        if op["op"] == "add":
            parent[parts[-1]] = op["value"]
    json.dump(doc, open(state, "w")); sys.exit(0)
if "delete" in args:
    sys.exit(0)
sys.exit(2)
'''


@pytest.fixture
def cluster(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    kubectl = bin_dir / "kubectl"
    kubectl.write_text(FAKE_KUBECTL)
    kubectl.chmod(kubectl.stat().st_mode | stat.S_IEXEC)
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"configmap": cm(), "pods": {"items": [
        {"metadata": {"namespace": "vulnmart", "name": "api-1"}, "spec": {"containers": [{"image": f"registry:5000/vulnmart/api@{D1}"}]}}]}}))
    (tmp_path / "empty.env").write_text("")
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "TL_LOCAL_BIN": "0", "HOME": str(tmp_path), "FAKE_STATE": str(state),
           "FAKE_LOG": str(tmp_path / "kubectl.log"), "ENV_FILE": str(tmp_path / "empty.env"),
           "TRUSTLINE_EVENTS_DISABLED": "1", "TRUSTLINE_EVENT_SPOOL": str(tmp_path / "spool.jsonl")}
    return env, state, tmp_path


def run(env, script, *args):
    return subprocess.run(["bash", os.path.join(ROOT, "infra", "scripts", script), *args], env=env,
                          capture_output=True, text=True, timeout=60)


def digests(state):
    return json.loads(json.load(open(state))["configmap"]["data"]["digests"])


def test_block_then_unblock(cluster):
    env, state, tmp = cluster
    r = run(env, "block-digest.sh", D1, "--reason", "kill switch test")
    assert r.returncode == 0, r.stderr
    assert digests(state) == [D1]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["action"] == "add" and out["evicted"] == [] and out["elapsed_ms"] >= 0
    spooled = [json.loads(line) for line in open(tmp / "spool.jsonl")]
    assert spooled[0]["event_type"] == "policy_decision" and spooled[0]["payload"]["action"] == "blocklist-add"

    r = run(env, "unblock-digest.sh", f"registry:5000/vulnmart/api@{D1}")
    assert r.returncode == 0, r.stderr
    assert digests(state) == []


def test_evict_deletes_running_pods_with_that_digest(cluster):
    env, state, tmp = cluster
    r = run(env, "block-digest.sh", D1, "--evict")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1])["evicted"] == ["vulnmart/api-1"]
    assert any(line.startswith("--context kind-trustline -n vulnmart delete pod api-1") for line in open(tmp / "kubectl.log"))


def test_retries_when_the_blocklist_changes_concurrently(cluster):
    env, state, tmp = cluster
    doc = json.load(open(state))
    doc["conflicts"] = 2
    json.dump(doc, open(state, "w"))
    r = run(env, "block-digest.sh", D1)
    assert r.returncode == 0 and "retrying" in r.stderr
    assert digests(state) == [D1]


def test_bad_digest_and_missing_cluster_exit_codes(cluster):
    env, state, tmp = cluster
    assert run(env, "block-digest.sh", "latest").returncode == 2
    env["FAKE_NO_CLUSTER"] = "1"
    assert run(env, "block-digest.sh", D1).returncode == 3
