"""A15 (model file), A13 (rogue builder) and A09 (tag overwrite) end to end."""
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from framework import runner
from framework.card import load_all_cards
from framework.config import load_config
from tests.conftest import ROOT

REPO = os.environ.get("TRUSTLINE_REPO", "")


def run(cfg, attack, mode, **params):
    return runner.run_attack(load_all_cards(ROOT / "cards")[attack], cfg, mode=mode, params=params, timeout=5)


# ------------------------------------------------------------------ A15 (needs nothing else)
def test_a15_model_attack(lab):
    cfg, cp, ls = lab
    base = run(cfg, "A15", "baseline")
    assert base["outcome"] == "missed" and base["effect_occurred"]
    assert base["observations"]["clean_model_loaded"] is True
    prot = run(cfg, "A15", "protected")
    assert prot["outcome"] == "prevented" and prot["prevention_verified"] is True
    assert prot["alert_seen"] and "model scanner" in prot["blocked_by"]
    assert prot["observations"]["clean_model_loaded"] is True       # the defence has no false positive here


# ------------------------------------------------------------------ A13 (needs the TrustLine repo)
@pytest.mark.skipif(not REPO, reason="set TRUSTLINE_REPO to the path of the TrustLine repo")
def test_a13_rogue_builder(lab):
    cfg, cp, ls = lab
    cfg = load_config({**_env(cfg), "TRUSTLINE_REPO": REPO})
    base = run(cfg, "A13", "baseline")
    assert base["outcome"] == "missed" and base["effect_occurred"]
    prot = run(cfg, "A13", "protected")
    assert prot["outcome"] == "prevented" and prot["alert_seen"] and prot["prevention_verified"] is True
    colluding = run(cfg, "A13", "protected", collude="true")
    assert colluding["outcome"] == "missed"        # known limit: two rogue builders agree with each other


def _env(cfg):
    return {"TRUSTLINE_API_URL": cfg.api_url, "ATTACK_LISTENER_URL": cfg.listener_url,
            "ATTACK_LAB_RESULTS": str(cfg.results_dir), "ATTACK_POLL_INTERVAL": "0.1"}


# ------------------------------------------------------------------ A09 (needs WS4's guard + its dependencies)
GUARD_PYTHON = os.environ.get("GUARD_PYTHON", "")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(not (REPO and GUARD_PYTHON), reason="set TRUSTLINE_REPO and GUARD_PYTHON (python with fastapi, httpx, uvicorn)")
def test_a09_tag_overwrite(lab):
    from testenv import fake_oci_registry as oci
    cfg, cp, ls = lab
    backend = oci.make_server(port=0)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    guard_port = _free_port()
    guard_dir = Path(REPO) / "registry-admission" / "registry-guard"
    env = {**os.environ, "ZOT_URL": f"http://127.0.0.1:{backend.server_address[1]}",
           "TRUSTLINE_API_URL": cfg.api_url, "TRUSTLINE_API_TOKEN": "lab",
           "PYTHONPATH": os.pathsep.join([str(guard_dir), str(Path(REPO) / "evidence")])}
    proc = subprocess.Popen([GUARD_PYTHON, "-m", "uvicorn", "registry_guard.main:app", "--port", str(guard_port)],
                            cwd=guard_dir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{guard_port}/health", timeout=1)
                break
            except OSError:
                time.sleep(0.3)
        cfg2 = load_config({**_env(cfg),
                            "ATTACK_UNPROTECTED_REGISTRY_URL": f"http://127.0.0.1:{backend.server_address[1]}",
                            "ATTACK_PROTECTED_REGISTRY_URL": f"http://127.0.0.1:{guard_port}"})
        base = run(cfg2, "A09", "baseline")
        assert base["outcome"] == "missed" and base["effect_occurred"], base
        prot = run(cfg2, "A09", "protected")
        assert prot["outcome"] == "prevented" and prot["prevention_verified"] is True, prot
        assert prot["alert_seen"] and "immutable" in prot["blocked_by"]
        denied = run(cfg2, "A09", "protected", tag="latest")
        assert denied["outcome"] == "prevented" and "not allowed" in denied["blocked_by"]
    finally:
        proc.terminate()
        backend.shutdown()


# ------------------------------------------------------------------ A12 (needs strace, nothing else)
import shutil as _shutil


@pytest.mark.skipif(not _shutil.which("strace"), reason="strace not installed (sudo apt install strace)")
def test_a12_build_exfiltration(lab):
    cfg, cp, ls = lab
    base = run(cfg, "A12", "baseline")
    assert base["outcome"] == "missed" and base["effect_occurred"], base
    prot = run(cfg, "A12", "protected")
    assert prot["outcome"] == "detected", prot
    obs = prot["observations"]
    assert obs["clean_false_positive"] is False                  # clean builds raise no alert
    assert obs["recorder_verdict"] == "alert" and obs["honeytoken_alerts"] == 1
    assert any("watch" in d and ".aws/credentials" in d for d in obs["recorder_deviations"])
    assert any("connect" in d for d in obs["recorder_deviations"])
    producers = {e["producer"] for e in cp.state.events}
    assert {"ws6-flight-recorder", "ws6-honeytoken"} <= producers