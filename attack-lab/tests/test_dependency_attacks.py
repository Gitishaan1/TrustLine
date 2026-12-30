"""A01-A04 against WS2's REAL firewall.

Needs the firewall installed. Set DEPFW_BIN (path to the `depfw` program) and DEPFW_DIR
(its folder) or these tests are skipped. They use fixed lab ports: 9100 fake registry,
8000 mock control plane, 9999 listener, 8100-8103 firewall; the tests skip if any is busy.
"""
import os
import socket
import subprocess
import threading
import time
import urllib.request

import pytest

from fake_upstream import server as fu
from framework import runner
from framework.card import load_all_cards
from framework.config import load_config
from listener import listener as listener_mod
from mock import mock_control_plane as cp_mod
from tests.conftest import ROOT

DEPFW_BIN = os.environ.get("DEPFW_BIN")
DEPFW_DIR = os.environ.get("DEPFW_DIR")
pytestmark = pytest.mark.skipif(not (DEPFW_BIN and DEPFW_DIR), reason="set DEPFW_BIN and DEPFW_DIR to run")


def _busy(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    for port in (9100, 8000, 9999, 8100, 8101):
        if _busy(port):
            pytest.skip(f"port {port} is busy")
    os.environ["TRUSTLINE_LAB"] = "1"
    servers = [fu.make_server(port=9100), cp_mod.make_server(port=8000), listener_mod.make_server(port=9999)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    data = tmp_path_factory.mktemp("depfw")
    env = {**os.environ, "TRUSTLINE_API_URL": "http://127.0.0.1:8000", "TRUSTLINE_API_TOKEN": "lab",
           "DEPFW_ADMIN_TOKEN": "lab"}
    policy = (ROOT / "testenv" / "depfw-policy.yaml").read_text().replace("/tmp/attack-lab-depfw-data", str(data / "d")) \
        .replace("/tmp/attack-lab-depfw-internal", str(data / "i"))
    (data / "policy.yaml").write_text(policy)
    proc = subprocess.Popen([DEPFW_BIN, "serve", "--host", "127.0.0.1", "--policy", str(data / "policy.yaml")],
                            cwd=DEPFW_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:8100/health", timeout=1)
            break
        except OSError:
            time.sleep(0.5)
    else:
        proc.kill()
        pytest.skip("firewall did not start")
    cfg = load_config({"ATTACK_LAB_RESULTS": str(data / "results"), "ATTACK_POLL_INTERVAL": "0.3"})
    yield cfg
    proc.terminate()
    for s in servers:
        s.shutdown()


def run(cfg, attack, mode, **params):
    card = load_all_cards(ROOT / "cards")[attack]
    return runner.run_attack(card, cfg, mode=mode, params=params, timeout=6)


@pytest.mark.parametrize("attack", ["A01", "A02", "A03", "A04"])
def test_attack_works_without_defence_and_is_stopped_by_the_firewall(lab, attack):
    baseline = run(lab, attack, "baseline")
    assert baseline["outcome"] == "missed" and baseline["effect_occurred"], baseline
    protected = run(lab, attack, "protected")
    assert protected["outcome"] == "prevented", protected
    assert protected["prevention_verified"] is True
    assert protected["alert_seen"], "the firewall should also have reported the block"
    assert protected["blocked_by"]


def test_a04_cooldown_makes_pip_fall_back_to_the_benign_version(lab):
    r = run(lab, "A04", "protected", age_days="2")
    assert r["outcome"] == "prevented"
    assert "cooldown" in r["blocked_by"] and r["observations"]["installed"][0][1] == "1.0.0"
