import base64
import io
import json
import tarfile
import threading
import urllib.request

import pytest

from fake_upstream import server as fu
from framework import events, packages
from framework.attack_base import Context
from framework.card import load_all_cards
from framework.config import load_config
from tests.conftest import ROOT


def test_sdist_is_deterministic_and_contains_the_payload(monkeypatch):
    cfg = load_config({})
    ctx = Context(load_all_cards(ROOT / "cards")["A03"], cfg, "abcdef12-0000-0000-0000-000000000000", "protected", {})
    a = packages.payload_package(ctx, "demo-pkg", "1.0.0")
    b = packages.payload_package(ctx, "demo-pkg", "1.0.0")
    assert a.data == b.data and a.filename == "demo_pkg-1.0.0.tar.gz"
    with tarfile.open(fileobj=io.BytesIO(a.data)) as tar:
        setup_py = tar.extractfile("demo_pkg-1.0.0/setup.py").read().decode()
    assert "trustline-marker-A03" in setup_py and "beacon?attack=A03" in setup_py
    # the payload does nothing else: no shell, no subprocess, no file other than the marker
    assert "subprocess" not in setup_py and "os.system" not in setup_py


@pytest.fixture
def registry():
    server = fu.make_server(port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    yield base, server
    server.shutdown()


def _post(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"}, "POST")
    return urllib.request.urlopen(req)


def test_fake_registry_serves_html_and_pep691_json(registry):
    base, server = registry
    pkg = packages.build_sdist("demo-pkg", "1.0.0")
    _post(base + "/admin/publish", {"name": "demo-pkg", "version": "1.0.0", "filename": pkg.filename,
                                    "content_b64": base64.b64encode(pkg.data).decode(),
                                    "upload_time": "2026-01-01T00:00:00Z"})
    html = urllib.request.urlopen(base + "/simple/demo_pkg/").read().decode()
    assert "demo_pkg-1.0.0.tar.gz#sha256=" + pkg.sha256 in html
    req = urllib.request.Request(base + "/simple/demo-pkg/", headers={"Accept": fu.JSON_TYPE})
    data = json.load(urllib.request.urlopen(req))
    f = data["files"][0]
    assert f["upload-time"] == "2026-01-01T00:00:00Z" and f["hashes"]["sha256"] == pkg.sha256
    assert urllib.request.urlopen(base + f["url"]).read() == pkg.data
    _post(base + "/admin/remove", {"name": "demo-pkg"})
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(base + "/simple/demo-pkg/")


def test_allow_decisions_are_not_detections():
    detection = {"event_types": ["package_decision"],
                 "match": {"subject_contains": "pkg-1", "payload_exclude": {"decision": ["allow"]}}}
    since = events.parse_iso("2026-01-01T00:00:00Z")
    base = {"event_type": "package_decision", "timestamp": "2026-01-01T00:00:05Z", "producer": "ws2-depfw",
            "subject": {"type": "package", "id": "pkg:pypi/pkg-1@1.0"}}
    allow = {**base, "payload": {"decision": "allow"}}
    quarantine = {**base, "payload": {"decision": "quarantine"}}
    assert not events.event_matches(allow, detection, {}, since)
    assert events.event_matches(quarantine, detection, {}, since)
