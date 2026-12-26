"""Lab port layout (integration guide section 5.3): one depfw process, four ports.

    8100 admin API   8101 PyPI proxy   8102 npm proxy   8103 Go proxy

The tests talk to PortRouter exactly as uvicorn does: the port in the request URL is the
local port the request arrived on.
"""
import hashlib

import httpx
import pytest
from conftest import ADMIN, base_policy
from fastapi.testclient import TestClient

from depfw.config import policy_from_dict
from depfw.server import create_port_router


@pytest.fixture
def lab(tmp_path, registry, monkeypatch):
    monkeypatch.setenv("DEPFW_ADMIN_TOKEN", "test-token")
    router = create_port_router(policy_from_dict(base_policy(tmp_path), base_dir=tmp_path),
                                transport=httpx.MockTransport(registry.handler))
    clients = {}

    def client(port: int) -> TestClient:
        if port not in clients:
            clients[port] = TestClient(router, base_url=f"http://depfw:{port}")
            clients[port].__enter__()
        return clients[port]
    yield client
    for c in clients.values():
        c.__exit__(None, None, None)


def test_admin_port_8100(lab):
    c = lab(8100)
    assert c.get("/health").json()["status"] == "ok"
    assert c.get("/api/quarantine").status_code == 200
    assert c.get("/simple/").status_code == 404           # no proxy routes on the admin port


def test_pypi_port_8101(lab, registry):
    for i, v in enumerate(("1.0.0", "1.1.0")):
        registry.add_pypi("tinylib", v, days_old=600 - i * 10)
    c = lab(8101)
    page = c.get("/simple/tinylib/").text
    assert "http://depfw:8101/files/" in page
    sha = hashlib.sha256(registry.pypi["tinylib"][1]["data"]).hexdigest()
    assert c.get(f"/files/{sha}/tinylib-1.1.0-py3-none-any.whl").status_code == 200
    r = c.get("/simple/TinyLib/", follow_redirects=False)
    assert r.status_code == 301 and r.headers["location"] == "http://depfw:8101/simple/tinylib/"
    assert c.get("/health").status_code == 404 and c.get("/api/events").status_code == 404


def test_npm_port_8102(lab, registry):
    for i, v in enumerate(("1.0.0", "1.1.0")):
        registry.add_npm("tinyjs", v, days_old=600 - i * 10)
    c = lab(8102)
    doc = c.get("/tinyjs").json()
    assert doc["versions"]["1.1.0"]["dist"]["tarball"] == "http://depfw:8102/tinyjs/-/tinyjs-1.1.0.tgz"
    assert c.get("/tinyjs/-/tinyjs-1.1.0.tgz").status_code == 200


def test_go_port_8103(lab, registry):
    registry.add_go("github.com/acme/lib", "v1.0.0", days_old=400)
    c = lab(8103)
    assert c.get("/github.com/acme/lib/@v/list").text.split() == ["v1.0.0"]
    assert c.get("/github.com/acme/lib/@v/v1.0.0.zip").status_code == 200


def test_ports_share_one_firewall(lab, registry):
    for i, v in enumerate(("1.0.0", "1.1.0")):
        registry.add_npm("tinyjs", v, days_old=600 - i * 10)
    assert lab(8102).get("/tinyjs").status_code == 200
    lab(8100).post("/admin/quarantine", json={"purl": "pkg:npm/tinyjs", "reason": "kill switch"}, headers=ADMIN)
    assert lab(8102).get("/tinyjs").status_code == 403
    decisions = [e for e in lab(8100).get("/api/events").json() if e["type"] == "package_decision"]
    assert decisions        # proxy traffic shows up in the admin port's event log


def test_unknown_port_is_refused(lab):
    r = lab(9999).get("/health")
    assert r.status_code == 404 and "no service" in r.text
