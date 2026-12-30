import json
import threading
import urllib.error
import urllib.request

import pytest

from mock.mock_control_plane import validate_event
from ws6_defences import honeytoken


@pytest.fixture
def service(lab):
    cfg, cp, ls = lab
    server = honeytoken.make_server(port=0, cfg=cfg)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server, f"http://127.0.0.1:{server.server_address[1]}", cp
    server.shutdown()


def call(url, key=None):
    headers = {"X-Api-Key": key} if key else {}
    try:
        with urllib.request.urlopen(urllib.request.Request(url + "/api/whoami", headers=headers), timeout=3) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def test_using_a_honeytoken_raises_one_valid_alert_and_looks_like_success(service):
    server, url, cp = service
    token = server.service.issue("build-abc12345")
    status, body = call(url, token.key)
    assert status == 200 and "account" in body                 # the thief is not told it is a trap
    assert token.burned and len(server.service.alerts) == 1
    alert = [e for e in cp.state.events if e["producer"] == "ws6-honeytoken"][0]
    assert validate_event(alert) is None and "build-abc12345" in json.dumps(alert["payload"])
    assert alert["event_type"] == "runtime_alert" and alert["payload"]["severity"] == "critical"


def test_unknown_keys_and_no_key_raise_no_alert(service):
    server, url, cp = service
    server.service.issue("build-x")
    assert call(url, "tlht_live_" + "0" * 24)[0] == 401
    assert call(url)[0] == 401
    assert server.service.alerts == []


def test_issued_keys_are_unique_and_the_credentials_file_has_the_aws_layout(service):
    server, url, cp = service
    a, b = server.service.issue("x"), server.service.issue("y")
    assert a.key != b.key and a.key.startswith("tlht_live_")
    text = server.service.credentials_file(a)
    assert "aws_access_key_id = " + a.key in text and "[default]" in text