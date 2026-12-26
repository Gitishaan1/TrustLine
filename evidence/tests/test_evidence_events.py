"""Event envelope, finding format and sending (with a fake control plane)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from trustline_evidence import events
from trustline_evidence.examples import build_all

D = "sha256:" + "12" * 32


def finding(**kw):
    base = dict(source="registry-guard", type="policy-violation", severity="high", title="t", description="d")
    base.update(kw)
    return events.new_finding(**base)


def test_new_event_is_valid():
    ev = events.new_event("artifact_signed", "ws4-evidence", "artifact", D, {"digest": D})
    assert events.validate_event(ev) == []


def test_finding_event_is_valid_and_has_all_fields():
    ev = events.new_event("finding", "ws4-registry-guard", "artifact", D, finding())
    assert events.validate_event(ev) == []
    assert set(ev["payload"]) == set(events.FINDING_FIELDS)
    assert ev["payload"]["cve"] is None  # fields that do not apply are null (guide 5.5)


@pytest.mark.parametrize("change,expected", [
    ({"event_type": "something"}, "event_type"),
    ({"producer": "evidence"}, "producer"),
    ({"timestamp": "2026-12-25 10:30"}, "timestamp"),
    ({"event_id": "123"}, "event_id"),
    ({"subject": {"type": "image", "id": D}}, "subject"),
    ({"payload": []}, "payload"),
])
def test_invalid_envelopes_are_reported(change, expected):
    ev = events.new_event("sbom_published", "ws4-evidence", "artifact", D, {})
    ev.update(change)
    assert any(expected in p for p in events.validate_event(ev))


@pytest.mark.parametrize("change", [{"severity": "urgent"}, {"type": "bug"}, {"workstream": 9},
                                    {"ground_truth_id": "7"}, {"cve": "CVE-1"}])
def test_invalid_findings_are_reported(change):
    f = finding()
    f.update(change)
    assert events.validate_finding(f)


def test_all_published_examples_are_valid():
    examples = build_all()
    assert all(events.validate_event(doc) == [] for name, doc in examples.items() if name.startswith("events/"))


# ------------------------------------------------------------ sending

class FakeControlPlane(BaseHTTPRequestHandler):
    status = 202
    received = []

    def do_POST(self):  # noqa: N802 (name required by http.server)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        FakeControlPlane.received.append((self.path, self.headers.get("Authorization"), json.loads(body)))
        self.send_response(FakeControlPlane.status)
        self.end_headers()
        self.wfile.write(b'{"detail":"test"}')

    def log_message(self, *args):
        pass


@pytest.fixture
def control_plane():
    FakeControlPlane.received = []
    FakeControlPlane.status = 202
    server = HTTPServer(("127.0.0.1", 0), FakeControlPlane)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_send_posts_to_events_endpoint_with_bearer_token(control_plane):
    ev = events.new_event("artifact_signed", "ws4-evidence", "artifact", D, {})
    result = events.send_event(ev, api_url=control_plane, token="lab-token")
    assert result.status == "accepted"
    path, auth, body = FakeControlPlane.received[0]
    assert path == "/api/v1/events" and auth == "Bearer lab-token" and body["event_id"] == ev["event_id"]


def test_422_is_rejected_not_spooled(control_plane, tmp_path):
    FakeControlPlane.status = 422
    spool = tmp_path / "spool.jsonl"
    ev = events.new_event("artifact_signed", "ws4-evidence", "artifact", D, {})
    assert events.send_event(ev, api_url=control_plane, token="t", spool_path=str(spool)).status == "rejected"
    assert not spool.exists()


def test_unreachable_control_plane_spools_and_replay_sends_later(control_plane, tmp_path):
    spool = tmp_path / "spool.jsonl"
    ev = events.new_event("artifact_signed", "ws4-evidence", "artifact", D, {})
    result = events.send_event(ev, api_url="http://127.0.0.1:9", token="t", timeout=0.5, spool_path=str(spool))
    assert result.status == "spooled"
    assert json.loads(spool.read_text())["event_id"] == ev["event_id"]
    assert events.replay(str(spool), api_url=control_plane, token="t") == (1, 0)
    assert spool.read_text() == ""


def test_invalid_event_is_never_sent(control_plane):
    ev = events.new_event("not_a_type", "ws4-evidence", "artifact", D, {})
    assert events.send_event(ev, api_url=control_plane, token="t").status == "invalid"
    assert FakeControlPlane.received == []


def test_token_is_not_printed(control_plane, capsys):
    ev = events.new_event("artifact_signed", "ws4-evidence", "artifact", D, {})
    events.send_event(ev, api_url="http://127.0.0.1:9", token="super-secret-lab-token", timeout=0.5)
    assert "super-secret-lab-token" not in capsys.readouterr().err
