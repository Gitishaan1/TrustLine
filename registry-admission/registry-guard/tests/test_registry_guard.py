"""Tests for the registry guard, using an in-memory fake Zot (no Docker needed)."""

import hashlib
import json
import os
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..", "evidence")))

from registry_guard import rules  # noqa: E402
from registry_guard.main import create_app  # noqa: E402

UPSTREAM = "http://zot:5000"
AUTH = {"Authorization": "Basic Y2ktcHVzaGVyOmxhYg=="}  # ci-pusher:lab (fake)
HEX = "ab" * 32


def manifest(n: int) -> bytes:
    return json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "config": {"digest": f"sha256:{n:064d}"}, "layers": []}).encode()


def digest(body: bytes) -> str:
    return "sha256:" + hashlib.sha256(body).hexdigest()


def resp(status, headers=None, body=b"", json_body=None):
    """A response whose body is streamed, like a real network connection (not pre-read)."""
    if json_body is not None:
        body = json.dumps(json_body).encode()
        headers = {"Content-Type": "application/json", **(headers or {})}

    async def chunks():
        yield body
    return httpx.Response(status, headers=headers, content=chunks())


class FakeZot:
    """Just enough of a registry: manifests by tag, one blob, uploads, auth on writes."""

    def __init__(self):
        self.tags = {}
        self.requests = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        self.requests.append((request.method, request.url.path, request.headers.get("authorization")))
        path = request.url.path
        if path == "/v2/":
            return resp(200, json_body={})
        if request.method in ("PUT", "POST", "PATCH", "DELETE") and "authorization" not in request.headers:
            return resp(401, {"WWW-Authenticate": 'Basic realm="zot"'}, json_body={"errors": []})
        parts = rules.parse_manifest_path(path)
        if parts:
            name, ref = parts
            if request.method == "PUT":
                self.tags[(name, ref)] = body
                return resp(201, {"Docker-Content-Digest": digest(body), "Location": f"{UPSTREAM}{path}"})
            stored = self.tags.get((name, ref))
            if stored is None:
                return resp(404, json_body={"errors": [{"code": "MANIFEST_UNKNOWN"}]})
            headers = {"Docker-Content-Digest": digest(stored), "Content-Length": str(len(stored)),
                       "Content-Type": "application/vnd.oci.image.manifest.v1+json"}
            return resp(200, headers, b"" if request.method == "HEAD" else stored)
        if request.method == "POST" and path.endswith("/blobs/uploads/"):
            return resp(202, {"Location": f"{UPSTREAM}{path}session-1"})
        if request.method == "PATCH":
            return resp(202, {"Range": f"0-{len(body) - 1}", "X-Received": str(len(body))})
        if "/blobs/" in path:
            return resp(200, {"Content-Length": "11000"}, b"layer-bytes" * 1000)
        return resp(404)


@pytest.fixture
def setup():
    zot = FakeZot()
    reported = []
    app = create_app(upstream=UPSTREAM, transport=httpx.MockTransport(zot),
                     reporter=lambda *args: reported.append(args))
    with TestClient(app) as client:
        yield client, zot, reported


# ------------------------------------------------------------ pure rules

def test_rules_new_same_and_changed_tags():
    assert rules.decide_tag_push("abc123", None, "sha256:1")[0] is True
    assert rules.decide_tag_push("abc123", "sha256:1", "sha256:1")[0] is True
    assert rules.decide_tag_push("abc123", "sha256:1", "sha256:2")[0] is False


def test_rules_cosign_tags_may_change():
    assert rules.decide_tag_push(f"sha256-{HEX}.sig", "sha256:1", "sha256:2")[0] is True
    assert rules.decide_tag_push(f"sha256-{HEX}.att", "sha256:1", "sha256:2")[0] is True
    assert rules.is_sigstore_tag(f"sha256-{HEX}.evil") is False


def test_rules_denied_tag_names():
    assert rules.decide_tag_push("latest", None, "sha256:1", frozenset({"latest"}))[0] is False


def test_manifest_path_parsing():
    assert rules.parse_manifest_path("/v2/vulnmart/api/manifests/abc") == ("vulnmart/api", "abc")
    assert rules.parse_manifest_path("/v2/vulnmart/api/blobs/sha256:1") is None
    assert rules.is_digest_reference(f"sha256:{HEX}")


# ------------------------------------------------------------ through the HTTP service

def test_health(setup):
    client, _, _ = setup
    assert client.get("/health").json()["status"] == "ok"


def test_first_push_of_a_tag_is_allowed(setup):
    client, zot, _ = setup
    r = client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1), headers=AUTH)
    assert r.status_code == 201
    assert ("vulnmart/api", "9c1e7b3") in zot.tags


def test_overwriting_a_tag_is_denied_and_reported(setup):
    client, zot, reported = setup
    client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1), headers=AUTH)
    r = client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(2), headers=AUTH)
    assert r.status_code == 403
    error = r.json()["errors"][0]
    assert error["code"] == "DENIED"
    assert error["detail"]["existing_digest"] == digest(manifest(1))
    assert zot.tags[("vulnmart/api", "9c1e7b3")] == manifest(1)  # content unchanged
    assert reported == [("vulnmart/api", "9c1e7b3", digest(manifest(1)), digest(manifest(2)))]


def test_pushing_identical_content_again_is_allowed(setup):
    client, _, reported = setup
    client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1), headers=AUTH)
    assert client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1), headers=AUTH).status_code == 201
    assert reported == []


def test_push_by_digest_is_never_blocked(setup):
    client, _, _ = setup
    body = manifest(3)
    assert client.put(f"/v2/vulnmart/api/manifests/{digest(body)}", content=body, headers=AUTH).status_code == 201


def test_cosign_signature_tag_can_be_updated(setup):
    client, _, _ = setup
    tag = f"sha256-{HEX}.att"
    client.put(f"/v2/vulnmart/api/manifests/{tag}", content=manifest(1), headers=AUTH)
    assert client.put(f"/v2/vulnmart/api/manifests/{tag}", content=manifest(2), headers=AUTH).status_code == 201


def test_latest_tag_is_refused(setup):
    client, zot, reported = setup
    r = client.put("/v2/vulnmart/api/manifests/latest", content=manifest(1), headers=AUTH)
    assert r.status_code == 403 and "latest" in r.json()["errors"][0]["message"]
    assert zot.tags == {} and reported == []


def test_unauthenticated_push_gets_zots_auth_challenge(setup):
    client, zot, _ = setup
    r = client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1))
    assert r.status_code == 401 and "www-authenticate" in r.headers
    assert zot.tags == {}


def test_pulls_and_uploads_pass_through_and_hide_backend_address(setup):
    client, zot, _ = setup
    r = client.post("/v2/vulnmart/api/blobs/uploads/", headers=AUTH)
    assert r.status_code == 202 and r.headers["location"] == "/v2/vulnmart/api/blobs/uploads/session-1"
    r = client.patch("/v2/vulnmart/api/blobs/uploads/session-1", content=b"x" * 10, headers=AUTH)
    assert r.status_code == 202 and r.headers["x-received"] == "10"
    r = client.get(f"/v2/vulnmart/api/blobs/sha256:{HEX}")
    assert r.status_code == 200 and r.content == b"layer-bytes" * 1000


def test_head_manifest_keeps_content_length(setup):
    client, _, _ = setup
    client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1), headers=AUTH)
    r = client.head("/v2/vulnmart/api/manifests/9c1e7b3")
    assert r.status_code == 200 and r.headers["content-length"] == str(len(manifest(1)))
    assert r.headers["docker-content-digest"] == digest(manifest(1))


def test_authorization_header_is_forwarded_but_not_logged(setup, caplog):
    client, zot, _ = setup
    client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(1), headers=AUTH)
    client.put("/v2/vulnmart/api/manifests/9c1e7b3", content=manifest(2), headers=AUTH)
    assert any(auth == AUTH["Authorization"] for _, _, auth in zot.requests)
    assert "Y2ktcHVzaGVy" not in caplog.text


def test_backend_down_gives_clean_502():
    async def down(request):
        raise httpx.ConnectError("refused")
    app = create_app(upstream=UPSTREAM, transport=httpx.MockTransport(down), reporter=lambda *a: None)
    with TestClient(app) as client:
        r = client.get("/v2/vulnmart/api/tags/list")
        assert r.status_code == 502 and "zot" not in r.text
        assert client.get("/health").status_code == 503
