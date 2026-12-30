"""A tiny in-memory container registry (enough of the OCI distribution API), for testing.

It has NO protection: tags can be overwritten freely, like a default `registry:2`. In tests it plays
two roles: the "unprotected registry" for baseline runs, and the backend that WS4's registry guard
sits in front of (in production the guard sits in front of Zot).

    python3 testenv/fake_oci_registry.py --port 5002
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BLOB = re.compile(r"^/v2/(?P<name>.+)/blobs/(?P<digest>sha256:[0-9a-f]{64})$")
UPLOAD_START = re.compile(r"^/v2/(?P<name>.+)/blobs/uploads/$")
UPLOAD_PUT = re.compile(r"^/v2/(?P<name>.+)/blobs/uploads/(?P<uid>[0-9a-f-]+)$")
MANIFEST = re.compile(r"^/v2/(?P<name>.+)/manifests/(?P<ref>[^/]+)$")


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body=b"", headers=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _path(self):
            return self.path.split("?")[0]

        def do_GET(self):
            path = self._path()
            if path in ("/v2/", "/v2"):
                return self._send(200, {})
            m = BLOB.match(path)
            if m:
                data = state["blobs"].get(m["digest"])
                return self._send(200, data) if data is not None else self._send(404, {"errors": []})
            m = MANIFEST.match(path)
            if m:
                with state["lock"]:
                    digest = m["ref"] if m["ref"].startswith("sha256:") else state["tags"].get((m["name"], m["ref"]))
                    body = state["manifests"].get(digest)
                if body is None:
                    return self._send(404, {"errors": [{"code": "MANIFEST_UNKNOWN", "message": "unknown"}]})
                return self._send(200, body, {"Docker-Content-Digest": digest,
                                              "Content-Type": "application/vnd.oci.image.manifest.v1+json"})
            self._send(404, {"errors": []})

        do_HEAD = do_GET

        def do_POST(self):
            m = UPLOAD_START.match(self._path())
            if not m:
                return self._send(404, {"errors": []})
            uid = str(uuid.uuid4())
            self._send(202, b"", {"Location": f"/v2/{m['name']}/blobs/uploads/{uid}"})

        def do_PUT(self):
            path = self._path()
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            if UPLOAD_PUT.match(path):
                digest = "sha256:" + hashlib.sha256(body).hexdigest()
                with state["lock"]:
                    state["blobs"][digest] = body
                return self._send(201, b"", {"Docker-Content-Digest": digest})
            m = MANIFEST.match(path)
            if m:
                digest = "sha256:" + hashlib.sha256(body).hexdigest()
                with state["lock"]:
                    state["manifests"][digest] = body
                    if not m["ref"].startswith("sha256:"):
                        state["tags"][(m["name"], m["ref"])] = digest        # overwrite allowed: no protection
                return self._send(201, b"", {"Docker-Content-Digest": digest})
            self._send(404, {"errors": []})

        def log_message(self, *args):
            pass

    return Handler


def make_server(host="127.0.0.1", port=5002):
    state = {"blobs": {}, "manifests": {}, "tags": {}, "lock": threading.Lock()}
    server = ThreadingHTTPServer((host, port), make_handler(state))
    server.state = state
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5002)
    args = ap.parse_args()
    print(f"unprotected test registry on http://{args.host}:{args.port}")
    make_server(args.host, args.port).serve_forever()