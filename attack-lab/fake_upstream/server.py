"""The fake "public" package registry (PyPI style), for the lab only.

Attacks A01-A04 must NEVER publish anything to the real PyPI. Instead the firewall
(WS2) is pointed at this server as its "public" upstream, and the attacks publish
their harmless malicious test packages here.

Public side (what pip and the firewall use)
    GET /simple/                          list of projects (HTML)
    GET /simple/<name>/                   files of one project. HTML for pip, or JSON
                                          (PEP 691) when the client asks for it
    GET /files/<filename>                 download
    GET /pypi/<name>/<version>/json       metadata (author, project URLs)
Lab admin side (used by the attacks; binds to 127.0.0.1 by default)
    POST /admin/publish    {name, version, filename, content_b64, upload_time?, author?, maintainer?, project_urls?}
    POST /admin/remove     {name} or {name, version}
    POST /admin/reset
    GET  /health
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

JSON_TYPE = "application/vnd.pypi.simple.v1+json"


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def utc_iso(dt: datetime | None = None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.projects: dict = {}   # normalized name -> {"display": str, "versions": {ver: {...}}}

    def publish(self, name, version, filename, data: bytes, upload_time=None,
                author="", maintainer="", project_urls=None):
        key = normalize(name)
        with self.lock:
            project = self.projects.setdefault(key, {"display": name, "versions": {}})
            v = project["versions"].setdefault(version, {"files": {}, "meta": {}})
            v["files"][filename] = {
                "data": data, "sha256": hashlib.sha256(data).hexdigest(),
                "upload_time": upload_time or utc_iso(),
            }
            v["meta"] = {"author": author, "maintainer": maintainer, "project_urls": project_urls or {}}

    def remove(self, name, version=None):
        key = normalize(name)
        with self.lock:
            if key not in self.projects:
                return False
            if version is None:
                del self.projects[key]
            else:
                self.projects[key]["versions"].pop(version, None)
                if not self.projects[key]["versions"]:
                    del self.projects[key]
            return True

    def reset(self):
        with self.lock:
            self.projects.clear()


def make_handler(store: Store):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else (
                json.dumps(body).encode() if isinstance(body, (dict, list)) else str(body).encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = unquote(urlparse(self.path).path)
            if path == "/health":
                return self._send(200, {"status": "ok"})
            if path in ("/simple", "/simple/"):
                with store.lock:
                    names = sorted(store.projects)
                links = "".join(f'<a href="/simple/{n}/">{n}</a><br>' for n in names)
                return self._send(200, f"<!DOCTYPE html><html><body>{links}</body></html>", "text/html")
            m = re.fullmatch(r"/simple/([^/]+)/?", path)
            if m:
                return self._project(normalize(m.group(1)))
            m = re.fullmatch(r"/files/([^/]+)", path)
            if m:
                return self._file(m.group(1))
            m = re.fullmatch(r"/pypi/([^/]+)/([^/]+)/json", path)
            if m:
                return self._meta(normalize(m.group(1)), m.group(2))
            self._send(404, {"error": "not found"})

        def _project(self, key):
            with store.lock:
                project = store.projects.get(key)
                if not project:
                    return self._send(404, {"error": "no such project"})
                files = []
                for version, v in sorted(project["versions"].items()):
                    for filename, f in v["files"].items():
                        files.append({"filename": filename, "url": f"/files/{filename}",
                                      "hashes": {"sha256": f["sha256"]}, "upload-time": f["upload_time"],
                                      "requires-python": None, "yanked": False})
            if JSON_TYPE in self.headers.get("Accept", ""):
                body = {"meta": {"api-version": "1.0"}, "name": key, "files": files}
                return self._send(200, body, JSON_TYPE)
            links = "".join(f'<a href="{f["url"]}#sha256={f["hashes"]["sha256"]}">{f["filename"]}</a><br>'
                            for f in files)
            return self._send(200, f"<!DOCTYPE html><html><body>{links}</body></html>", "text/html")

        def _file(self, filename):
            with store.lock:
                for project in store.projects.values():
                    for v in project["versions"].values():
                        if filename in v["files"]:
                            return self._send(200, v["files"][filename]["data"], "application/octet-stream")
            self._send(404, {"error": "no such file"})

        def _meta(self, key, version):
            with store.lock:
                project = store.projects.get(key)
                v = project["versions"].get(version) if project else None
                if not v:
                    return self._send(404, {"error": "no such version"})
                meta = v["meta"]
            self._send(200, {"info": {
                "name": project["display"], "version": version,
                "author": meta["author"], "maintainer": meta["maintainer"],
                "project_urls": meta["project_urls"]}})

        def do_POST(self):
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "bad json"})
            if path == "/admin/publish":
                try:
                    store.publish(body["name"], body["version"], body["filename"],
                                  base64.b64decode(body["content_b64"]), body.get("upload_time"),
                                  body.get("author", ""), body.get("maintainer", ""),
                                  body.get("project_urls"))
                except KeyError as exc:
                    return self._send(400, {"error": f"missing {exc}"})
                return self._send(201, {"published": f'{body["name"]} {body["version"]}'})
            if path == "/admin/remove":
                return self._send(200, {"removed": store.remove(body.get("name", ""), body.get("version"))})
            if path == "/admin/reset":
                store.reset()
                return self._send(200, {"reset": True})
            self._send(404, {"error": "not found"})

        def log_message(self, *args):
            pass

    return Handler


def make_server(host="127.0.0.1", port=9100):
    store = Store()
    server = ThreadingHTTPServer((host, port), make_handler(store))
    server.store = store
    return server


def main():
    parser = argparse.ArgumentParser(description="Fake public PyPI for the attack lab (lab use only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9100)
    args = parser.parse_args()
    server = make_server(args.host, args.port)
    print(f"fake public registry on http://{args.host}:{args.port}  (lab use only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
