"""Test fixtures: an in-memory fake of PyPI, npm, the Go proxy and OSV.

No test touches the network. Each test builds exactly the registry state it needs
(e.g. "a version published 1 day ago", "a new version that adds a postinstall script").
"""
from __future__ import annotations

import asyncio
import base64
import copy
import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

import httpx
import pytest
from fastapi.testclient import TestClient

from depfw.config import policy_from_dict
from depfw.server import build_firewall, create_app
from depfw.upstream import go_unescape

NOW = datetime.now(timezone.utc)


def ago(days: float) -> str:
    return (NOW - timedelta(days=days)).isoformat().replace("+00:00", "Z")


def sri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def make_tgz(files: dict[str, str | bytes]) -> bytes:
    """Deterministic: same input -> same bytes (fixed timestamps), so hashes are stable."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for path, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def make_zip(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for path, content in files.items():
            zf.writestr(zipfile.ZipInfo(path, date_time=(2024, 1, 1, 0, 0, 0)), content)
    return buf.getvalue()


def make_wheel(name: str, version: str, extra: dict | None = None) -> bytes:
    mod = name.replace("-", "_")
    return make_zip({f"{mod}/__init__.py": "def hello():\n    return 'hi'\n",
                     f"{mod}-{version}.dist-info/METADATA": f"Name: {name}\nVersion: {version}\n",
                     **(extra or {})})


class FakeRegistry:
    def __init__(self):
        self.pypi: dict[str, list[dict]] = {}
        self.npm: dict[str, dict] = {}
        self.npm_tarballs: dict[tuple, bytes] = {}
        self.go: dict[str, dict] = {}
        self.osv: dict[tuple, list] = {}
        self.tamper: set[str] = set()    # filenames served with modified bytes
        self.down = False                # simulate upstream outage

    # ---- builders ---------------------------------------------------------------------
    def add_pypi(self, name, version, days_old=400, data=None, kind="whl"):
        if kind == "whl":
            fn = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
            data = data or make_wheel(name, version)
        else:
            fn = f"{name}-{version}.tar.gz"
            data = data or make_tgz({f"{name}-{version}/setup.py": "from setuptools import setup\nsetup()\n"})
        self.pypi.setdefault(name, []).append({"filename": fn, "data": data, "upload-time": ago(days_old)})
        return fn

    def add_npm(self, name, version, days_old=400, files=None, scripts=None, publisher="alice",
                repository="git+https://github.com/example/repo.git", provenance=False):
        pkg = {"name": name, "version": version, "scripts": scripts or {}}
        data = make_tgz({"package/package.json": json.dumps(pkg),
                         **(files or {"package/index.js": "module.exports = (a, b) => a + b;\n"})})
        fn = f"{name.split('/')[-1]}-{version}.tgz"
        doc = self.npm.setdefault(name, {"name": name, "versions": {}, "time": {"created": ago(days_old)}, "dist-tags": {}})
        dist = {"tarball": f"https://registry.test/{name}/-/{fn}", "integrity": sri(data)}
        if provenance:
            dist["attestations"] = {"url": "https://registry.test/attestations", "provenance": {}}
        doc["versions"][version] = {**pkg, "_npmUser": {"name": publisher}, "maintainers": [{"name": publisher}],
                                    "repository": {"url": repository} if repository else None, "dist": dist}
        doc["time"][version] = ago(days_old)
        doc["dist-tags"]["latest"] = version
        self.npm_tarballs[(name, fn)] = data
        return fn

    def add_go(self, module, version, days_old=400, files=None):
        self.go.setdefault(module, {})[version] = {
            "time": ago(days_old),
            "mod": f"module {module}\n\ngo 1.22\n",
            "zip": make_zip(files or {f"{module}@{version}/lib.go": "package lib\n\nfunc Add(a, b int) int { return a + b }\n"}),
        }

    # ---- HTTP handler (httpx.MockTransport) -------------------------------------------
    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("simulated outage")
        host = request.url.host
        path = unquote(request.url.raw_path.decode().split("?")[0])
        if host == "pypi.test":
            return self._pypi(path)
        if host == "files.test":
            _, name, fn = path.split("/", 2)
            for f in self.pypi.get(name, []):
                if f["filename"] == fn:
                    data = f["data"] + (b"tampered" if fn in self.tamper else b"")
                    return httpx.Response(200, content=data)
            return httpx.Response(404)
        if host == "registry.test":
            name = path.lstrip("/")
            if "/-/" in name:
                name, _, fn = name.partition("/-/")
                data = self.npm_tarballs.get((name, fn))
                if data and fn in self.tamper:
                    data += b"tampered"
                return httpx.Response(200, content=data) if data else httpx.Response(404)
            doc = self.npm.get(name)
            return httpx.Response(200, json=copy.deepcopy(doc)) if doc else httpx.Response(404, json={"error": "Not found"})
        if host == "goproxy.test":
            return self._go(path)
        if host == "osv.test":
            q = json.loads(request.content)
            key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
            return httpx.Response(200, json={"vulns": self.osv.get(key, [])})
        return httpx.Response(404)

    def _pypi(self, path):
        parts = [p for p in path.split("/") if p]
        if parts[0] == "simple" and len(parts) == 2:
            files = self.pypi.get(parts[1])
            if not files:
                return httpx.Response(404)
            return httpx.Response(200, json={"meta": {"api-version": "1.1"}, "name": parts[1], "files": [
                {"filename": f["filename"], "url": f"https://files.test/{parts[1]}/{f['filename']}",
                 "hashes": {"sha256": hashlib.sha256(f["data"]).hexdigest()}, "upload-time": f["upload-time"]}
                for f in files]})
        if parts[0] == "pypi":
            return httpx.Response(200, json={"info": {"project_urls": {"Source": "https://github.com/example/x"},
                                                      "author": "alice"}})
        return httpx.Response(404)

    def _go(self, path):
        mod_part, _, rest = path.lstrip("/").partition("/@v/")
        if path.endswith("/@latest"):
            mod_part, rest = path.lstrip("/")[: -len("/@latest")], "@latest"
        module = go_unescape(mod_part)
        versions = self.go.get(module)
        if not versions:
            return httpx.Response(404, text="not found")
        if rest == "list":
            return httpx.Response(200, text="\n".join(versions) + "\n")
        if rest == "@latest":
            v = sorted(versions)[-1]
            return httpx.Response(200, json={"Version": v, "Time": versions[v]["time"]})
        version, _, ext = rest.rpartition(".")
        v = versions.get(go_unescape(version))
        if not v:
            return httpx.Response(404, text="not found")
        if ext == "info":
            return httpx.Response(200, json={"Version": version, "Time": v["time"]})
        if ext == "mod":
            return httpx.Response(200, text=v["mod"])
        return httpx.Response(200, content=v["zip"])


def base_policy(tmp_path, **overrides) -> dict:
    raw = {
        "mode": "enforce",
        "upstreams": {"pypi_simple": "https://pypi.test/simple", "pypi_json": "https://pypi.test/pypi",
                      "npm": "https://registry.test", "go": "https://goproxy.test", "osv": "https://osv.test/v1/query"},
        "data_dir": str(tmp_path / "data"),
        "internal": {"registry_dir": str(tmp_path / "internal-registry"), "pypi_prefixes": ["vulnmart-"],
                     "npm_scopes": ["@vulnmart/"], "go_prefixes": ["github.com/vulnmart/"]},
        "cooldown": {"days": 7},
        "osv": {"enabled": True},
    }
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(raw.get(k), dict):
            raw[k] = {**raw[k], **v}
        else:
            raw[k] = v
    return raw


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Tests never talk to a real control plane and never read lab files."""
    for var in ("TRUSTLINE_API_URL", "TRUSTLINE_API_TOKEN", "DEPFW_URL", "DEPFW_GROUND_TRUTH",
                "DEPFW_INTERNAL_PACKAGES", "DEPFW_ADMIN_TOKEN"):
        monkeypatch.delenv(var, raising=False)


def findings_of(store, check: str) -> list[dict]:
    """Stored `finding` events produced by one firewall check."""
    return [e["payload"] for e in store.events_since(0, 100000)
            if e["type"] == "finding" and e["payload"]["_local"]["check"] == check]


@pytest.fixture
def registry():
    return FakeRegistry()


@pytest.fixture
def make_fw(tmp_path, registry):
    """Firewall object for engine-level tests."""
    def _make(**overrides):
        policy = policy_from_dict(base_policy(tmp_path, **overrides), base_dir=tmp_path)
        return build_firewall(policy, transport=httpx.MockTransport(registry.handler))
    return _make


@pytest.fixture
def make_client(tmp_path, registry, monkeypatch):
    """HTTP client against the full app, for proxy/API tests."""
    monkeypatch.setenv("DEPFW_ADMIN_TOKEN", "test-token")
    clients = []

    def _make(**overrides):
        policy = policy_from_dict(base_policy(tmp_path, **overrides), base_dir=tmp_path)
        c = TestClient(create_app(policy, transport=httpx.MockTransport(registry.handler)))
        c.__enter__()
        clients.append(c)
        return c
    yield _make
    for c in clients:
        c.__exit__(None, None, None)


ADMIN = {"Authorization": "Bearer test-token", "X-Depfw-User": "reviewer1"}


def run(coro):
    return asyncio.run(coro)
