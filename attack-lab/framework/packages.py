"""Build harmless test packages for the dependency attacks.

A "malicious" test package is a normal Python source package whose setup.py runs
the standard harmless payload (marker file + one beacon) while pip builds it.
Nothing else. Real-world attackers hide much worse things in exactly this place.
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import tarfile
import textwrap
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .attack_base import Context


@dataclass
class BuiltPackage:
    name: str
    version: str
    filename: str
    data: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def _module_name(name: str) -> str:
    return re.sub(r"[^a-z0-9_]", "_", name.lower())


def build_sdist(name: str, version: str, setup_prologue: str = "") -> BuiltPackage:
    """A .tar.gz source package. `setup_prologue` is code that runs when setup.py runs."""
    module = _module_name(name)
    root = f"{module}-{version}"
    files = {
        f"{root}/PKG-INFO": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: lab test package\n",
        f"{root}/{module}.py": f'"""Lab test package {name}."""\n__version__ = "{version}"\n',
        f"{root}/setup.py": (setup_prologue + "\n" if setup_prologue else "") + textwrap.dedent(f"""\
            from setuptools import setup
            setup(name={name!r}, version={version!r}, py_modules=[{module!r}],
                  description="lab test package")
            """),
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, text in sorted(files.items()):
            raw = text.encode("utf-8")
            info = tarfile.TarInfo(path)
            info.size = len(raw)
            info.mtime = 1_700_000_000            # fixed, so the same input gives the same bytes
            tar.addfile(info, io.BytesIO(raw))
    return BuiltPackage(name, version, f"{module}-{version}.tar.gz", buf.getvalue())


def benign_package(name: str, version: str) -> BuiltPackage:
    return build_sdist(name, version)


def payload_package(ctx: Context, name: str, version: str, extra: str = "") -> BuiltPackage:
    """A test package whose setup.py runs the harmless payload (and optionally `extra` code)."""
    return build_sdist(name, version, ctx.python_payload() + extra)


def publish(ctx: Context, pkg: BuiltPackage, age_days: float = 30, author: str = "lab-author",
            maintainer: str = "", project_urls: dict | None = None) -> None:
    """Upload a package to the FAKE public registry, back-dated by `age_days`."""
    upload_time = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat().replace("+00:00", "Z")
    body = {
        "name": pkg.name, "version": pkg.version, "filename": pkg.filename,
        "content_b64": base64.b64encode(pkg.data).decode(), "upload_time": upload_time,
        "author": author, "maintainer": maintainer or author, "project_urls": project_urls or {},
    }
    import json
    resp = ctx.http("POST", f"{ctx.cfg.fake_upstream_url}/admin/publish",
                    headers={"Content-Type": "application/json"}, data=json.dumps(body).encode(), timeout=10)
    if resp.status != 201:
        raise RuntimeError(f"fake registry refused the package: HTTP {resp.status} {resp.text()[:200]}")


def remove(ctx: Context, name: str) -> None:
    import json
    try:
        ctx.http("POST", f"{ctx.cfg.fake_upstream_url}/admin/remove",
                 headers={"Content-Type": "application/json"}, data=json.dumps({"name": name}).encode(), timeout=10)
    except OSError:
        pass
