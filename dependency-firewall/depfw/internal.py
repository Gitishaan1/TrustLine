
"""Internal (private) registry: a plain directory of package files.

Layout:
  internal-registry/pypi/<normalized-name>/<name>-<ver>.tar.gz | *.whl
  internal-registry/npm/<name or @scope/name>/<name>-<ver>.tgz
  internal-registry/go/<module path>/@v/<ver>.info | .mod | .zip

Names in the internal namespaces (policy: internal.*) are served ONLY from here.
Publishing an internal package = copying its file into this directory (in the lab,
CI does that after building and signing).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from .config import normalize_name
from .models import Ecosystem, PackageMeta, VersionMeta
from .upstream import parse_time, pypi_version_from_filename


def _mtime(p: Path) -> datetime:
    return datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)


class InternalRegistry:
    def __init__(self, root: Path):
        self.root = Path(root)

    def _safe(self, *parts: str) -> Path:
        """Join and make sure the result stays inside the registry (no ../ traversal)."""
        p = self.root.joinpath(*parts).resolve()
        if not p.is_relative_to(self.root.resolve()):
            raise ValueError("path escapes internal registry")
        return p

    # ---- PyPI ------------------------------------------------------------------------
    def pypi(self, name: str) -> tuple[PackageMeta, list[dict]]:
        name = normalize_name(Ecosystem.PYPI, name)
        d = self._safe("pypi", name)
        meta = PackageMeta(Ecosystem.PYPI, name, exists=d.is_dir())
        files = []
        if d.is_dir():
            for f in sorted(d.iterdir()):
                version = pypi_version_from_filename(f.name, name)
                if not version:
                    continue
                data = f.read_bytes()
                meta.versions.setdefault(version, VersionMeta(version=version, published=_mtime(f)))
                files.append({
                    "filename": f.name,
                    "url": f.as_uri(),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "requires_python": None,
                    "yanked": False,
                    "version": version,
                    "path": str(f),
                })
        return meta, files

    def names(self, ecosystem: Ecosystem) -> set[str]:
        """All package names published internally (used as typosquat references too)."""
        d = self.root / ecosystem.value
        if not d.is_dir():
            return set()
        if ecosystem == Ecosystem.PYPI:
            return {p.name for p in d.iterdir() if p.is_dir()}
        if ecosystem == Ecosystem.NPM:
            return {p.parent.relative_to(d).as_posix() for p in d.rglob("*.tgz")}
        return {p.parent.parent.relative_to(d).as_posix() for p in d.rglob("@v/*.info")}

    # ---- npm ---------------------------------------------------------------------------
    def npm(self, name: str) -> tuple[PackageMeta, dict]:
        """Builds a packument from the tarballs' package.json files."""
        name = normalize_name(Ecosystem.NPM, name)
        d = self._safe("npm", *name.split("/"))
        meta = PackageMeta(Ecosystem.NPM, name, exists=d.is_dir())
        doc = {"name": name, "versions": {}, "time": {}, "dist-tags": {}}
        if not d.is_dir():
            return meta, {}
        for f in sorted(d.glob("*.tgz")):
            data = f.read_bytes()
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
                pkg = json.load(tf.extractfile("package/package.json"))
            v = pkg["version"]
            pkg["dist"] = {
                "tarball": f.name,
                "shasum": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
                "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
            }
            doc["versions"][v] = pkg
            doc["time"][v] = _mtime(f).isoformat()
            meta.versions[v] = VersionMeta(version=v, published=_mtime(f))
        from .versions import newest
        latest = newest(Ecosystem.NPM, doc["versions"]) or newest(
            Ecosystem.NPM, doc["versions"], stable_only=False
        )
        if latest:
            doc["dist-tags"]["latest"] = latest
        return meta, doc

    def npm_tarball(self, name: str, filename: str) -> Path | None:
        p = self._safe("npm", *normalize_name(Ecosystem.NPM, name).split("/"), filename)
        return p if p.is_file() else None

    # ---- Go ----------------------------------------------------------------------------
    def go(self, module: str) -> PackageMeta:
        d = self._safe("go", *module.split("/"), "@v")
        meta = PackageMeta(Ecosystem.GO, module, exists=d.is_dir())
        if d.is_dir():
            for info in d.glob("*.info"):
                data = json.loads(info.read_text())
                meta.versions[data["Version"]] = VersionMeta(
                    version=data["Version"],
                    published=parse_time(data.get("Time")),
                )
        return meta

    def go_file(self, module: str, version: str, ext: str) -> Path | None:
        p = self._safe("go", *module.split("/"), "@v", f"{version}.{ext}")
        return p if p.is_file() else None
