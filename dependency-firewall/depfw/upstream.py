"""Talks to the public registries and converts their metadata into PackageMeta.

Upstream URLs come from the policy file, so the attack-simulation lab can point
the firewall at a fake "public" registry. Tests inject an httpx MockTransport.
"""
from __future__ import annotations

import asyncio
import re
import time
from datetime import datetime
from urllib.parse import quote, urljoin

import httpx

from .config import Policy, normalize_name
from .models import Ecosystem, PackageMeta, VersionMeta

USER_AGENT = "depfw/0.1 (dependency firewall)"
PYPI_JSON_ACCEPT = "application/vnd.pypi.simple.v1+json"


class UpstreamError(Exception):
    pass


def parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def pypi_version_from_filename(filename: str, project: str) -> str | None:
    """'requests-2.31.0-py3-none-any.whl' -> '2.31.0'; 'Foo_Bar-1.0.tar.gz' -> '1.0'."""
    if filename.endswith(".whl"):
        parts = filename[:-4].split("-")
        return parts[1] if len(parts) >= 5 else None
    for ext in (".tar.gz", ".zip", ".tar.bz2", ".tgz"):
        if filename.endswith(ext):
            stem = filename[: -len(ext)]
            # the name part may itself contain dashes; match it case/separator-insensitively
            m = re.match(r"^(.+?)-(\d[^-]*)$", stem)
            if m and normalize_name(Ecosystem.PYPI, m[1]) == normalize_name(Ecosystem.PYPI, project):
                return m[2]
            return stem.rsplit("-", 1)[-1] if "-" in stem else None
    return None  # .egg, .exe and other legacy formats are not served


def go_escape(path: str) -> str:
    """Go module proxy case-encoding: 'github.com/BurntSushi' -> 'github.com/!burnt!sushi'."""
    return re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), path)


def go_unescape(path: str) -> str:
    return re.sub(r"!([a-z])", lambda m: m[1].upper(), path)


class Upstream:
    def __init__(self, policy: Policy, transport: httpx.AsyncBaseTransport | None = None):
        self.policy = policy
        self.u = policy.upstreams
        self.client = httpx.AsyncClient(
            transport=transport, timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}
        )
        self._cache: dict[tuple, tuple[float, object]] = {}
        self._go_info: dict[tuple[str, str], dict] = {}   # immutable, cache forever

    async def close(self):
        await self.client.aclose()

    def _cached(self, key):
        hit = self._cache.get(key)
        if hit and time.monotonic() - hit[0] < self.policy.metadata_ttl_seconds:
            return hit[1]
        return None

    def _store(self, key, value):
        self._cache[key] = (time.monotonic(), value)
        return value

    async def _get(self, url: str, accept: str | None = None) -> httpx.Response:
        try:
            return await self.client.get(url, headers={"Accept": accept} if accept else None)
        except httpx.HTTPError as e:
            raise UpstreamError(f"upstream request failed: {url}: {e}") from e

    async def fetch_bytes(self, url: str) -> bytes:
        r = await self._get(url)
        if r.status_code != 200:
            raise UpstreamError(f"upstream returned {r.status_code} for {url}")
        if len(r.content) > self.policy.max_artifact_bytes:
            raise UpstreamError("artifact exceeds max_artifact_bytes")
        return r.content

    # ---------------------------------------------------------------- PyPI
    async def pypi(self, name: str) -> tuple[PackageMeta, list[dict]]:
        """Returns metadata and the list of files (PEP 691 JSON simple API)."""
        name = normalize_name(Ecosystem.PYPI, name)
        if (hit := self._cached(("pypi", name))) is not None:
            return hit
        index_url = f"{self.u['pypi_simple'].rstrip('/')}/{name}/"
        r = await self._get(index_url, accept=PYPI_JSON_ACCEPT)
        if r.status_code == 404:
            return self._store(("pypi", name), (PackageMeta(Ecosystem.PYPI, name, exists=False), []))
        if r.status_code != 200:
            raise UpstreamError(f"PyPI returned {r.status_code} for {name}")
        data = r.json()
        meta = PackageMeta(Ecosystem.PYPI, name)
        files = []
        for f in data.get("files", []):
            version = pypi_version_from_filename(f["filename"], name)
            if not version:
                continue
            published = parse_time(f.get("upload-time"))
            vm = meta.versions.setdefault(version, VersionMeta(version=version, only_sdist=True))
            if published and (vm.published is None or published < vm.published):
                vm.published = published
            if f["filename"].endswith(".whl"):
                vm.only_sdist = False
            if f.get("provenance"):
                vm.has_provenance = True
            files.append({
                "filename": f["filename"],
                "url": urljoin(index_url, f["url"]),
                "sha256": (f.get("hashes") or {}).get("sha256"),
                "requires_python": f.get("requires-python"),
                "yanked": f.get("yanked") or False,
                "version": version,
            })
        for vm in meta.versions.values():
            vm.yanked = all(x["yanked"] for x in files if x["version"] == vm.version)
        return self._store(("pypi", name), (meta, files))

    async def pypi_version_details(self, meta: PackageMeta, version: str):
        """Fill in repository/maintainer info from the per-version JSON API (used for deep checks)."""
        vm = meta.versions.get(version)
        if not vm or vm.repository is not None:
            return
        try:
            r = await self._get(f"{self.u['pypi_json'].rstrip('/')}/{meta.name}/{version}/json")
            info = r.json().get("info", {}) if r.status_code == 200 else {}
        except (UpstreamError, ValueError):
            return
        urls = info.get("project_urls") or {}
        vm.repository = next((u for k, u in urls.items() if k.lower() in ("source", "repository", "code", "homepage")), None)
        people = {p for p in (info.get("maintainer"), info.get("author")) if p}
        vm.maintainers = sorted(people)

    # ---------------------------------------------------------------- npm
    async def npm(self, name: str) -> tuple[PackageMeta, dict]:
        """Returns metadata and the raw packument (needed to re-serve it)."""
        name = normalize_name(Ecosystem.NPM, name)
        if (hit := self._cached(("npm", name))) is not None:
            return hit
        r = await self._get(f"{self.u['npm'].rstrip('/')}/{quote(name, safe='@')}", accept="application/json")
        if r.status_code == 404:
            return self._store(("npm", name), (PackageMeta(Ecosystem.NPM, name, exists=False), {}))
        if r.status_code != 200:
            raise UpstreamError(f"npm returned {r.status_code} for {name}")
        doc = r.json()
        meta = PackageMeta(Ecosystem.NPM, name)
        times = doc.get("time") or {}
        for v, vd in (doc.get("versions") or {}).items():
            repo = vd.get("repository")
            if isinstance(repo, dict):
                repo = repo.get("url")
            scripts = {k: s for k, s in (vd.get("scripts") or {}).items() if k in ("preinstall", "install", "postinstall")}
            dist = vd.get("dist") or {}
            meta.versions[v] = VersionMeta(
                version=v,
                published=parse_time(times.get(v)),
                publisher=(vd.get("_npmUser") or {}).get("name"),
                maintainers=[m.get("name") for m in vd.get("maintainers") or [] if isinstance(m, dict)],
                install_scripts=scripts,
                has_provenance=bool(dist.get("attestations")),
                repository=repo or None,
            )
        return self._store(("npm", name), (meta, doc))

    async def npm_passthrough(self, path: str, body: bytes, content_type: str) -> httpx.Response:
        """For `npm audit`: forward the request to the real registry unchanged."""
        try:
            return await self.client.post(
                f"{self.u['npm'].rstrip('/')}/{path}", content=body, headers={"Content-Type": content_type}
            )
        except httpx.HTTPError as e:
            raise UpstreamError(str(e)) from e

    # ---------------------------------------------------------------- Go
    def go_url(self, module: str, suffix: str) -> str:
        return f"{self.u['go'].rstrip('/')}/{go_escape(module)}/{suffix}"

    async def go_info(self, module: str, version: str) -> dict | None:
        key = (module, version)
        if key not in self._go_info:
            r = await self._get(self.go_url(module, f"@v/{go_escape(version)}.info"))
            if r.status_code != 200:
                return None
            self._go_info[key] = r.json()
        return self._go_info[key]

    async def go(self, module: str) -> PackageMeta:
        if (hit := self._cached(("go", module))) is not None:
            return hit
        r = await self._get(self.go_url(module, "@v/list"))
        if r.status_code in (404, 410):
            return self._store(("go", module), PackageMeta(Ecosystem.GO, module, exists=False))
        if r.status_code != 200:
            raise UpstreamError(f"Go proxy returned {r.status_code} for {module}")
        versions = [v.strip() for v in r.text.splitlines() if v.strip()]
        sem = asyncio.Semaphore(8)

        async def info(v):
            async with sem:
                return v, await self.go_info(module, v)

        meta = PackageMeta(Ecosystem.GO, module, exists=True)
        for v, inf in await asyncio.gather(*(info(v) for v in versions)):
            meta.versions[v] = VersionMeta(version=v, published=parse_time((inf or {}).get("Time")))
        if not versions:  # module with only pseudo-versions: ask @latest
            lr = await self._get(self.go_url(module, "@latest"))
            if lr.status_code == 200:
                inf = lr.json()
                meta.versions[inf["Version"]] = VersionMeta(version=inf["Version"], published=parse_time(inf.get("Time")))
                self._go_info[(module, inf["Version"])] = inf
            else:
                meta.exists = False
        return self._store(("go", module), meta)

    async def go_file(self, module: str, version: str, ext: str) -> httpx.Response:
        return await self._get(self.go_url(module, f"@v/{go_escape(version)}.{ext}"))

    # ---------------------------------------------------------------- OSV (known vulns)
    async def osv(self, ecosystem: Ecosystem, name: str, version: str) -> list[dict]:
        if not self.policy.osv_enabled:
            return []
        eco = {"pypi": "PyPI", "npm": "npm", "go": "Go"}[ecosystem.value]
        try:
            r = await self.client.post(
                self.u["osv"], json={"package": {"name": name, "ecosystem": eco}, "version": version}, timeout=5.0
            )
            return [{"id": v.get("id"), "summary": v.get("summary")} for v in r.json().get("vulns", [])]
        except (httpx.HTTPError, ValueError):
            return []  # fail open for enrichment only; never blocks on OSV outage
