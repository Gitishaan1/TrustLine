"""Registry proxy endpoints: what pip, npm and go talk to.

Each ecosystem has its own port in the lab (guide 5.3):
    pip   --index-url http://depfw:8101/simple/
    npm   registry=http://depfw:8102/
    go    GOPROXY=http://depfw:8103
In single-port development mode the same routers sit under /pypi, /npm and /go.

Two places enforce policy:
  * index/metadata responses: refused versions are simply removed, so resolvers
    pick an allowed version (or fail with "no matching version");
  * artifact downloads: the decision is re-checked (clients can request files
    directly), the hash is verified, and the file is scanned for R1 capability diffs.
Download URLs point back at the firewall and are looked up in our own artifact
index, so a client can never make the firewall fetch an arbitrary URL.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from .config import normalize_name
from .firewall import Firewall
from .models import Decision, Ecosystem, Finding, Verdict
from .upstream import UpstreamError, go_unescape
from .versions import newest

pypi_router = APIRouter()
npm_router = APIRouter()
go_router = APIRouter()


def fw(request: Request) -> Firewall:
    return request.app.state.fw


def link(request: Request, ecosystem: str, path: str) -> str:
    """Absolute URL back to this proxy (download links in index pages). The host is the one
    the client used, so http://depfw:8101 inside the lab and localhost on a laptop both work."""
    prefix = getattr(request.app.state, "link_prefixes", {}).get(ecosystem, "")
    return str(request.base_url).rstrip("/") + prefix + path


def refusal(d: Decision, status: int = 403) -> JSONResponse:
    """Body is shown by pip -v / npm / go, so make it readable."""
    reasons = "; ".join(f.message for f in d.findings if f.verdict != Verdict.ALLOW) or d.overridden_by or ""
    return JSONResponse(
        status_code=status,
        content={"error": f"depfw: {d.name}@{d.version} {d.verdict.value}: {reasons}", "decision": d.to_dict()},
    )


def upstream_failed(e: Exception) -> JSONResponse:
    # Fail CLOSED: if we cannot check a package we do not serve it.
    return JSONResponse(status_code=502, content={"error": f"depfw: upstream unavailable, failing closed: {e}"})


class ArtifactCache:
    """Downloaded files, keyed by upstream URL, re-verified on every read."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, url: str) -> Path:
        return self.root / hashlib.sha256(url.encode()).hexdigest()

    async def get(self, f: Firewall, url: str) -> bytes:
        p = self.path(url)
        if p.is_file():
            return p.read_bytes()
        if url.startswith("file:"):   # internal registry file; never cached
            local = Path(url2pathname(urlparse(url).path))
            if not local.is_file():
                raise UpstreamError("internal file not found")
            return local.read_bytes()
        data = await f.upstream.fetch_bytes(url)
        p.write_bytes(data)
        return data

    def evict(self, url: str):
        self.path(url).unlink(missing_ok=True)


def verify_integrity(data: bytes, sha256: str | None = None, integrity: str | None = None) -> bool:
    if sha256 and hashlib.sha256(data).hexdigest() != sha256.lower():
        return False
    if integrity:
        algo, _, b64 = integrity.split(" ")[0].partition("-")
        if algo in ("sha512", "sha256", "sha1"):
            if base64.b64encode(hashlib.new(algo, data).digest()).decode() != b64:
                return False
    return True


def integrity_failure(f: Firewall, eco: Ecosystem, name: str, version: str, filename: str) -> JSONResponse:
    finding = Finding("integrity", "critical", Verdict.BLOCK,
                      f"{filename} does not match the hash published in the registry metadata (tampered?)")
    decision = Decision(eco, name, version, Verdict.BLOCK, [finding])
    f.events.finding(finding, eco, name, version)
    f.events.decision(decision, enforced=True, dedupe=False)
    return refusal(decision)


async def serve_artifact(request: Request, eco: Ecosystem, name: str, version: str, filename: str,
                         url: str, sha256=None, integrity=None, media_type="application/octet-stream"):
    """Shared download path for all three ecosystems."""
    f = fw(request)
    try:
        meta = await f.meta(eco, name)
        pre = await f.evaluate(eco, name, version, meta)          # cheap checks first
        if not f.allows(pre):
            return refusal(pre)
        cache = request.app.state.cache
        data = await cache.get(f, url)
        if not verify_integrity(data, sha256, integrity):
            cache.evict(url)
            return integrity_failure(f, eco, name, version, filename)
        decision = await f.inspect_artifact(eco, name, version, filename, data, meta)   # R1 + deep checks
    except UpstreamError as e:
        return upstream_failed(e)
    if not f.allows(decision):
        return refusal(decision)
    return Response(content=data, media_type=media_type,
                    headers={"X-Depfw-Verdict": decision.verdict.value,
                             "X-Depfw-Trust-Score": str(decision.trust_score)})


# =============================================================================== PyPI
@pypi_router.get("/simple/", response_class=HTMLResponse)
async def pypi_root(request: Request):
    names = fw(request).internal.names(Ecosystem.PYPI)
    links = "".join(f'<a href="{html.escape(n)}/">{html.escape(n)}</a><br/>\n' for n in sorted(names))
    return f"<!DOCTYPE html><html><body>\n{links}</body></html>"


@pypi_router.get("/simple/{project}/")
async def pypi_index(project: str, request: Request):
    f = fw(request)
    name = normalize_name(Ecosystem.PYPI, project)
    if name != project:
        return Response(status_code=301, headers={"Location": link(request, "pypi", f"/simple/{name}/")})
    try:
        if f.policy.is_internal(Ecosystem.PYPI, name):
            meta, files = f.internal.pypi(name)
            if not meta.exists:   # never fall back to the public registry for internal names
                d = await f.evaluate(Ecosystem.PYPI, name, "*", meta)
                return refusal(d, 404)
        else:
            meta, files = await f.upstream.pypi(name)
            if not meta.exists:
                raise HTTPException(404, "not found")
        allowed, decisions = await f.visible_versions(Ecosystem.PYPI, name, meta)
    except UpstreamError as e:
        return upstream_failed(e)
    if not allowed:
        return refusal(decisions[newest(Ecosystem.PYPI, decisions) or next(iter(decisions))])

    lines = [
        "<!DOCTYPE html><html><head>",
        '<meta name="pypi:repository-version" content="1.0">',
        f"<title>Links for {html.escape(name)}</title></head><body>",
        f"<h1>Links for {html.escape(name)}</h1>",
    ]
    rows = []
    for file in files:
        if file["version"] not in allowed or not file.get("sha256"):
            continue  # files without a published hash cannot be verified, so are not offered
        rows.append(("pypi", name, file["version"], file["filename"], file["url"], file["sha256"], None))
        href = link(request, "pypi", f'/files/{file["sha256"]}/{file["filename"]}#sha256={file["sha256"]}')
        attrs = ""
        if file.get("requires_python"):
            attrs += f' data-requires-python="{html.escape(file["requires_python"])}"'
        if file.get("yanked"):
            attrs += ' data-yanked=""'
        lines.append(f'<a href="{html.escape(href)}"{attrs}>{html.escape(file["filename"])}</a><br/>')
    f.store.put_artifacts(rows)
    lines.append("</body></html>")
    return HTMLResponse("\n".join(lines))


@pypi_router.get("/files/{sha256}/{filename}")
async def pypi_file(sha256: str, filename: str, request: Request):
    art = fw(request).store.get_artifact_by_sha("pypi", sha256, filename)
    if not art:
        raise HTTPException(404, "unknown artifact (fetch the project index first)")
    return await serve_artifact(request, Ecosystem.PYPI, art["name"], art["version"], filename,
                                art["upstream_url"], sha256=art["sha256"])


# =============================================================================== npm
@npm_router.post("/-/npm/v1/security/{rest:path}")
async def npm_audit(rest: str, request: Request):
    """`npm audit` endpoints are forwarded so audit keeps working through the firewall."""
    try:
        r = await fw(request).upstream.npm_passthrough(
            f"-/npm/v1/security/{rest}", await request.body(), request.headers.get("content-type", "application/json"))
    except UpstreamError as e:
        return upstream_failed(e)
    return Response(content=r.content, status_code=r.status_code, media_type=r.headers.get("content-type"))


@npm_router.get("/{path:path}")
async def npm_get(path: str, request: Request):
    if "/-/" in path:
        name, _, filename = path.partition("/-/")
        return await npm_tarball(normalize_name(Ecosystem.NPM, name), filename, request)
    return await npm_packument(normalize_name(Ecosystem.NPM, path), request)


async def npm_packument(name: str, request: Request):
    f = fw(request)
    try:
        if f.policy.is_internal(Ecosystem.NPM, name):
            meta, doc = f.internal.npm(name)
            if not meta.exists:
                return refusal(await f.evaluate(Ecosystem.NPM, name, "*", meta), 404)
        else:
            meta, doc = await f.upstream.npm(name)
            if not meta.exists:
                return JSONResponse({"error": "not found"}, status_code=404)
        allowed, decisions = await f.visible_versions(Ecosystem.NPM, name, meta)
    except UpstreamError as e:
        return upstream_failed(e)
    if not allowed:
        return refusal(decisions[newest(Ecosystem.NPM, decisions) or next(iter(decisions))])

    doc = json.loads(json.dumps(doc))   # deep copy; the cached upstream doc must stay intact
    versions, rows = {}, []
    for v, vd in (doc.get("versions") or {}).items():
        if v not in allowed:
            continue
        dist = vd.setdefault("dist", {})
        tarball_name = dist.get("tarball", "").rsplit("/", 1)[-1]
        upstream_url = dist.get("tarball", "")
        if f.policy.is_internal(Ecosystem.NPM, name):
            upstream_url = (f.internal.npm_tarball(name, tarball_name) or Path("missing")).resolve().as_uri()
        integrity = dist.get("integrity")
        if not integrity and dist.get("shasum"):   # very old packages only publish a sha1
            integrity = "sha1-" + base64.b64encode(bytes.fromhex(dist["shasum"])).decode()
        rows.append(("npm", name, v, tarball_name, upstream_url, None, integrity))
        dist["tarball"] = link(request, "npm", f"/{name}/-/{tarball_name}")
        versions[v] = vd
    f.store.put_artifacts(rows)
    doc["versions"] = versions
    doc["time"] = {k: t for k, t in (doc.get("time") or {}).items() if k in versions or k in ("created", "modified")}
    tags = {}
    for tag, v in (doc.get("dist-tags") or {}).items():
        if v in versions:
            tags[tag] = v
    if "latest" not in tags:
        tags["latest"] = newest(Ecosystem.NPM, versions) or newest(Ecosystem.NPM, versions, stable_only=False)
    doc["dist-tags"] = tags
    return JSONResponse(doc)


async def npm_tarball(name: str, filename: str, request: Request):
    f = fw(request)
    art = f.store.get_artifact("npm", name, filename)
    if not art:
        raise HTTPException(404, "unknown tarball (fetch the package metadata first)")
    return await serve_artifact(request, Ecosystem.NPM, name, art["version"], filename, art["upstream_url"],
                                integrity=art["integrity"])


# =============================================================================== Go
@go_router.get("/{path:path}")
async def go_get(path: str, request: Request):
    f = fw(request)
    if path.startswith("sumdb/"):
        # 404 tells the go command to talk to sum.golang.org directly (checksums stay verified)
        raise HTTPException(404, "sumdb not proxied")
    if path.endswith("/@latest"):
        module, rest = go_unescape(path[: -len("/@latest")]), "@latest"
    elif "/@v/" in path:
        module, _, rest = path.partition("/@v/")
        module = go_unescape(module)
    else:
        raise HTTPException(404, "not a module proxy path")
    internal = f.policy.is_internal(Ecosystem.GO, module)

    try:
        meta = f.internal.go(module) if internal else await f.upstream.go(module)
        if not meta.exists:
            if internal:
                return refusal(await f.evaluate(Ecosystem.GO, module, "*", meta), 404)
            return PlainTextResponse("not found", status_code=404)

        if rest in ("list", "@latest"):
            allowed, decisions = await f.visible_versions(Ecosystem.GO, module, meta)
            if rest == "list":
                return PlainTextResponse("\n".join(allowed) + ("\n" if allowed else ""))
            best = newest(Ecosystem.GO, allowed) or newest(Ecosystem.GO, allowed, stable_only=False)
            if not best:
                return refusal(decisions[newest(Ecosystem.GO, decisions) or next(iter(decisions))])
            rest = f"{best}.info"

        version, _, ext = rest.rpartition(".")
        version = go_unescape(version)
        if ext not in ("info", "mod", "zip") or not version:
            raise HTTPException(404, "not found")

        if internal:
            d = await f.evaluate(Ecosystem.GO, module, version, meta)
            p = f.internal.go_file(module, version, ext)
            if not f.allows(d) or not p:
                return refusal(d, 403 if p else 404)
            return Response(content=p.read_bytes(), media_type="application/zip" if ext == "zip" else "text/plain")

        if ext == "zip":
            return await serve_artifact(request, Ecosystem.GO, module, version, f"{version}.zip",
                                        f.upstream.go_url(module, f"@v/{version}.zip"), media_type="application/zip")
        d = await f.evaluate(Ecosystem.GO, module, version, meta)
        if not f.allows(d):
            return refusal(d)
        r = await f.upstream.go_file(module, version, ext)
        return Response(content=r.content, status_code=r.status_code,
                        media_type="application/json" if ext == "info" else "text/plain")
    except UpstreamError as e:
        return upstream_failed(e)


# =============================================================================== single-port mode
# Everything on one app, each ecosystem under its prefix (tests and local development).
# Must stay at the end of the file: include_router copies the routes defined above.
PREFIXES = {"pypi": "/pypi", "npm": "/npm", "go": "/go"}
router = APIRouter()
router.include_router(pypi_router, prefix=PREFIXES["pypi"])
router.include_router(npm_router, prefix=PREFIXES["npm"])
router.include_router(go_router, prefix=PREFIXES["go"])
