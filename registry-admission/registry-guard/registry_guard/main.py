"""registry-guard web service (FastAPI).

It sits in front of Zot and passes every request through unchanged, except:
  * PUT /v2/<name>/manifests/<tag>  -> checked by rules.decide_tag_push()
  * GET /health                     -> our own health check (guide 5.7)

Everything else (blob uploads, pulls, catalog, cosign signatures) is
streamed straight to Zot, so large image layers never sit in memory.
Authentication is still done by Zot (htpasswd): the guard forwards the
client's Authorization header and never logs it.

Run locally:  uvicorn registry_guard.main:app --port 5000
Settings (environment variables):
  ZOT_URL               where Zot listens (default http://zot:5000)
  GUARD_DENIED_TAGS     comma-separated tags that may never be pushed (default "latest")
  TRUSTLINE_API_URL / TRUSTLINE_API_TOKEN   control plane for finding events
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import Callable, Optional

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from trustline_evidence import events

from . import rules

log = logging.getLogger("registry-guard")
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(name)s %(levelname)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per proxied request would flood the log

MAX_MANIFEST_BYTES = 4 * 1024 * 1024  # OCI recommends registries accept at least 4 MiB manifests
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "trailers", "transfer-encoding", "upgrade", "host"}
MANIFEST_MEDIA_TYPES = ", ".join([
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
])


def oci_error(status: int, code: str, message: str, detail: Optional[dict] = None) -> JSONResponse:
    """Error body in the format container tools understand (OCI distribution spec)."""
    return JSONResponse(status_code=status, content={"errors": [{"code": code, "message": message, "detail": detail or {}}]})


def report_overwrite_attempt(repository: str, tag: str, existing: str, attempted: str) -> None:
    """Send a finding to the control plane (runs in the background, never blocks the reply)."""
    finding = events.new_finding(
        source="registry-guard",
        type="policy-violation",
        severity="high",
        title="Attempt to overwrite an immutable image tag",
        description=(f"A push tried to point {repository}:{tag} at {attempted}, but it already points at "
                     f"{existing}. TrustLine tags are immutable, so the push was refused."),
        artifact=existing,
        evidence_ref=f"registry-guard log: PUT /v2/{repository}/manifests/{tag}",
    )
    event = events.new_event("finding", "ws4-registry-guard", "artifact", existing, finding)
    events.send_event(event, spool_path=os.environ.get("TRUSTLINE_EVENT_SPOOL"))


def create_app(upstream: Optional[str] = None, transport: Optional[httpx.AsyncBaseTransport] = None,
               reporter: Callable[..., None] = report_overwrite_attempt) -> FastAPI:
    upstream = (upstream or os.environ.get("ZOT_URL", "http://zot:5000")).rstrip("/")
    denied = frozenset(t.strip() for t in os.environ.get("GUARD_DENIED_TAGS", "latest").split(",") if t.strip())
    client = httpx.AsyncClient(base_url=upstream, transport=transport, follow_redirects=False,
                               timeout=httpx.Timeout(connect=10.0, read=600.0, write=600.0, pool=10.0))

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await client.aclose()  # close upstream connections on shutdown

    app = FastAPI(title="TrustLine registry-guard", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    def forward_headers(request: Request) -> list:
        return [(k, v) for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP]

    def copy_response_headers(resp: httpx.Response) -> list:
        out = []
        for key, value in resp.headers.multi_items():
            if key.lower() in HOP_BY_HOP:
                continue
            if key.lower() == "location" and value.startswith(upstream):
                value = value[len(upstream):] or "/"  # never reveal the internal Zot address
            out.append((key.lower().encode("latin-1"), value.encode("latin-1")))
        return out

    async def pass_through(request: Request, body: Optional[bytes] = None) -> Response:
        url = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        upstream_request = client.build_request(
            request.method, url, headers=forward_headers(request),
            content=body if body is not None else request.stream(),
        )
        try:
            resp = await client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            log.error("registry backend unavailable: %s", exc.__class__.__name__)
            return oci_error(502, "UNAVAILABLE", "registry backend unavailable, try again later")
        headers = copy_response_headers(resp)
        if request.method == "HEAD":
            await resp.aclose()
            response = Response(status_code=resp.status_code)
        else:
            response = StreamingResponse(resp.aiter_raw(), status_code=resp.status_code,
                                         background=BackgroundTask(resp.aclose))
        response.raw_headers = headers  # keep upstream headers exactly (Content-Length, Docker-Content-Digest, ...)
        return response

    async def current_digest(request: Request, name: str, tag: str) -> Optional[str]:
        """What the tag points at now (None = tag does not exist yet)."""
        headers = {"Accept": MANIFEST_MEDIA_TYPES}
        if "authorization" in request.headers:
            headers["Authorization"] = request.headers["authorization"]
        resp = await client.head(f"/v2/{name}/manifests/{tag}", headers=headers)
        if resp.status_code == 404:
            return None
        if resp.status_code == 200:
            return resp.headers.get("docker-content-digest")
        raise PermissionError(resp.status_code)

    @app.get("/health")
    async def health():
        try:
            resp = await client.get("/v2/", timeout=3.0)
            healthy = resp.status_code < 500
        except httpx.HTTPError:
            healthy = False
        body = {"status": "ok" if healthy else "degraded", "service": "registry-guard", "backend": "zot",
                "backend_reachable": healthy}
        return JSONResponse(status_code=200 if healthy else 503, content=body)

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
    async def proxy(path: str, request: Request):
        target = rules.parse_manifest_path(request.url.path)
        if request.method != "PUT" or target is None or rules.is_digest_reference(target[1]):
            return await pass_through(request)  # not a "push manifest under a tag": nothing to check

        name, tag = target
        body = await request.body()
        if len(body) > MAX_MANIFEST_BYTES:
            return oci_error(413, "MANIFEST_INVALID", "manifest too large")
        new_digest = rules.manifest_digest(body)
        try:
            needs_lookup = not rules.is_sigstore_tag(tag) and tag not in denied
            existing = await current_digest(request, name, tag) if needs_lookup else None
        except PermissionError:
            return await pass_through(request, body)  # e.g. 401: let Zot answer with its auth challenge
        except httpx.HTTPError:
            return oci_error(502, "UNAVAILABLE", "registry backend unavailable, try again later")

        allowed, reason = rules.decide_tag_push(tag, existing, new_digest, denied)
        if allowed:
            return await pass_through(request, body)

        log.warning("DENIED push %s:%s (%s)", name, tag, reason)
        response = oci_error(403, "DENIED", reason, {"repository": name, "tag": tag,
                                                    "existing_digest": existing, "attempted_digest": new_digest})
        if existing and existing != new_digest:  # a real overwrite attempt: report it as a finding
            response.background = BackgroundTask(reporter, name, tag, existing, new_digest)
        return response

    return app


app = create_app()
