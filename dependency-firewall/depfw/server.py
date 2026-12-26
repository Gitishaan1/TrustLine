"""Application factories.

Lab layout (guide 5.3), one process, service name `depfw`:
    8100  admin API: /health, /admin/..., /api/...
    8101  PyPI proxy   (pip --index-url http://depfw:8101/simple/)
    8102  npm proxy    (registry=http://depfw:8102/)
    8103  Go proxy     (GOPROXY=http://depfw:8103)

create_port_router() builds that: one small FastAPI app per port, all sharing one
Firewall object, and PortRouter sends each request to the app for the port it
arrived on. create_app() puts everything on one port (tests, local development).
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from . import api, proxy
from .config import ADMIN_PORT, GO_PORT, NPM_PORT, PYPI_PORT, Policy, load_policy, service_url
from .db import Store
from .events import EventBus
from .firewall import Firewall
from .groundtruth import GroundTruth
from .internal import InternalRegistry
from .upstream import Upstream


def build_firewall(policy: Policy, transport: httpx.AsyncBaseTransport | None = None, db_path=None,
                   events_transport: httpx.AsyncBaseTransport | None = None) -> Firewall:
    """Shared settings come from the environment (guide 5.9): TRUSTLINE_API_URL and
    TRUSTLINE_API_TOKEN for the control plane, DEPFW_URL for links back to us,
    DEPFW_GROUND_TRUTH for VulnMart's ground_truth.json."""
    store = Store(db_path or policy.data_dir / "depfw.sqlite3")
    events = EventBus(
        store, policy.data_dir,
        api_url=os.environ.get("TRUSTLINE_API_URL"),
        api_token=os.environ.get("TRUSTLINE_API_TOKEN") or None,
        evidence_base=service_url(ADMIN_PORT),
        ground_truth=GroundTruth.load(os.environ.get("DEPFW_GROUND_TRUTH")),
        transport=events_transport,
    )
    return Firewall(
        policy=policy,
        store=store,
        upstream=Upstream(policy, transport=transport),
        internal=InternalRegistry(policy.internal_registry_dir),
        events=events,
    )


def _lifespan(fw: Firewall):
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        await fw.events.flush()
        await fw.upstream.close()
    return lifespan


def _new_app(title: str, fw: Firewall, cache: proxy.ArtifactCache, lifespan=None, link_prefixes=None) -> FastAPI:
    app = FastAPI(title=title, version="0.2.0", lifespan=lifespan)

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

        return response

    app.state.fw = fw
    app.state.cache = cache
    app.state.link_prefixes = link_prefixes or {}

    return app

def create_app(policy: Policy | None = None, transport: httpx.AsyncBaseTransport | None = None, db_path=None) -> FastAPI:
    """Single-port mode: every route on one app (/health, /admin, /api, /pypi, /npm, /go)."""
    policy = policy or load_policy()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    fw = build_firewall(policy, transport, db_path)
    app = _new_app("depfw - dependency firewall", fw, proxy.ArtifactCache(policy.data_dir / "cache"),
                   _lifespan(fw), proxy.PREFIXES)
    app.include_router(api.health_router)
    app.include_router(api.admin_router)
    app.include_router(api.router)
    app.include_router(proxy.router)
    return app


def create_port_apps(policy: Policy | None = None, transport: httpx.AsyncBaseTransport | None = None,
                     db_path=None) -> dict[int, FastAPI]:
    """One app per contract port, sharing one Firewall (one database, one event log)."""
    policy = policy or load_policy()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    fw = build_firewall(policy, transport, db_path)
    cache = proxy.ArtifactCache(policy.data_dir / "cache")

    admin = _new_app("depfw admin API", fw, cache, _lifespan(fw))
    admin.include_router(api.health_router)
    admin.include_router(api.admin_router)
    admin.include_router(api.router)

    apps = {ADMIN_PORT: admin}
    for port, title, router in ((PYPI_PORT, "depfw PyPI proxy", proxy.pypi_router),
                                (NPM_PORT, "depfw npm proxy", proxy.npm_router),
                                (GO_PORT, "depfw Go proxy", proxy.go_router)):
        app = _new_app(title, fw, cache)
        app.include_router(router)
        apps[port] = app
    return apps


class PortRouter:
    """ASGI app that hands each request to the app for the local port it arrived on.
    The lifespan (startup/shutdown) goes to the admin app, which owns the shared resources."""

    def __init__(self, apps: dict[int, FastAPI]):
        self.apps = apps

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.apps[ADMIN_PORT](scope, receive, send)
        port = (scope.get("server") or (None, None))[1]
        app = self.apps.get(port)
        if app is None:
            await send({"type": "http.response.start", "status": 404,
                        "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"depfw: no service on this port"})
            return
        await app(scope, receive, send)


def create_port_router(policy: Policy | None = None, transport: httpx.AsyncBaseTransport | None = None,
                       db_path=None) -> PortRouter:
    return PortRouter(create_port_apps(policy, transport, db_path))
