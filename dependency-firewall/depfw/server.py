"""FastAPI application factory."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from . import api, proxy
from .config import Policy, load_policy
from .db import Store
from .events import EventBus
from .firewall import Firewall
from .internal import InternalRegistry
from .upstream import Upstream


def build_firewall(policy: Policy, transport: httpx.AsyncBaseTransport | None = None, db_path=None) -> Firewall:
    store = Store(db_path or policy.data_dir / "depfw.sqlite3")
    return Firewall(
        policy=policy,
        store=store,
        upstream=Upstream(policy, transport=transport),
        internal=InternalRegistry(policy.internal_registry_dir),
        events=EventBus(store, policy.data_dir, policy.webhook_url),
    )


def create_app(policy: Policy | None = None, transport: httpx.AsyncBaseTransport | None = None, db_path=None) -> FastAPI:
    policy = policy or load_policy()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    fw = build_firewall(policy, transport, db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        await fw.upstream.close()

    app = FastAPI(title="depfw - dependency firewall", version="0.1.0", lifespan=lifespan)
    app.state.fw = fw
    app.state.cache = proxy.ArtifactCache(policy.data_dir / "cache")
    app.include_router(api.router)
    app.include_router(proxy.router)
    return app
