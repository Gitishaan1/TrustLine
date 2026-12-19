"""FastAPI application factory."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from . import api, proxy
from .config import ADMIN_PORT, Policy, load_policy, service_url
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
    app.include_router(api.health_router)
    app.include_router(api.admin_router)
    app.include_router(api.router)
    app.include_router(proxy.router)
    return app
