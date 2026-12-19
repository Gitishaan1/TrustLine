"""Security events: the firewall's output interface to the rest of the platform.

Every event is
  1. stored in SQLite (GET /api/events?since=<id> lets the control plane poll), and
  2. appended to data/events.jsonl (easy to ship to a SIEM / attach as evidence), and
  3. POSTed to the control-plane webhook if DEPFW_WEBHOOK_URL is set.

Event envelope (stable contract, see docs/INTERFACES.md):
  {"source": "depfw", "type": "...", "severity": "...", "ts": "...", ...payload}
"""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import httpx

from .db import Store, now_iso

log = logging.getLogger("depfw.events")

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


class EventBus:
    def __init__(self, store: Store, data_dir: Path, webhook_url: str | None = None):
        self.store = store
        self.jsonl = Path(data_dir) / "events.jsonl"
        self.jsonl.parent.mkdir(parents=True, exist_ok=True)
        self.webhook_url = webhook_url
        self._seen: set[tuple] = set()   # suppress identical repeats within one process run
        self._tasks: set[asyncio.Task] = set()

    def emit(self, type_: str, severity: str, payload: dict, dedupe_key: tuple | None = None) -> dict | None:
        if dedupe_key is not None:
            if (type_, *dedupe_key) in self._seen:
                return None
            self._seen.add((type_, *dedupe_key))
        event = {"source": "depfw", "type": type_, "severity": severity, "ts": now_iso(), **payload}
        event["id"] = self.store.add_event(type_, event)
        with self.jsonl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
        log.info("event %s %s %s", type_, severity, payload.get("name", ""))
        if self.webhook_url:
            try:
                task = asyncio.get_running_loop().create_task(self._post(event))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
            except RuntimeError:
                pass  # no event loop (CLI usage): stored + JSONL is enough
        return event

    async def _post(self, event: dict):
        try:
            async with httpx.AsyncClient(timeout=3.0) as c:
                await c.post(self.webhook_url, json=event)
        except httpx.HTTPError as e:
            log.warning("webhook delivery failed (%s); event %s kept in store", e, event["id"])
