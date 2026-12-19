"""Security events: the firewall's output interface to the rest of the platform.

Every event uses the platform envelope (guide 5.6, built in contract.py) and is
  1. stored in SQLite (GET /api/events?since=<id>, GET /api/events/<event_id>),
  2. appended to data/events.jsonl (easy to attach as evidence), and
  3. for `package_decision` and `finding` only: POSTed to the control plane at
     $TRUSTLINE_API_URL/api/v1/events with `Authorization: Bearer $TRUSTLINE_API_TOKEN`.
     Sending is switched on by setting TRUSTLINE_API_TOKEN.

Our local copy may carry an extra "_local" key (the raw check name and evidence) so
a reviewer can see why something fired. "_local" is never sent to the control plane.
"""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path

import httpx

from . import contract
from .db import Store
from .groundtruth import GroundTruth
from .models import Decision, Ecosystem, Finding
from .purl import to_purl

log = logging.getLogger("depfw.events")

DEFAULT_API_URL = "http://control-plane:8000"


class EventBus:
    def __init__(self, store: Store, data_dir: Path, api_url: str | None = None, api_token: str | None = None,
                 evidence_base: str | None = None, ground_truth: GroundTruth | None = None,
                 transport: httpx.AsyncBaseTransport | None = None):
        self.store = store
        self.jsonl = Path(data_dir) / "events.jsonl"
        self.jsonl.parent.mkdir(parents=True, exist_ok=True)
        self.api_url = (api_url or DEFAULT_API_URL).rstrip("/")
        self.api_token = api_token
        self.evidence_base = (evidence_base or "").rstrip("/")
        self.ground_truth = ground_truth or GroundTruth()
        self.transport = transport
        self._seen: set[tuple] = set()   # suppress identical repeats within one process run
        self._tasks: set[asyncio.Task] = set()

    # ------------------------------------------------------------------ core
    def emit(self, event_type: str, subject_id: str, payload: dict, subject_type: str = "package",
             dedupe_key: tuple | None = None, local: dict | None = None, event_id: str | None = None) -> dict | None:
        if dedupe_key is not None:
            if (event_type, *dedupe_key) in self._seen:
                return None
            self._seen.add((event_type, *dedupe_key))
        event = contract.envelope(event_type, subject_type, subject_id, payload, event_id)
        stored = {**event, "_local": local} if local else event
        self.store.add_event(event_type, stored)
        with self.jsonl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(stored) + "\n")
        log.info("event %s %s", event_type, subject_id)
        if self.api_token and event_type in contract.CONTROL_PLANE_TYPES:
            try:
                task = asyncio.get_running_loop().create_task(self._post(event))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
            except RuntimeError:
                pass  # no event loop (CLI usage): stored + JSONL is enough
        return stored

    async def _post(self, event: dict):
        try:
            async with httpx.AsyncClient(timeout=3.0, transport=self.transport) as c:
                r = await c.post(f"{self.api_url}/api/v1/events", json=event,
                                 headers={"Authorization": f"Bearer {self.api_token}"})
            if r.status_code >= 400:
                # 422 means the control plane says our event breaks the contract: log its reason.
                log.warning("control plane refused event %s: HTTP %s %s",
                            event["event_id"], r.status_code, r.text[:300])
        except httpx.HTTPError as e:
            log.warning("control plane unreachable (%s); event %s kept in local log", e, event["event_id"])

    async def flush(self):
        """Wait until queued deliveries are done (tests, shutdown)."""
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    # ------------------------------------------------------------------ helpers
    def evidence_ref(self, event_id: str) -> str:
        return f"{self.evidence_base}/api/events/{event_id}" if self.evidence_base else f"events.jsonl#{event_id}"

    def finding(self, f: Finding, eco: Ecosystem, name: str, version: str, dedupe_key: tuple | None = None):
        """A suspicious result as a `finding` event in the common finding format."""
        purl = to_purl(eco, name, version)
        event_id = str(uuid.uuid4())
        doc = contract.finding(f, purl, name, version,
                               ground_truth_id=self.ground_truth.lookup(eco, name, version),
                               evidence_ref=self.evidence_ref(event_id))
        return self.emit("finding", purl, doc, dedupe_key=dedupe_key, event_id=event_id,
                         local={"check": f.check, "verdict": f.verdict.value, "evidence": f.evidence})

    def decision(self, d: Decision, enforced: bool, actor: str = contract.SOURCE, dedupe: bool = True):
        purl = to_purl(d.ecosystem, d.name, d.version)
        key = (d.ecosystem, d.name, d.version, d.verdict) if dedupe else None
        return self.emit("package_decision", purl, contract.decision_payload(d, purl, enforced, actor), dedupe_key=key)

    def manual_decision(self, eco: Ecosystem, name: str, version: str | None, decision: str,
                        rule: str, reason: str, actor: str):
        """A human or automated action (approve, block, quarantine, release) as a package_decision."""
        purl = to_purl(eco, name, version)
        return self.emit("package_decision", purl,
                         contract.manual_decision_payload(eco, name, version, purl, decision, rule, reason, actor))
