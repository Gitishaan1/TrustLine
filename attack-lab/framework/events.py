"""Talking to the control plane.

Two jobs:
  1. SEND events (attack_run start/finish) in the common envelope from the team guide.
  2. READ events back, to find out whether a defender noticed the attack.

If the control plane is down, outgoing events are saved to results/outbox.jsonl
so no evidence is lost; flush them later with `run_attack.py flush-outbox`.

The READ side relies on an endpoint that is NOT yet in the team contract:
    GET /api/v1/events?since=<iso time>&event_type=a,b&producer=<prefix>
Ask WS5 to add it (see README, "Contract change requests"). If their endpoint
looks different, change fetch_events() below. It is the only place that knows.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

from . import safety
from .config import Config

PRODUCER = "ws6-attack-lab"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def make_envelope(event_type: str, subject_type: str, subject_id: str, payload: dict,
                  producer: str = PRODUCER) -> dict:
    """Build an event in the common envelope (team guide, section 5.6)."""
    return {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "timestamp": iso(utc_now()),
        "producer": producer,
        "subject": {"type": subject_type, "id": subject_id},
        "payload": payload,
    }


class EventClient:
    def __init__(self, cfg: Config):
        self.cfg = cfg

    # ---- sending -------------------------------------------------------
    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.cfg.api_token:
            headers["Authorization"] = f"Bearer {self.cfg.api_token}"
        return headers

    def send(self, envelope: dict) -> bool:
        """POST one event. Returns True if delivered; otherwise saves it to the outbox."""
        try:
            resp = safety.guarded_request(
                self.cfg, "POST", f"{self.cfg.api_url}/api/v1/events",
                headers=self._headers(), data=json.dumps(envelope).encode("utf-8"), timeout=5)
            if resp.status == 202:
                return True
            self._outbox(envelope, f"HTTP {resp.status}: {resp.text()[:200]}")
        except (OSError, safety.SafetyViolation) as exc:
            self._outbox(envelope, f"{type(exc).__name__}: {exc}")
        return False

    def _outbox(self, envelope: dict, reason: str) -> None:
        self.cfg.results_dir.mkdir(parents=True, exist_ok=True)
        with open(self.cfg.results_dir / "outbox.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"reason": reason, "envelope": envelope}) + "\n")

    def flush_outbox(self) -> tuple:
        """Try to deliver saved events again. Returns (delivered, still_waiting)."""
        path = self.cfg.results_dir / "outbox.jsonl"
        if not path.exists():
            return 0, 0
        lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        path.unlink()
        delivered = 0
        for item in lines:
            if self.send(item["envelope"]):
                delivered += 1
        waiting = 0
        new_path = self.cfg.results_dir / "outbox.jsonl"
        if new_path.exists():
            waiting = len(new_path.read_text(encoding="utf-8").splitlines())
        return delivered, waiting

    # ---- reading -------------------------------------------------------
    def fetch_events(self, since: datetime, event_types: list) -> list:
        """Ask the control plane for events newer than `since`. Raises OSError if unreachable."""
        query = urlencode({"since": iso(since), "event_type": ",".join(event_types)})
        resp = safety.guarded_request(
            self.cfg, "GET", f"{self.cfg.api_url}/api/v1/events?{query}",
            headers=self._headers(), timeout=5)
        if resp.status != 200:
            raise OSError(f"control plane answered HTTP {resp.status} to the events query")
        data = resp.json()
        return data["events"] if isinstance(data, dict) else data


# --------------------------------------------------------------------------
# Detection matching
# --------------------------------------------------------------------------
def _fill(text: str, placeholders: dict) -> str:
    for key, value in placeholders.items():
        text = text.replace("{" + key + "}", value)
    return text


def event_matches(event: dict, detection: dict, placeholders: dict, since: datetime) -> bool:
    """Does this event count as a defender noticing the attack?

    Events produced by the attack lab itself never count (otherwise we would
    "detect" our own attack_run events).
    """
    if str(event.get("producer", "")).startswith(PRODUCER):
        return False
    if event.get("event_type") not in detection["event_types"]:
        return False
    try:
        # Event timestamps only have whole-second precision, so compare against the
        # start time rounded down to the second (otherwise a defender that reacts in
        # the same second as the attack started would be wrongly ignored).
        if parse_iso(event["timestamp"]) < since.replace(microsecond=0):
            return False
    except (KeyError, ValueError):
        return False

    match = detection.get("match", {})
    if "producer_prefix" in match:
        if not str(event.get("producer", "")).startswith(_fill(match["producer_prefix"], placeholders)):
            return False
    if "subject_contains" in match:
        needle = _fill(match["subject_contains"], placeholders).lower()
        if needle not in str(event.get("subject", {}).get("id", "")).lower():
            return False
    # payload_exclude: {decision: [allow]} means "an event whose payload.decision is allow does
    # NOT count". Needed because a firewall also reports its harmless "allow" decisions.
    for key, bad_values in (match.get("payload_exclude") or {}).items():
        if event.get("payload", {}).get(key) in bad_values:
            return False
    if "payload_contains" in match:
        needle = _fill(match["payload_contains"], placeholders).lower()
        if needle not in json.dumps(event.get("payload", {}), sort_keys=True).lower():
            return False
    return True


def poll_for_detection(client: EventClient, detection: dict, placeholders: dict,
                       since: datetime, timeout: float, interval: float):
    """Wait up to `timeout` seconds for a matching event.

    Returns (event_or_None, source_reachable). source_reachable is False only if
    every single attempt to read from the control plane failed; in that case we
    cannot honestly say "missed".
    """
    deadline = time.monotonic() + timeout
    any_success = False
    while True:
        try:
            events = client.fetch_events(since, detection["event_types"])
            any_success = True
            for event in events:
                if event_matches(event, detection, placeholders, since):
                    return event, True
        except (OSError, ValueError, KeyError, safety.SafetyViolation):
            pass
        if time.monotonic() >= deadline:
            return None, any_success
        time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
