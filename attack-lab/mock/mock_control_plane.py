"""A stand-in for the real control plane (WS5), for building and testing alone.

It accepts and validates events exactly like the team contract says, stores them
in memory, and lets you read them back.

    POST /api/v1/events                 -> 202 accepted, 422 with the reason if invalid
    GET  /api/v1/events?since=&event_type=a,b&producer=   (the endpoint we ask WS5 to add)
    GET  /health

Set MOCK_TOKEN to require "Authorization: Bearer <token>".
"""
from __future__ import annotations

import argparse
import json
import os
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

EVENT_TYPES = {
    "finding", "package_decision", "build_completed", "sbom_published",
    "attestation_published", "artifact_signed", "policy_decision", "runtime_alert",
    "response_action", "attack_run",
}
# "attack" is a proposed addition to the contract (see README).
SUBJECT_TYPES = {"artifact", "package", "commit", "build", "attack"}
REQUIRED = ("schema_version", "event_id", "event_type", "timestamp", "producer", "subject", "payload")


def validate_event(event) -> str | None:
    """Return a reason string if the event is invalid, otherwise None."""
    if not isinstance(event, dict):
        return "event must be a JSON object"
    for key in REQUIRED:
        if key not in event:
            return f"missing field '{key}'"
    if event["schema_version"] != "1.0":
        return "schema_version must be '1.0'"
    if event["event_type"] not in EVENT_TYPES:
        return f"unknown event_type '{event['event_type']}'"
    subject = event["subject"]
    if not isinstance(subject, dict) or subject.get("type") not in SUBJECT_TYPES or not subject.get("id"):
        return "subject must be {type, id} with a known type"
    if not isinstance(event["payload"], dict):
        return "payload must be an object"
    try:
        datetime.fromisoformat(str(event["timestamp"]).replace("Z", "+00:00"))
    except ValueError:
        return "timestamp must be ISO 8601"
    return None


class State:
    def __init__(self, token: str = ""):
        self.events: list = []
        self.lock = threading.Lock()
        self.token = token


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorised(self) -> bool:
            if not state.token:
                return True
            return self.headers.get("Authorization", "") == f"Bearer {state.token}"

        def do_POST(self):
            if urlparse(self.path).path != "/api/v1/events":
                return self._send(404, {"error": "not found"})
            if not self._authorised():
                return self._send(401, {"error": "bad or missing token"})
            length = int(self.headers.get("Content-Length", "0") or 0)
            try:
                event = json.loads(self.rfile.read(length) or b"null")
            except json.JSONDecodeError:
                return self._send(422, {"error": "body is not valid JSON"})
            reason = validate_event(event)
            if reason:
                return self._send(422, {"error": reason})
            with state.lock:
                state.events.append(event)
            self._send(202, {"accepted": event["event_id"]})

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                return self._send(200, {"status": "ok"})
            if parsed.path != "/api/v1/events":
                return self._send(404, {"error": "not found"})
            if not self._authorised():
                return self._send(401, {"error": "bad or missing token"})
            query = parse_qs(parsed.query)
            since = query.get("since", [None])[0]
            types = (query.get("event_type", [""])[0] or "").split(",")
            types = {t for t in types if t}
            producer = query.get("producer", [""])[0]
            with state.lock:
                found = list(state.events)
            if since:
                limit = datetime.fromisoformat(since.replace("Z", "+00:00"))
                found = [e for e in found
                         if datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")) >= limit]
            if types:
                found = [e for e in found if e["event_type"] in types]
            if producer:
                found = [e for e in found if e["producer"].startswith(producer)]
            self._send(200, {"events": found})

        def log_message(self, *args):
            pass

    return Handler


def make_server(host: str = "127.0.0.1", port: int = 8000, token: str = ""):
    state = State(token)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    server.state = state
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Mock control plane (for local testing only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    server = make_server(args.host, args.port, os.environ.get("MOCK_TOKEN", ""))
    print(f"mock control plane on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
