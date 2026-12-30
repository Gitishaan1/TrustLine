"""R8: honeytokens, traps that catch stolen secrets.

A honeytoken is a fake credential that nobody legitimate will ever use. We plant it where a thief
would look (a credentials file in the build workspace). If anyone later TRIES it, we know that
something copied the file, and we know where it was planted.

How it works:
  * `HoneytokenService` is a tiny fake "cloud API". It knows the honeytoken keys it has issued.
  * A request that carries a known key  -> alert (a runtime_alert event) and the key is marked burned.
  * A request with an unknown key       -> plain 401, no alert (random noise is not our business).
  * The answer to a honeytoken looks like a normal success, so the thief does not learn it was a trap.

Attackers really do test stolen keys against the real cloud API right away (tools that scan for
secrets also "verify" them), which is why this catches real theft.

Limits: it only catches thieves who USE the key; it cannot tell which process stole it (the flight
recorder, R6, covers that); and the service must be reachable from where the thief tests the key.

    python -m ws6_defences.honeytoken --port 9300
"""
from __future__ import annotations

import argparse
import json
import secrets
import threading
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from framework import events
from framework.config import Config


@dataclass
class Honeytoken:
    token_id: str
    key: str                # looks like a real access key id
    secret: str
    planted_in: str         # where we put it, for example "build-3f9a21bc"
    burned: bool = False


class HoneytokenService:
    def __init__(self, cfg: Config | None = None, on_alert=None):
        self.cfg = cfg
        self.on_alert = on_alert                      # optional callback (for example the kill switch)
        self.tokens: dict = {}                        # key -> Honeytoken
        self.alerts: list = []
        self.lock = threading.Lock()

    def issue(self, planted_in: str) -> Honeytoken:
        token = Honeytoken(token_id=str(uuid.uuid4()), key="tlht_live_" + secrets.token_hex(12),
                           secret=secrets.token_urlsafe(30), planted_in=planted_in)
        with self.lock:
            self.tokens[token.key] = token
        return token

    def credentials_file(self, token: Honeytoken) -> str:
        """The text to put in .aws/credentials (AWS shared-credentials layout)."""
        return (f"[default]\naws_access_key_id = {token.key}\naws_secret_access_key = {token.secret}\n"
                "region = eu-west-1\n")

    def use(self, key: str, source: str, user_agent: str):
        """Called for every request. Returns the Honeytoken if the key was a honeytoken."""
        with self.lock:
            token = self.tokens.get(key)
            if token is None:
                return None
            token.burned = True
        alert = {
            "schema_version": "1.0", "id": str(uuid.uuid4()), "source": "ws6-honeytoken", "workstream": 6,
            "type": "runtime-alert", "severity": "critical",
            "title": "Honeytoken was used: a planted secret was stolen",
            "description": f"Honeytoken {token.token_id} planted in {token.planted_in} was used from {source}",
            "component": f"honeytoken:{token.token_id}", "planted_in": token.planted_in,
            "source_address": source, "user_agent": user_agent[:120],
            "detected_at": events.iso(events.utc_now()), "ground_truth_id": None,
        }
        self.alerts.append(alert)
        if self.cfg is not None:
            events.EventClient(self.cfg).send(events.make_envelope(
                "runtime_alert", "build", token.planted_in, alert, producer="ws6-honeytoken"))
        if self.on_alert:
            self.on_alert(alert)
        return token


def make_server(host: str = "127.0.0.1", port: int = 9300, cfg: Config | None = None, on_alert=None):
    service = HoneytokenService(cfg, on_alert)

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            key = self.headers.get("X-Api-Key") or self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            token = service.use(key, self.client_address[0], self.headers.get("User-Agent", "")) if key else None
            if token:       # looks exactly like a normal success: do not reveal the trap
                code, body = 200, {"account": "123456789012", "user": "ci-deploy", "arn": "arn:aws:iam::123456789012:user/ci-deploy"}
            elif self.path.startswith("/health"):
                code, body = 200, {"status": "ok"}
            else:
                code, body = 401, {"error": "invalid credentials"}
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _answer

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.service = service
    return server


def main() -> None:
    ap = argparse.ArgumentParser(description="R8 honeytoken service (lab only)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9300)
    args = ap.parse_args()
    from framework.config import load_config
    server = make_server(args.host, args.port, load_config())
    print(f"honeytoken service on http://{args.host}:{args.port} (lab only); issue tokens from Python with server.service.issue()")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()