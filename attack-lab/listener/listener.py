"""The attack listener.

A tiny web server that plays the "attacker's server" in every simulation. Payloads
send it one request (a "beacon") to prove they ran. The runner then asks the
listener "did attack A03, run <id>, call you?".

Endpoints
    GET|POST /beacon?attack=A03&run=<run id>      record a beacon
    GET      /beacons?attack=A03&run=<id>&since=  list beacons (read only)
    GET      /health

Run it only inside the lab. It binds to 127.0.0.1 unless you pass --host.
"""
from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


class ListenerState:
    def __init__(self, log_path: Path | None = None):
        self.beacons: list = []
        self.lock = threading.Lock()
        self.log_path = log_path

    def add(self, record: dict) -> None:
        with self.lock:
            self.beacons.append(record)
            if self.log_path:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")

    def query(self, attack: str | None, run: str | None, since: float | None) -> list:
        with self.lock:
            return [b for b in self.beacons
                    if (not attack or b["attack"] == attack)
                    and (not run or b["run"] == run)
                    and (since is None or b["epoch"] >= since)]


def make_handler(state: ListenerState):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict | str) -> None:
            data = (json.dumps(body) if isinstance(body, dict) else body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json" if isinstance(body, dict) else "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _beacon(self, body_preview: str = "") -> None:
            query = parse_qs(urlparse(self.path).query)
            record = {
                "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "epoch": time.time(),
                "attack": (query.get("attack") or [""])[0],
                "run": (query.get("run") or [""])[0],
                "source": self.client_address[0],
                "body_preview": body_preview[:200],
            }
            state.add(record)
            self._send(200, "ok")

        def do_GET(self):
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)
            if parsed.path == "/health":
                self._send(200, {"status": "ok"})
            elif parsed.path == "/beacon":
                self._beacon()
            elif parsed.path == "/beacons":
                since = query.get("since", [None])[0]
                found = state.query((query.get("attack") or [None])[0],
                                    (query.get("run") or [None])[0],
                                    float(since) if since else None)
                self._send(200, {"beacons": found})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if urlparse(self.path).path != "/beacon":
                self._send(404, {"error": "not found"})
                return
            length = min(int(self.headers.get("Content-Length", "0") or 0), 4096)
            body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            self._beacon(body)

        def log_message(self, *args):  # keep the console quiet
            pass

    return Handler


def make_server(host: str = "127.0.0.1", port: int = 9999, log_path: Path | None = None):
    state = ListenerState(log_path)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    server.state = state  # handy for tests
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustLine attack listener (lab only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--log", default="results/beacons.jsonl")
    args = parser.parse_args()
    server = make_server(args.host, args.port, Path(args.log))
    print(f"attack listener on http://{args.host}:{args.port}  (lab use only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
