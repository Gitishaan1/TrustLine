"""depfw command line.

  depfw serve [--host 0.0.0.0]                        lab ports: 8100 admin, 8101 PyPI, 8102 npm, 8103 Go
  depfw serve --single-port 8100                      everything on one port (local development)
  depfw lockcheck PATH [--policy-url URL] [--format text|json|sarif|findings]   CI gate
  depfw capscan FILE                                  R1: capabilities of one archive
  depfw capdiff OLD_FILE NEW_FILE                     R1: what changed between two archives
  depfw quarantine [--status pending]                 list the review queue
  depfw approve ID --note "..."                      release a quarantined version
  depfw reject ID --note "..."
  depfw deny ECOSYSTEM NAME [--version V] --reason "..."   block immediately (incident response)
  depfw killswitch on|off --reason "..."
  depfw score ECOSYSTEM NAME [--version V]            R7 trust score breakdown

Admin commands talk to the admin API on port 8100 of $DEPFW_URL (the shared lab variable,
e.g. http://depfw; default http://127.0.0.1) with $DEPFW_ADMIN_TOKEN, so every action is
attributed and lands in the event log.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx


def _server() -> str:
    from .config import ADMIN_PORT, service_url
    return service_url(ADMIN_PORT, default_base="http://127.0.0.1")


def _admin_headers() -> dict:
    token = os.environ.get("DEPFW_ADMIN_TOKEN")
    if not token:
        sys.exit("DEPFW_ADMIN_TOKEN is not set")
    return {"Authorization": f"Bearer {token}", "X-Depfw-User": os.environ.get("DEPFW_USER") or os.environ.get("USERNAME") or os.environ.get("USER", "cli")}


def _call(method: str, path: str, admin: bool = False, **kw):
    try:
        r = httpx.request(method, _server() + path, headers=_admin_headers() if admin else None, timeout=120, **kw)
    except httpx.HTTPError as e:
        sys.exit(f"cannot reach firewall at {_server()}: {e}")
    if r.status_code >= 400:
        sys.exit(f"error {r.status_code}: {r.text}")
    return r.json()


def _print(obj):
    print(json.dumps(obj, indent=2, default=str))


def cmd_serve(a):
    import socket

    import uvicorn

    from .config import ADMIN_PORT, GO_PORT, NPM_PORT, PYPI_PORT, load_policy
    from .server import create_app, create_port_router
    policy = load_policy(a.policy)
    if a.single_port:
        uvicorn.run(create_app(policy), host=a.host, port=a.single_port)
        return
    # One server process listening on the four contract ports (guide 5.3).
    ports = (ADMIN_PORT, PYPI_PORT, NPM_PORT, GO_PORT)
    sockets = [socket.create_server((a.host, port)) for port in ports]
    print(f"depfw listening on {a.host}: admin {ADMIN_PORT}, PyPI {PYPI_PORT}, npm {NPM_PORT}, Go {GO_PORT}",
          flush=True)
    uvicorn.Server(uvicorn.Config(create_port_router(policy), lifespan="on")).run(sockets=sockets)


def cmd_lockcheck(a):
    from . import lockfile
    res = lockfile.check_path(a.path, allowed_index=a.index, allowed_registry=a.registry)
    if a.policy_url:
        lockfile.check_policy(res, a.policy_url)
    if a.format == "sarif":
        out = json.dumps(lockfile.to_sarif(res), indent=2)
    elif a.format == "findings":   # common finding format; repo/commit from GitHub Actions if present
        out = json.dumps(lockfile.to_findings(res, os.environ.get("GITHUB_REPOSITORY"),
                                              os.environ.get("GITHUB_SHA")), indent=2)
    elif a.format == "json":
        out = json.dumps(lockfile.to_json(res), indent=2)
    else:
        lines = [f"checked {len(res.files)} file(s), {len(res.packages)} locked package(s)"]
        for f in sorted(res.findings, key=lambda f: -lockfile.SEVERITIES.index(f.severity)):
            lines.append(f"  [{f.severity.upper():8}] {f.rule:22} {f.file}:{f.line}  {f.message}")
        lines.append("RESULT: " + ("FAIL" if res.failed(a.fail_on) else "PASS"))
        out = "\n".join(lines)
    if a.output:
        Path(a.output).write_text(out, encoding="utf-8")
    else:
        print(out)
    return 1 if res.failed(a.fail_on) else 0


def cmd_capscan(a):
    from . import capabilities
    _print(capabilities.scan(Path(a.file).read_bytes(), Path(a.file).name).to_dict())


def cmd_capdiff(a):
    from . import capabilities
    old = capabilities.scan(Path(a.old).read_bytes(), Path(a.old).name).to_dict()
    new = capabilities.scan(Path(a.new).read_bytes(), Path(a.new).name).to_dict()
    d = capabilities.diff(old, new)
    _print(d)
    return 1 if d["added"] else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="depfw", description="Dependency firewall")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--single-port", type=int, metavar="PORT",
                   help="serve everything on one port (/api, /admin, /pypi, /npm, /go) instead of 8100-8103")
    s.add_argument("--policy", default=os.environ.get("DEPFW_POLICY", "policy/policy.yaml"))
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("lockcheck")
    s.add_argument("path")
    s.add_argument("--policy-url", help="also evaluate every locked package against the running firewall admin API, e.g. http://depfw:8100")
    s.add_argument("--index", help="allowed pip index URL, e.g. http://depfw:8101/simple/")
    s.add_argument("--registry", help="allowed npm registry URL, e.g. http://depfw:8102/")
    s.add_argument("--format", choices=["text", "json", "sarif", "findings"], default="text")
    s.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cmd_lockcheck)

    s = sub.add_parser("capscan")
    s.add_argument("file")
    s.set_defaults(fn=cmd_capscan)

    s = sub.add_parser("capdiff")
    s.add_argument("old")
    s.add_argument("new")
    s.set_defaults(fn=cmd_capdiff)

    s = sub.add_parser("quarantine")
    s.add_argument("--status", choices=["pending", "approved", "rejected"])
    s.set_defaults(fn=lambda a: _print(_call("GET", "/api/quarantine", params={"status": a.status} if a.status else None)))

    for verb in ("approve", "reject"):
        s = sub.add_parser(verb)
        s.add_argument("id", type=int)
        s.add_argument("--note", required=True)
        s.set_defaults(fn=lambda a, v=verb: _print(_call("POST", f"/api/quarantine/{a.id}/{v}", admin=True, json={"note": a.note})))

    s = sub.add_parser("deny")
    s.add_argument("ecosystem", choices=["pypi", "npm", "go"])
    s.add_argument("name")
    s.add_argument("--version", default="*")
    s.add_argument("--reason", required=True)
    s.set_defaults(fn=lambda a: _print(_call("POST", "/api/deny", admin=True, json={
        "ecosystem": a.ecosystem, "name": a.name, "version": a.version, "reason": a.reason})))

    s = sub.add_parser("killswitch")
    s.add_argument("state", choices=["on", "off"])
    s.add_argument("--reason", default="")
    s.set_defaults(fn=lambda a: _print(_call("POST", "/api/killswitch", admin=True,
                                             json={"enabled": a.state == "on", "reason": a.reason})))

    s = sub.add_parser("score")
    s.add_argument("ecosystem", choices=["pypi", "npm", "go"])
    s.add_argument("name")
    s.add_argument("--version")
    s.set_defaults(fn=lambda a: _print(_call("GET", f"/api/score/{a.ecosystem}/{a.name}",
                                             params={"version": a.version} if a.version else None)))

    a = p.parse_args(argv)
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
