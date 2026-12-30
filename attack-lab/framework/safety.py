"""The safety guard.

Every network call and every command an attack makes must go through the
functions in this file. They refuse anything that could leave the lab, and they
write every decision (allowed or denied) to results/audit.log so you can show
the examiners a trace of safe behaviour.

Rules enforced here:
  1. The environment variable TRUSTLINE_LAB must be "1".
  2. A host must be on the allowlist AND every address it resolves to must be a
     private or loopback address (never public, never link-local such as the
     cloud metadata address 169.254.169.254).
  3. Only http and https. Redirects are NOT followed (a redirect could send a
     request outside the lab).
  4. Commands are a list (no shell) and the program must be on the allowlist.
  5. The only file an attack payload may create is /tmp/trustline-marker-<id>.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .config import Config

ATTACK_ID_RE = re.compile(r"^A\d{2}$")


class SafetyViolation(Exception):
    """Raised when something is not allowed inside the lab."""


@dataclass
class Response:
    status: int
    body: bytes
    headers: dict

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.body.decode("utf-8"))


# --------------------------------------------------------------------------
# Audit log
# --------------------------------------------------------------------------
def audit(cfg: Config, action: str, target: str, allowed: bool, detail: str = "") -> None:
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "action": action,
        "target": target,
        "allowed": allowed,
        "detail": detail,
    }
    with open(cfg.results_dir / "audit.log", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


# --------------------------------------------------------------------------
# Rule 1: the lab flag
# --------------------------------------------------------------------------
def require_lab(cfg: Config) -> None:
    if os.environ.get("TRUSTLINE_LAB") != "1":
        audit(cfg, "require_lab", "-", False, "TRUSTLINE_LAB is not set to 1")
        raise SafetyViolation(
            "Refusing to run: set TRUSTLINE_LAB=1 to confirm you are inside the isolated lab."
        )


# --------------------------------------------------------------------------
# Rule 2: hosts and addresses
# --------------------------------------------------------------------------
def _check_host(host: str, cfg: Config) -> None:
    if not host:
        raise SafetyViolation("URL has no host")
    if host.lower() not in cfg.allowed_hosts:
        raise SafetyViolation(f"host '{host}' is not on the lab allowlist")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SafetyViolation(f"cannot resolve '{host}': {exc}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast or not ip.is_private:
            raise SafetyViolation(f"'{host}' resolves to {ip}, which is not a lab address")


def check_url(url: str, cfg: Config) -> str:
    """Return the URL if it is safe, otherwise raise SafetyViolation."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        audit(cfg, "check_url", url, False, "scheme not allowed")
        raise SafetyViolation(f"scheme '{parsed.scheme}' is not allowed")
    try:
        _check_host(parsed.hostname or "", cfg)
    except SafetyViolation as exc:
        audit(cfg, "check_url", url, False, str(exc))
        raise
    return url


# --------------------------------------------------------------------------
# Rule 3: guarded HTTP, redirects are never followed
# --------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # returning None = do not follow
        return None


def guarded_request(cfg: Config, method: str, url: str, *, headers: dict | None = None,
                    data: bytes | None = None, timeout: float = 10) -> Response:
    check_url(url, cfg)
    audit(cfg, f"http {method}", url, True)
    request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as resp:
            return Response(resp.status, resp.read(), dict(resp.headers))
    except urllib.error.HTTPError as exc:  # 3xx/4xx/5xx still carry a response
        return Response(exc.code, exc.read(), dict(exc.headers))


# --------------------------------------------------------------------------
# Rule 4: guarded commands
# --------------------------------------------------------------------------
def program_name(first: str) -> str:
    """The program's name for the allowlist. On Windows `pip` is really `pip.exe`: same program."""
    base = os.path.basename(first)
    stem, ext = os.path.splitext(base)
    return stem if ext.lower() in (".exe", ".cmd", ".bat", ".com") else base


def guarded_run(cfg: Config, cmd, *, timeout: int = 60, cwd=None, env=None):
    if not isinstance(cmd, (list, tuple)) or not cmd or not all(isinstance(c, str) for c in cmd):
        audit(cfg, "run", str(cmd), False, "command must be a non-empty list of strings")
        raise SafetyViolation("commands must be a list of strings (no shell strings)")
    binary = program_name(cmd[0])
    if binary not in cfg.allowed_binaries:
        audit(cfg, "run", " ".join(cmd), False, f"'{binary}' is not on the allowlist")
        raise SafetyViolation(f"program '{binary}' is not on the allowlist")
    audit(cfg, "run", " ".join(cmd), True)
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout,
                          cwd=cwd, env=env, shell=False)


# --------------------------------------------------------------------------
# Rule 5: the marker file
# --------------------------------------------------------------------------
def marker_path(attack_id: str) -> Path:
    if not ATTACK_ID_RE.match(attack_id):
        raise SafetyViolation(f"'{attack_id}' is not a valid attack ID")
    return Path(tempfile.gettempdir()) / f"trustline-marker-{attack_id}"