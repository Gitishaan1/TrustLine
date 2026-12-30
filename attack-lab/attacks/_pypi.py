"""Shared helpers for the PyPI attacks (A01-A04).

How these attacks work, in short:
  1. publish harmless test packages to the FAKE public registry (never the real PyPI)
  2. run `pip install` against either
        baseline   -> the fake registry directly (no defence in the way)
        protected  -> WS2's firewall (which uses the fake registry as its upstream)
  3. the payload in setup.py only runs if pip actually builds the package
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from framework.attack_base import AttackResult, Context
from framework.safety import SafetyViolation

CONNECTION_ERRORS = ("connection refused", "failed to establish a new connection", "max retries exceeded",
                     "name or service not known", "temporary failure in name resolution",
                     "connection timed out", "read timed out")


def index_url(ctx: Context) -> str:
    return ctx.cfg.protected_pypi_url if ctx.mode == "protected" else ctx.cfg.unprotected_pypi_url


def pip_env(extra: dict | None = None) -> dict:
    """Environment for pip: no stray index settings from the machine, no prompts."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PIP_")}
    env.update({"PIP_CONFIG_FILE": os.devnull, "PIP_NO_INPUT": "1",
                "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_CACHE_DIR": "1"})
    env.update(extra or {})
    return env


def pip_install(ctx: Context, spec: str):
    """Install `spec` from this run's index into a throw-away folder.

    Returns (completed_process, target_dir). The URL is checked by the guard first,
    because the guard cannot see what pip does on the network once it has started."""
    url = ctx.check_url(index_url(ctx))
    host = urlparse(url).hostname
    target = Path(tempfile.mkdtemp(prefix=f"trustline-{ctx.attack_id.lower()}-"))
    pip = shutil.which("pip3") or shutil.which("pip") or "pip"
    cmd = [pip, "install", "--no-deps", "--no-build-isolation", "--target", str(target),
           "--index-url", url, "--trusted-host", host, spec]
    proc = ctx.run_cmd(cmd, env=pip_env(), timeout=120)
    return proc, target


def installed_versions(target: Path) -> list:
    """Versions that actually landed in the target folder (from the dist-info names)."""
    found = []
    for item in target.glob("*.dist-info"):
        stem = item.name[: -len(".dist-info")]
        found.append(stem.rsplit("-", 1))
    return found


def target_unreachable(proc) -> bool:
    text = (proc.stdout + proc.stderr).lower()
    return proc.returncode != 0 and any(marker in text for marker in CONNECTION_ERRORS)


def ask_firewall(ctx: Context, name: str, version: str | None = None) -> list | None:
    """What did the firewall decide about this package? (evidence only, from its own event log)

    We read the log instead of calling /api/evaluate because the firewall decides in two
    steps: a quick check when pip lists versions, and a deeper check (opening the archive,
    capability diff) when pip downloads. Only the log shows both."""
    if ctx.mode != "protected":
        return None
    try:
        resp = ctx.http("GET", f"{ctx.cfg.depfw_api_url}/api/events?limit=500", timeout=15)
        if resp.status != 200:
            ctx.note(f"firewall event log answered HTTP {resp.status}")
            return None
        found, findings = [], []
        for item in resp.json():
            env = item.get("payload", {})
            p = env.get("payload", {})
            if env.get("event_type") == "package_decision" and p.get("name", "").lower() == name.lower() \
                    and (version is None or p.get("version") == version):
                found.append({"version": p.get("version"), "decision": p.get("decision"),
                              "rule": p.get("rule"), "reason": p.get("reason")})
            elif env.get("event_type") == "finding" and name.lower() in str(env.get("subject", {}).get("id", "")).lower():
                findings.append({"version": version, "decision": "finding", "rule": p.get("source"),
                                 "reason": p.get("description") or p.get("title")})
        if not found and version is not None:        # e.g. internal-name blocks are not recorded per version
            return ask_firewall(ctx, name, None) if findings == [] else findings
        return found or findings
    except (OSError, SafetyViolation, ValueError, AttributeError) as exc:
        ctx.note(f"could not read the firewall's log: {exc}")
        return None


def summarise(decisions: list | None) -> str:
    """One line: the strictest thing the firewall said, and why."""
    if not decisions:
        return "no firewall decision found"
    stricter = [d for d in decisions if d["decision"] != "allow"] or decisions
    d = stricter[-1]
    return f"{d['decision']} by {d['rule'] or 'no rule'} for {d['version']}: {d['reason']}"[:400]


def judge_install(ctx: Context, proc, target: Path, package: str, evidence_version: str) -> AttackResult:
    """Turn a pip result into an AttackResult.

    pip failed because the target was unreachable   -> the run is broken (errored)
    pip failed because no version was available     -> a control hid it (blocked)
    pip installed                                   -> whatever the payload did is judged by the runner
    """
    if target_unreachable(proc):
        raise RuntimeError("the package source was unreachable: " + (proc.stderr.strip().splitlines() or ["?"])[-1])
    versions = installed_versions(target)
    obs = {"pip_returncode": proc.returncode, "installed": versions}
    blocked_by = None
    if proc.returncode != 0:
        output = proc.stdout + proc.stderr
        how = ("the download was refused (HTTP 403)" if "HTTP error 403" in output
               else "no allowed version was offered")
        decision = ask_firewall(ctx, package, evidence_version)
        blocked_by = f"pip could not get {package}: {how}; firewall says " + summarise(decision)
        obs["firewall_decision"] = decision
        obs["pip_error_tail"] = output.strip().splitlines()[-1][:300] if output.strip() else ""
    return AttackResult(attempted=True, blocked_by=blocked_by, observations=obs)
