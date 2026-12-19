"""Loads policy.yaml and gives the rest of the code typed, defaulted access to it."""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import Ecosystem

DEFAULT_UPSTREAMS = {
    "pypi_simple": "https://pypi.org/simple",
    "pypi_json": "https://pypi.org/pypi",
    "npm": "https://registry.npmjs.org",
    "go": "https://proxy.golang.org",
    "osv": "https://api.osv.dev/v1/query",
}


# Ports from guide section 5.3 (service name `depfw` on the trustline-lab network).
ADMIN_PORT, PYPI_PORT, NPM_PORT, GO_PORT = 8100, 8101, 8102, 8103


def service_url(port: int, default_base: str = "http://depfw") -> str:
    """URL of one depfw port, from the shared variable DEPFW_URL (guide 5.9, default
    http://depfw). DEPFW_URL has no port, so ours is added; an explicit port is kept."""
    from urllib.parse import urlparse
    base = (os.environ.get("DEPFW_URL") or default_base).rstrip("/")
    return base if urlparse(base).port else f"{base}:{port}"


def normalize_name(ecosystem: Ecosystem, name: str) -> str:
    """Canonical package name, so 'Foo_Bar' and 'foo-bar' are the same PyPI project."""
    if ecosystem == Ecosystem.PYPI:
        return re.sub(r"[-_.]+", "-", name).lower()   # PEP 503
    if ecosystem == Ecosystem.NPM:
        return name.lower()
    return name  # Go module paths are case-sensitive


@dataclass
class Rule:
    """One deny/allow entry from the policy file."""
    ecosystem: Ecosystem
    name: str                 # may be a glob, e.g. "@evil/*"
    versions: list[str]       # ["*"] means every version
    reason: str = ""

    def matches(self, ecosystem: Ecosystem, name: str, version: str | None) -> bool:
        if ecosystem != self.ecosystem:
            return False
        if not fnmatch.fnmatchcase(normalize_name(ecosystem, name), normalize_name(ecosystem, self.name)):
            return False
        return version is None or "*" in self.versions or version in self.versions

    @property
    def all_versions(self) -> bool:
        return "*" in self.versions


@dataclass
class Policy:
    mode: str = "enforce"                          # enforce | monitor
    upstreams: dict = field(default_factory=lambda: dict(DEFAULT_UPSTREAMS))
    data_dir: Path = Path("data")
    internal_registry_dir: Path = Path("internal-registry")
    internal_namespaces: dict = field(default_factory=dict)  # ecosystem -> [prefixes]
    cooldown_days: dict = field(default_factory=dict)         # ecosystem -> days
    cooldown_unknown_time: str = "quarantine"
    typosquat_enabled: bool = True
    typosquat_action: str = "quarantine"
    deny: list[Rule] = field(default_factory=list)
    allow: list[Rule] = field(default_factory=list)
    trust_quarantine_below: int = 50
    trust_block_below: int = 20
    capdiff_enabled: bool = True
    capdiff_quarantine_on: list[str] = field(default_factory=list)
    osv_enabled: bool = False
    metadata_ttl_seconds: int = 300
    max_artifact_bytes: int = 200 * 1024 * 1024

    # ---- helpers used by the checks -------------------------------------------------
    def is_internal(self, ecosystem: Ecosystem, name: str) -> bool:
        name = normalize_name(ecosystem, name)
        for prefix in self.internal_namespaces.get(ecosystem.value, []):
            if name.startswith(normalize_name(ecosystem, prefix)):
                return True
        return False

    def cooldown_for(self, ecosystem: Ecosystem) -> int:
        return int(self.cooldown_days.get(ecosystem.value, self.cooldown_days.get("default", 7)))

    def denied(self, ecosystem, name, version) -> Rule | None:
        return next((r for r in self.deny if r.matches(ecosystem, name, version)), None)

    def allowed(self, ecosystem, name, version) -> Rule | None:
        return next((r for r in self.allow if r.matches(ecosystem, name, version)), None)


def _rules(raw: list | None) -> list[Rule]:
    rules = []
    for r in raw or []:
        versions = r.get("versions", ["*"])
        if isinstance(versions, str):
            versions = [versions]
        rules.append(Rule(Ecosystem(r["ecosystem"]), r["name"], [str(v) for v in versions], r.get("reason", "")))
    return rules


def load_policy(path: str | os.PathLike | None = None) -> Policy:
    path = path or os.environ.get("DEPFW_POLICY", "policy/policy.yaml")
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return policy_from_dict(raw, base_dir=Path(path).resolve().parent.parent)


def policy_from_dict(raw: dict, base_dir: Path = Path(".")) -> Policy:
    p = Policy()
    p.mode = raw.get("mode", p.mode)
    if p.mode not in ("enforce", "monitor"):
        raise ValueError(f"mode must be 'enforce' or 'monitor', got {p.mode!r}")
    p.upstreams.update(raw.get("upstreams") or {})
    p.data_dir = base_dir / raw.get("data_dir", "data")

    internal = raw.get("internal") or {}
    p.internal_registry_dir = base_dir / internal.get("registry_dir", "internal-registry")
    p.internal_namespaces = {
        "pypi": internal.get("pypi_prefixes", []),
        "npm": internal.get("npm_scopes", []),
        "go": internal.get("go_prefixes", []),
    }

    cd = raw.get("cooldown") or {}
    p.cooldown_days = {"default": cd.get("days", 7), **(cd.get("per_ecosystem") or {})}
    p.cooldown_unknown_time = cd.get("unknown_publish_time", "quarantine")

    ts = raw.get("typosquat") or {}
    p.typosquat_enabled = ts.get("enabled", True)
    p.typosquat_action = ts.get("action", "quarantine")

    p.deny = _rules(raw.get("deny"))
    p.allow = _rules(raw.get("allow"))

    trust = raw.get("trust") or {}
    p.trust_quarantine_below = trust.get("quarantine_below", p.trust_quarantine_below)
    p.trust_block_below = trust.get("block_below", p.trust_block_below)

    cap = raw.get("capability_diff") or {}
    p.capdiff_enabled = cap.get("enabled", True)
    p.capdiff_quarantine_on = cap.get(
        "quarantine_on",
        ["install_hook", "startup_hook", "credential_access", "obfuscation", "native_binary"],
    )

    p.osv_enabled = (raw.get("osv") or {}).get("enabled", False)
    p.metadata_ttl_seconds = raw.get("metadata_ttl_seconds", p.metadata_ttl_seconds)
    return p
