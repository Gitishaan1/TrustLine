"""Settings for the attack lab.

Everything is read from environment variables so the same code runs on your
laptop, on the lab VM and inside Docker without edits. Tests pass their own
dictionary instead of the real environment.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Hosts the attack lab is allowed to talk to. Anything else is refused by the
# safety guard (framework/safety.py). Add more with LAB_EXTRA_HOSTS.
DEFAULT_ALLOWED_HOSTS = (
    "localhost", "127.0.0.1", "::1",
    "attack-listener", "control-plane", "dashboard", "depfw", "registry",
    "rekor", "fake-upstream", "honeytoken", "vulnmart-web", "vulnmart-api", "vulnmart-inventory",
)

# Programs an attack may start through guarded_run(). No shell, no "python".
DEFAULT_ALLOWED_BINARIES = (
    "docker", "kubectl", "git", "pip", "pip3", "npm", "cosign", "syft", "make",
)


@dataclass(frozen=True)
class Config:
    api_url: str                 # control plane, e.g. http://control-plane:8000
    api_token: str               # bearer token for the control plane
    listener_url: str            # where the RUNNER reads beacons from
    listener_target_url: str     # where PAYLOADS send beacons (may differ inside containers)
    results_dir: Path            # run results, audit log, outbox
    allowed_hosts: frozenset
    allowed_binaries: frozenset
    poll_interval: float         # seconds between detection checks
    default_timeout: int         # default seconds to wait for a detection
    # Where dependency attacks (A01-A04) send their package installs:
    unprotected_pypi_url: str = "http://127.0.0.1:9100/simple"   # straight to the fake public registry
    protected_pypi_url: str = "http://127.0.0.1:8101/simple"     # through WS2's firewall
    fake_upstream_url: str = "http://127.0.0.1:9100"             # admin side of the fake public registry
    depfw_api_url: str = "http://127.0.0.1:8100"                 # WS2 admin/evaluate API (evidence only)
    # Where registry attacks (A09 ...) push images:
    unprotected_registry_url: str = "http://127.0.0.1:5002"      # a plain registry with no guard (baseline)
    protected_registry_url: str = "http://127.0.0.1:5000"        # WS4's registry guard in front of Zot
    registry_user: str = ""
    registry_password: str = ""
    trustline_repo: str = ""                                     # path of the TrustLine repo (for A13)


def load_config(env=None) -> Config:
    env = os.environ if env is None else env
    extra = [h.strip().lower() for h in env.get("LAB_EXTRA_HOSTS", "").split(",") if h.strip()]
    listener_url = env.get("ATTACK_LISTENER_URL", "http://localhost:9999").rstrip("/")
    return Config(
        api_url=env.get("TRUSTLINE_API_URL", "http://localhost:8000").rstrip("/"),
        api_token=env.get("TRUSTLINE_API_TOKEN", ""),
        listener_url=listener_url,
        listener_target_url=env.get("ATTACK_LISTENER_TARGET_URL", listener_url).rstrip("/"),
        results_dir=Path(env.get("ATTACK_LAB_RESULTS", "results")),
        allowed_hosts=frozenset(h.lower() for h in DEFAULT_ALLOWED_HOSTS) | frozenset(extra),
        allowed_binaries=frozenset(DEFAULT_ALLOWED_BINARIES),
        poll_interval=float(env.get("ATTACK_POLL_INTERVAL", "1.0")),
        default_timeout=int(env.get("ATTACK_DEFAULT_TIMEOUT", "30")),
        unprotected_pypi_url=env.get("ATTACK_UNPROTECTED_PYPI_URL", "http://127.0.0.1:9100/simple").rstrip("/"),
        protected_pypi_url=env.get("ATTACK_PROTECTED_PYPI_URL", "http://127.0.0.1:8101/simple").rstrip("/"),
        fake_upstream_url=env.get("FAKE_UPSTREAM_URL", "http://127.0.0.1:9100").rstrip("/"),
        depfw_api_url=env.get("DEPFW_API_URL", "http://127.0.0.1:8100").rstrip("/"),
        unprotected_registry_url=env.get("ATTACK_UNPROTECTED_REGISTRY_URL", "http://127.0.0.1:5002").rstrip("/"),
        protected_registry_url=env.get("ATTACK_PROTECTED_REGISTRY_URL", "http://127.0.0.1:5000").rstrip("/"),
        registry_user=env.get("ATTACK_REGISTRY_USER", ""),
        registry_password=env.get("ATTACK_REGISTRY_PASSWORD", ""),
        trustline_repo=env.get("TRUSTLINE_REPO", ""),
    )