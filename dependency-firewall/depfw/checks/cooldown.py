"""Cooldown: do not serve a version until it has been public for N days.

Most malicious releases (event-stream, ua-parser-js, ctx, the 2025 npm "Shai-Hulud"
worm) were detected and removed within hours or days. Waiting a few days before
using a new version lets the community and registry scanners catch them first.
Urgent security fixes can still be released early by a human approval.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..config import Policy
from ..models import Ecosystem, Finding, VersionMeta, Verdict


def check(policy: Policy, ecosystem: Ecosystem, vmeta: VersionMeta | None, now: datetime | None = None) -> list[Finding]:
    days = policy.cooldown_for(ecosystem)
    if days <= 0:
        return []
    now = now or datetime.now(timezone.utc)
    if vmeta is None or vmeta.published is None:
        if policy.cooldown_unknown_time == "allow":
            return []
        return [Finding("cooldown", "medium", Verdict.QUARANTINE, "publish time unknown; cannot verify cooldown")]
    age = now - vmeta.published
    if age >= timedelta(days=days):
        return []
    available = vmeta.published + timedelta(days=days)
    return [
        Finding(
            check="cooldown",
            severity="medium",
            verdict=Verdict.QUARANTINE,
            message=f"version {vmeta.version} was published {age.total_seconds() / 3600:.1f}h ago; "
            f"cooldown is {days} days (available {available.isoformat(timespec='minutes')})",
            evidence={"published": vmeta.published.isoformat(), "available_at": available.isoformat(), "cooldown_days": days},
        )
    ]
