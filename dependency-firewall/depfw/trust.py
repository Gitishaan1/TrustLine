"""R7: dependency trust score (0-100).

Every package version starts at 100 and loses points for each risk signal. The
score is deliberately a simple, explainable sum (no machine learning), and every
deduction is returned in `breakdown` so a reviewer can see exactly why a package
scored low.

Signals were chosen from real incidents:
  new package / few releases  -> most malicious packages are brand-new throwaways
  new publisher account       -> account takeover (ua-parser-js, eslint-scope)
  long dormancy then release  -> abandoned package hijack (ctx, 2022)
  install scripts             -> code runs at install time with the developer's rights
  no source repository        -> cannot audit what was published
  typosquat / capability diff -> results of the other checks feed in here
  known vulnerabilities       -> OSV.dev results when enabled
"""
from __future__ import annotations

from bisect import bisect_left
from datetime import datetime, timedelta, timezone

from .models import Ecosystem, Finding, PackageMeta



def _deduct(breakdown, signal, points, detail):
    breakdown.append({"signal": signal, "points": points, "detail": detail})


def _history(meta: PackageMeta):
    """Sorted publish times and when each publisher first appeared. Computed once per
    metadata object, because big npm packages have thousands of versions."""
    cached = getattr(meta, "_trust_history", None)
    if cached is None:
        items = sorted((v.published, v.publisher or "") for v in meta.versions.values() if v.published)
        first_seen: dict[str, datetime] = {}
        for t, p in items:
            if p and p not in first_seen:
                first_seen[p] = t
        cached = ([t for t, _ in items], first_seen)
        meta._trust_history = cached
    return cached


def score(
    meta: PackageMeta,
    version: str,
    findings: list[Finding] = (),
    vulns: list[dict] | None = None,
    now: datetime | None = None,
) -> tuple[int, list[dict]]:
    now = now or datetime.now(timezone.utc)
    b: list[dict] = []
    v = meta.versions.get(version)

    first = meta.first_published()
    if first:
        age = now - first
        if age < timedelta(days=30):
            _deduct(b, "new-package", -25, f"first release {age.days} days ago")
        elif age < timedelta(days=90):
            _deduct(b, "young-package", -10, f"first release {age.days} days ago")

    if len(meta.versions) <= 2:
        _deduct(b, "few-releases", -10, f"{len(meta.versions)} release(s) in total")

    if meta.ecosystem != Ecosystem.GO and v is not None:
        if len(v.maintainers) == 1:
            _deduct(b, "single-maintainer", -5, "one maintainer (bus factor / single account to compromise)")

        # Publisher change: this version was uploaded by an account never seen before.
        times, first_seen = _history(meta)
        if (v.publisher and v.published and first_seen
                and first_seen.get(v.publisher) == v.published and min(first_seen.values()) < v.published):
            _deduct(b, "new-publisher", -20, f"published by '{v.publisher}', who never published earlier versions")

        if v.repository is None and meta.ecosystem == Ecosystem.NPM:
            _deduct(b, "no-repository", -10, "no source repository linked")

        if v.install_scripts:
            _deduct(b, "install-scripts", -15, f"runs code at install: {sorted(v.install_scripts)}")
        if v.only_sdist:
            _deduct(b, "sdist-only", -5, "no wheel; setup.py executes at install time")
        if v.has_provenance:
            _deduct(b, "provenance", +10, "has build provenance / attestations")

    # Dormant-then-revived: the release before this one was over two years earlier.
    if v and v.published:
        times, _ = _history(meta)
        i = bisect_left(times, v.published)
        if i > 0 and v.published - times[i - 1] > timedelta(days=730):
            _deduct(b, "dormant-revival", -15, f"first release after {(v.published - times[i - 1]).days} days of inactivity")

    for f in findings:
        if f.check == "typosquat":
            _deduct(b, "typosquat", -40, f.message)
        elif f.check == "capability-diff" and f.severity in ("high", "critical"):
            _deduct(b, "capability-diff", -30, f.message)

    if vulns:
        _deduct(b, "known-vulnerabilities", max(-30, -10 * len(vulns)),
                ", ".join(x.get("id", "?") for x in vulns[:5]))

    total = max(0, min(100, 100 + sum(x["points"] for x in b)))
    return total, b


def grade(score_value: int) -> str:
    if score_value >= 80:
        return "A"
    if score_value >= 60:
        return "B"
    if score_value >= 40:
        return "C"
    return "D"
