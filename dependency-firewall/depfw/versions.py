"""Version ordering for each ecosystem (needed for 'latest', 'previous version', etc.)."""
from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

from .models import Ecosystem

_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def _semver_key(v: str):
    m = _SEMVER.match(v)
    if not m:
        return (-1, -1, -1, 0, ())
    major, minor, patch, pre = int(m[1]), int(m[2]), int(m[3]), m[4]
    # A release sorts after all its prereleases: 1.0.0-rc.1 < 1.0.0
    pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (major, minor, patch, 0 if pre else 1, pre_key)


def sort_key(ecosystem: Ecosystem, v: str):
    if ecosystem == Ecosystem.PYPI:
        try:
            return (1, Version(v))
        except InvalidVersion:
            return (0, Version("0"))
    return _semver_key(v)


def is_prerelease(ecosystem: Ecosystem, v: str) -> bool:
    if ecosystem == Ecosystem.PYPI:
        try:
            return Version(v).is_prerelease
        except InvalidVersion:
            return True
    m = _SEMVER.match(v)
    return not m or bool(m[4])


def newest(ecosystem: Ecosystem, versions, stable_only: bool = True) -> str | None:
    vs = [v for v in versions if not (stable_only and is_prerelease(ecosystem, v))]
    return max(vs, key=lambda v: sort_key(ecosystem, v), default=None)


def previous(ecosystem: Ecosystem, versions, version: str) -> str | None:
    """Highest version strictly lower than `version`."""
    k = sort_key(ecosystem, version)
    lower = [v for v in versions if sort_key(ecosystem, v) < k]
    return max(lower, key=lambda v: sort_key(ecosystem, v), default=None)
