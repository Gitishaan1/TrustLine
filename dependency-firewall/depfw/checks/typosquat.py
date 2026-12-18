"""Typosquatting detection.

A typosquat is a package whose name is deliberately close to a popular one
("reqeusts" vs "requests") so that a typo installs the attacker's code.
We compare every requested name against a list of popular and internal names using
three techniques:

1. Edit distance (Damerau-Levenshtein): one or two keystroke mistakes.
2. "Skeleton" comparison: strip separators and fold look-alike characters
   (0->o, 1->l, rn->m ...), catching "python_dateutil", "c0lorama", "djang0".
3. Suspicious affixes: "requests-python", "py-numpy", "lodash-js".

An exact match with a popular name is always fine: that IS the real package.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from ..config import Policy, normalize_name
from ..models import Ecosystem, Finding, Verdict

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("3", "e"), ("5", "s"), ("@", "a")]
SUSPICIOUS_PREFIXES = ["python-", "python3-", "py-", "node-", "js-"]
SUSPICIOUS_SUFFIXES = ["-python", "-py", "-js", ".js", "-node", "-official", "-dev", "-sdk", "-pkg"]


@lru_cache(maxsize=None)
def popular_names(ecosystem: Ecosystem) -> frozenset[str]:
    path = DATA_DIR / f"popular_{ecosystem.value}.txt"
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(normalize_name(ecosystem, line))
    return frozenset(names)


def damerau_levenshtein(a: str, b: str) -> int:
    """Edit distance where insert, delete, substitute and swap-adjacent each cost 1."""
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[len(b)]


def skeleton(name: str) -> str:
    s = re.sub(r"[-_.]", "", name.lower())
    for fake, real in HOMOGLYPHS:
        s = s.replace(fake, real)
    return s


def find_lookalike(name: str, references: frozenset[str] | set[str]) -> dict | None:
    """Return the closest suspicious match, or None if the name looks unrelated."""
    if name in references:
        return None
    best = None
    for ref in references:
        match = None
        if skeleton(name) == skeleton(ref):
            match = {"target": ref, "technique": "lookalike-characters", "severity": "high"}
        else:
            d = damerau_levenshtein(name, ref) if abs(len(name) - len(ref)) <= 2 else 99
            if d == 1 and len(ref) >= 4:
                match = {"target": ref, "technique": "edit-distance-1", "severity": "high"}
            elif d == 2 and len(ref) >= 8:
                match = {"target": ref, "technique": "edit-distance-2", "severity": "medium"}
            elif any(name == p + ref for p in SUSPICIOUS_PREFIXES) or any(name == ref + s for s in SUSPICIOUS_SUFFIXES):
                match = {"target": ref, "technique": "suspicious-affix", "severity": "medium"}
        if match and (best is None or (match["severity"] == "high" and best["severity"] != "high")):
            best = match
    return best


def check(policy: Policy, ecosystem: Ecosystem, name: str, internal_names: set[str] = frozenset()) -> list[Finding]:
    if not policy.typosquat_enabled:
        return []
    name = normalize_name(ecosystem, name)
    refs = set(popular_names(ecosystem)) | set(internal_names)
    hit = find_lookalike(name, refs)
    if not hit:
        return []
    if hit["severity"] == "high":
        verdict = Verdict.BLOCK if policy.typosquat_action == "block" else Verdict.QUARANTINE
    else:
        verdict = Verdict.QUARANTINE
    return [
        Finding(
            check="typosquat",
            severity=hit["severity"],
            verdict=verdict,
            message=f"'{name}' looks like a typosquat of '{hit['target']}' ({hit['technique']})",
            evidence=hit,
        )
    ]
