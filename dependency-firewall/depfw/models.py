"""Core data types shared by every part of the firewall.

Everything upstream-specific (PyPI JSON, npm packuments, Go .info files) is
converted into PackageMeta/VersionMeta so the policy engine never needs to know
which registry a package came from.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum


class Ecosystem(str, Enum):
    PYPI = "pypi"
    NPM = "npm"
    GO = "go"


class Verdict(str, Enum):
    ALLOW = "allow"
    QUARANTINE = "quarantine"  # held until a human approves it
    BLOCK = "block"            # refused; only a policy change can undo it

    @property
    def rank(self) -> int:
        return {"allow": 0, "quarantine": 1, "block": 2}[self.value]


def strictest(verdicts) -> Verdict:
    """The final verdict is the most restrictive one any check asked for."""
    return max(verdicts, key=lambda v: v.rank, default=Verdict.ALLOW)


@dataclass
class Finding:
    check: str          # which check produced it, e.g. "typosquat"
    severity: str       # info | low | medium | high | critical
    verdict: Verdict    # what this check wants done with the package
    message: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d


@dataclass
class VersionMeta:
    version: str
    published: datetime | None = None
    publisher: str | None = None            # account that uploaded this version (npm _npmUser)
    maintainers: list[str] = field(default_factory=list)
    install_scripts: dict = field(default_factory=dict)  # npm preinstall/install/postinstall
    has_provenance: bool = False            # npm attestations / PyPI PEP 740 provenance
    repository: str | None = None
    yanked: bool = False
    only_sdist: bool = False                # PyPI: no wheel, so setup.py runs at install time


@dataclass
class PackageMeta:
    ecosystem: Ecosystem
    name: str
    versions: dict[str, VersionMeta] = field(default_factory=dict)
    exists: bool = True

    def first_published(self) -> datetime | None:
        dates = [v.published for v in self.versions.values() if v.published]
        return min(dates) if dates else None


@dataclass
class Decision:
    ecosystem: Ecosystem
    name: str
    version: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    trust_score: int | None = None
    trust_breakdown: list[dict] = field(default_factory=list)
    overridden_by: str | None = None   # "approval:<id>" when a human released it

    def to_dict(self) -> dict:
        return {
            "ecosystem": self.ecosystem.value,
            "name": self.name,
            "version": self.version,
            "verdict": self.verdict.value,
            "trust_score": self.trust_score,
            "trust_breakdown": self.trust_breakdown,
            "overridden_by": self.overridden_by,
            "findings": [f.to_dict() for f in self.findings],
        }
