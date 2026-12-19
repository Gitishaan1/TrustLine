"""Dependency-confusion protection.

The attack: a company uses an internal package "vulnmart-utils". An attacker
publishes "vulnmart-utils" with a higher version number on the public registry.
A resolver that looks at both registries picks the higher (public, malicious) one.

The defence: names inside our internal namespaces are resolved ONLY from the
internal registry. The public registry is never used for them, whatever version
it offers. If a public package with an internal name exists, that alone is an
alert: someone may be preparing this attack.
"""
from __future__ import annotations

from ..models import Finding, Verdict


def check(name: str, internal_versions: list[str], public_versions: list[str] | None) -> list[Finding]:
    findings = []
    if public_versions:
        findings.append(
            Finding(
                check="dependency-confusion",
                severity="critical",
                # Alert only: the public copy is never served, so the internal package itself stays usable.
                verdict=Verdict.ALLOW,
                message=(
                    f"Public registry has a package named '{name}' inside our internal namespace "
                    f"(public versions: {', '.join(public_versions[-5:])}). Public copy is ignored."
                ),
                evidence={"public_versions": public_versions[-20:], "internal_versions": internal_versions},
            )
        )
    if not internal_versions:
        findings.append(
            Finding(
                check="dependency-confusion",
                severity="critical" if public_versions else "high",
                verdict=Verdict.BLOCK,
                message=f"'{name}' is in an internal namespace but not in the internal registry; "
                "refusing to fall back to the public registry",
                evidence={"public_versions": (public_versions or [])[-20:]},
            )
        )
    return findings
