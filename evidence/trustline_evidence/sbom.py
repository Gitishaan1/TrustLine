"""Read a CycloneDX SBOM (the "ingredient list" made by Syft)."""

from __future__ import annotations


def count_components(components) -> int:
    """Count components, including nested ones (a component can contain components)."""
    total = 0
    for comp in components or []:
        total += 1
        total += count_components(comp.get("components"))
    return total


def sbom_stats(doc: dict) -> dict:
    """Small summary used in the sbom_published event. Raises ValueError if not CycloneDX."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX SBOM (bomFormat must be 'CycloneDX')")
    components = doc.get("components") or []
    with_purl = 0
    stack = list(components)
    while stack:
        comp = stack.pop()
        if comp.get("purl"):
            with_purl += 1
        stack.extend(comp.get("components") or [])
    return {
        "format": "CycloneDX",
        "spec_version": doc.get("specVersion"),
        "component_count": count_components(components),
        "components_with_purl": with_purl,
        "serial_number": doc.get("serialNumber"),
    }
