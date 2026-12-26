# Third-party components used by WS4 (input for /docs/THIRD_PARTY.md)

All are used as tools or as unmodified container images. WS4 does not redistribute modified copies. Our own code is Apache-2.0.

| Component | Version | Used for | Licence |
|---|---|---|---|
| Zot registry (project-zot) | v2.1.2 | private image store | Apache-2.0 |
| Kyverno | v1.13.2 | admission policies | Apache-2.0 |
| Sigstore cosign | v2.4.x | signing, attestations | Apache-2.0 |
| Sigstore Rekor (optional) | v1.3.x | transparency log | Apache-2.0 |
| Trillian (optional, Rekor backend) | v1.6.x | Merkle log | Apache-2.0 |
| MySQL server in Trillian's `db_server` image (optional) | 8.x | Rekor storage | GPL-2.0 (used unmodified as a separate service) |
| Redis (optional) | 7.2.x | Rekor index | BSD-3-Clause (7.2 line, chosen on purpose: 7.4+ changed licence) |
| Anchore Syft | v1.16+ | SBOM generation | Apache-2.0 |
| kind | v0.25.0 | laptop Kubernetes | Apache-2.0 |
| Kubernetes / kubectl / kindest/node | v1.31 | cluster | Apache-2.0 |
| k3s (shared VM option) | v1.31 | cluster | Apache-2.0 |
| Moby BuildKit (R3) | v0.16 / v0.17 | independent builders | Apache-2.0 |
| diffoscope (optional, R3) | any | human-readable diffs | GPL-3.0-or-later (run as a separate tool) |
| Python (base image `python:3.11.10-slim-bookworm`) | 3.11 | services | PSF-2.0 |
| FastAPI | 0.115.6 | registry-guard | MIT |
| Starlette | 0.41.3 | (FastAPI) | BSD-3-Clause |
| Uvicorn | 0.34.0 | registry-guard server | BSD-3-Clause |
| httpx / httpcore | 0.28.1 / 1.0.9 | registry-guard upstream client | BSD-3-Clause |
| Pydantic | 2.x | (FastAPI) | MIT |
| kubernetes (Python client) | 31.0.0 | decision-reporter | Apache-2.0 |
| pytest | 8.3.4 | tests | MIT |
| PyYAML | 6.0.x | tests | MIT |
| curlimages/curl | 8.11.0 | `make status`, isolation check | curl licence (MIT-style) |
| httpd (Apache) image, `htpasswd` only | 2.4.62 | bcrypt password file | Apache-2.0 |

Specifications we implement (no code copied): SLSA v1.0 provenance, in-toto Statement (cosign v2.4 writes v0.1), CycloneDX 1.5, OpenVEX 0.2.0, OCI image and distribution specs, purl.
