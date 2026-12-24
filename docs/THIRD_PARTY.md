# Third-party components and licences

Guide section 10: every third-party component we use, with its licence. TrustLine's own code is
Apache-2.0. Each workstream adds its own section; do not edit anyone else's.

---

## WS2 — Dependency Firewall (`/dependency-firewall`)

### Runtime dependencies

Exact versions come from [`dependency-firewall/requirements.lock`](../dependency-firewall/requirements.lock)
(installed with `--require-hashes`). The licences were read from each package's own metadata.

| Package | Version | Licence | Why we use it |
|---|---|---|---|
| fastapi | 0.168.3 | MIT | Web framework for the admin API and proxies |
| starlette | 1.10.0 | BSD-3-Clause | ASGI toolkit under FastAPI |
| uvicorn | 0.58.0 | BSD-3-Clause | ASGI server that runs depfw |
| httpx | 0.29.0 | BSD-3-Clause | HTTP client for the upstream registries and the control plane |
| httpcore | 1.0.9 | BSD-3-Clause | Transport layer under httpx |
| h11 | 0.16.0 | MIT | HTTP/1.1 protocol implementation |
| anyio | 4.16.0 | MIT | Async I/O layer used by Starlette and httpx |
| pydantic | 2.14.4 | MIT | Request and response validation |
| pydantic-core | 2.50.5 | MIT | Core of pydantic |
| annotated-types | 0.8.0 | MIT | Used by pydantic |
| annotated-doc | 0.0.7 | MIT | Used by FastAPI |
| typing-extensions | 4.16.0 | PSF-2.0 | Typing back-ports |
| typing-inspection | 0.4.5 | MIT | Used by pydantic |
| pyyaml | 6.0.5 | MIT | Reads `policy/policy.yaml` |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | Version parsing and comparison (PEP 440) |
| click | 8.5.1 | BSD-3-Clause | Used by uvicorn |
| idna | 3.22 | BSD-3-Clause | Internationalised domain names (httpx) |
| certifi | 2026.11.20 | MPL-2.0 | CA certificate bundle (httpx). Used unmodified, so MPL-2.0 adds no obligations on our code |
| opentelemetry-api | 1.46.2 | Apache-2.0 | Pulled in by FastAPI |

### Test-only dependencies (not in the container image)

| Package | Licence | Why we use it |
|---|---|---|
| pytest | MIT | Test runner |
| httpx2 | BSD-3-Clause | Used by Starlette's TestClient |

### Container base image

| Component | Licence | Note |
|---|---|---|
| `python:3.12-slim` (pinned by digest in the [Dockerfile](../dependency-firewall/Dockerfile)) | PSF-2.0 (Python); Debian packages under their own free licences | Official Docker image, used unmodified |

### Data

- `depfw/data/popular_{pypi,npm,go}.txt`: lists of well-known package names, used only for typosquat
  comparison. They contain package names only, no third-party code.
- The R1 and R7 evaluations (`/research`) will use public malicious-package datasets and incident write-ups.
  These are **referenced, not redistributed** (guide section 10). Each dataset's source and licence will be
  listed here when it is used.

### Upstream services

depfw proxies the public registries (pypi.org, registry.npmjs.org, proxy.golang.org) inside the lab.
None of their content is stored in this repository.

---

## WS4 — Supply Chain Trust & Infrastructure (`/evidence`, `/registry-admission`, `/infra`, `/policies/admission`, `/research/r3-reproducible-builds`)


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
