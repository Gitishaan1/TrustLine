# evidence/ (WS4) — the "paperwork" step

`sign-and-attest.sh <registry:5000/repo@sha256:...>` creates the SBOM, SLSA provenance, scan summary and OpenVEX for one image, signs the image, attaches everything as cosign attestations, checks its own work and reports to the control plane.

- How to call it, inputs and outputs: [docs/ws4/INTERFACE.md §3](../docs/ws4/INTERFACE.md)
- Plain-language explanation: [docs/ws4/HOW_IT_WORKS.md](../docs/ws4/HOW_IT_WORKS.md)
- Python helpers (standard library only): `trustline_evidence/` — run `PYTHONPATH=evidence python3 -m trustline_evidence --help`
- Tests: `make test-ws4` (or `python3 -m pytest evidence/tests`)
- Keys: `keys/cosign.pub` (public, committed). The private key is **never** here (see `keys/README.md`)
