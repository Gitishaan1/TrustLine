# R3 — Reproducible builds and multi-builder consensus (WS4, Tier 2)

**Question:** can we catch a build machine that has been secretly compromised (attack 13, "rogue or backdoored builder")? The source code is clean, but the image is not.

**Idea:** build the same commit twice, in two independent environments. An honest, reproducible build gives the **same image digest** both times. A builder that slips something in produces a different digest. For high-risk releases, require that **two builders, each with its own key**, sign "I rebuilt it and got this exact digest". A single rogue builder can then never get its image admitted.

## How it works

| Step | Tool | File |
|---|---|---|
| 1. Rebuild in independent BuildKit instances (own container, own cache, different BuildKit versions), with `SOURCE_DATE_EPOCH` = commit time, `rewrite-timestamp=true`, `--no-cache`, no build-time attestations, fixed platform | `docker buildx` | [`rebuild.sh`](rebuild.sh) |
| 2. Compare the two OCI images: digest, config, and the final file tree (content, mode, owner, link target) | Python | [`r3/compare.py`](r3/compare.py), [`r3/oci.py`](r3/oci.py) |
| 3. Reproducibility score = identical files / all files × 100 (100 if digests are equal). Timestamp-only differences are counted separately | | |
| 4. Consensus: ≥ 2 **distinct** builders whose digest equals the candidate's | | [`r3/consensus.py`](r3/consensus.py) |
| 5. Each agreeing builder signs a consensus attestation (`https://trustline.lab/attestations/consensus/v1`) with its own key. A disagreeing builder refuses and sends a **critical finding** | cosign | [`attest-consensus.sh`](attest-consensus.sh) |
| 6. Admission: Pods in namespaces labelled `trustline.lab/risk=high` need both builder signatures with `matched: true` | Kyverno | [`policies/admission/50-require-builder-consensus.yaml.tpl`](../../policies/admission/50-require-builder-consensus.yaml.tpl) |
| 7. Tampered-builder simulation: append one layer with a harmless text marker (`/opt/trustline-r3/tampered-builder-marker.txt`). Nothing is executed | Python | [`r3/tamper.py`](r3/tamper.py) |

## Run it
```bash
make r3-demo R3_MODE=--synthetic      # no Docker: tiny images built in Python, seconds
make r3-demo                          # real: builds sample-app/ with BuildKit v0.16.0 and v0.17.0
bash research/r3-reproducible-builds/demo.sh vulnmart/api     # a VulnMart service (once WS1 publishes it)
```
Reports (`compare-*.json`, `compare-*.md`, `consensus*.json`) are written to `results/<time>-<mode>/`. Image tars are deleted afterwards.

For the cluster part:
```bash
infra/scripts/gen-lab-keys.sh --builders && make policies         # renders policy 50
bash research/r3-reproducible-builds/rebuild.sh vulnmart/api builder-b /tmp/b.tar v0.17.0
bash research/r3-reproducible-builds/attest-consensus.sh registry:5000/vulnmart/api@sha256:<candidate> builder-b /tmp/b.tar <commit>
# repeat for builder-a; then deploy into a namespace labelled trustline.lab/risk=high
```

## Measurements (for the validation report)

| Scenario | Expected | Synthetic run (this repo, `docs/ws4/evidence/r3-synthetic-demo.txt`) | Real run (lab VM) |
|---|---|---|---|
| Two honest builders, same commit | bit-for-bit, score 100, consensus pass | ✔ score 100, pass | _to measure_ |
| Same files, different timestamps | score 100, verdict "same-files", digest differs → no consensus | ✔ | _to measure_ |
| Tampered builder | extra file listed, score < 100, consensus fail, critical finding | ✔ score 75.0, fail | _to measure_ |
| Per VulnMart service (api / web / inventory) | score per service | — | _to measure_ |

## Limitations
- **Common-mode failures**: if both builders use the same poisoned base image or dependency, both produce the same bad digest. Mitigations: pin base images by digest, and fetch dependencies through WS2's firewall.
- Real images are often **not reproducible at first** (timestamps, file order, package-manager metadata). The score and the report show *what* differs, which is the starting point for fixing it.
- Comparing at file level does not inspect *inside* binaries. Use `diffoscope` on the reported files for a deep diff.
- zstd-compressed layers are not supported by the Python reader (BuildKit uses gzip by default).
