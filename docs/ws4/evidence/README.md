# WS4 evidence (guide section 9: "screenshots or logs proving it works")

| File | What it proves | How it was made |
|---|---|---|
| `test-results.txt` | all WS4 automated tests pass | `make test-ws4` |
| `registry-guard-http-check.txt` | the real HTTP service refuses tag overwrites and `latest`, keeps the original content | uvicorn + fake Zot backend |
| `r3-synthetic-demo.txt` | honest builders agree (score 100); a tampered builder is caught (score 75, consensus fail) | `make r3-demo R3_MODE=--synthetic` |
| `../../../research/r3-reproducible-builds/results/sample-synthetic/` | full R3 comparison reports (JSON + Markdown) of that run | same |

## Live run on a laptop: 2026-12-24 (macOS arm64, Docker Desktop 29.10, kind v0.25, Kyverno v1.13.2)

| File | What it proves |
|---|---|
| `kyverno-cli-test.txt` | 12/12 offline policy tests pass with the real Kyverno CLI |
| `make-up-status-20261224.txt` | the cluster and Kyverno are up and all 5 TrustLine policies are Ready |
| `attack-isolation-20261224T123754Z.txt` | attack network: no internet, no lab DNS names, no route to the registry IP |
| `admission-smoke-20261224T124036Z.txt` | live admission: Docker Hub, tag-only and unsigned images are denied; the signed image is allowed; it is denied after block and allowed after unblock |
| `cosign-verify-attestation-provenance.txt` | real cosign: the provenance signature verifies with the lab public key; builder = approved builder |
| `registry-tag-overwrite.txt` | the second push of the same tag with different content is refused; the tag keeps its first digest |
| `blocklist-kill-switch.txt` | `block-digest.sh --evict`: blocked + Pod evicted in 209 ms, new Pods denied |
| `docker-stats-20261224.txt` | memory use with WS4 + cluster up (about 1.5 GB) |
| `../../../research/r3-reproducible-builds/results/20261224T124143Z-real/` | real R3: BuildKit v0.16 and v0.17 produce the **same digest**; a tampered builder is caught |

Also checked by hand, not in files: a real Pod pulled `registry:5000/vulnmart/r3-sample@sha256:cb4a…` over HTTP and ran;
an image signed with the lab key but built by `local-dev` was denied (`verify-provenance`);
a signed image in a `trustline.lab/risk=high` namespace was denied without builder consensus (policy 50);
the decision reporter turned 50 Kyverno denials into `policy_decision` events (spooled, control plane not running).
Signing used a MOCK scan summary and a placeholder commit (`GITHUB_SHA=...c0ffee`): the real ones come from WS3's pipeline.

Bugs found by this run and fixed: Kyverno kept `--allowInsecureRegistry=false` (cluster-up.sh now replaces it);
the isolation DNS check misread curl timeouts; the decision reporter had no writable `/tmp` and reported healthy while failing;
policy apply now retries while Kyverno restarts; R3 builders are now fresh per run and removed afterwards.

## Still to add from the shared lab VM before Review Meeting 3

| File (suggested name) | Command |
|---|---|
| `make-up-status-<date>.txt` | `make up 2>&1 \| tee ...` with ALL six workstreams up |
| `admission-smoke-<time>.txt` | `SIGNED_IMAGE=... make test-admission` on an image signed by WS3's real pipeline |
| `evidence-summary-vulnmart-api.json` | copy of `evidence/out/<digest>/evidence-summary.json` after WS3's first signed build |
| `cosign-verify-attestation-provenance.txt` | `cosign verify-attestation --key evidence/keys/cosign.pub --type https://slsa.dev/provenance/v1 --insecure-ignore-tlog=true registry:5000/vulnmart/api@sha256:...` |
| `registry-tag-overwrite.png` | screenshot: second `docker push` refused + the finding on the dashboard |
| `r3-real-<service>.md` | `bash research/r3-reproducible-builds/demo.sh vulnmart/<service>` |
| `docker-stats-<date>.txt` | `docker stats --no-stream` with the whole lab up (for HARDWARE.md) |
| `r3-consensus-allow.txt` | policy 50 allow path: image built by `rebuild.sh`, attested by builder-a and builder-b |
