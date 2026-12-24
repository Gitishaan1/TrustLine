# WS4 — Software Supply Chain Trust & Infrastructure

> **In plain words:** WS4 builds the **paperwork**, the **vault** and the **doorman**.
> The paperwork is the ingredient list (SBOM), the proof of who built an image and how (provenance) and a tamper-proof signature.
> The vault is the private image store. The doorman is the cluster rule that refuses anything without valid paperwork.
> WS4 also owns the lab setup: `make up` starts everything.

| Document | What is in it |
|---|---|
| [HOW_IT_WORKS.md](HOW_IT_WORKS.md) | Half a page, no jargon. Start here. |
| [INTERFACE.md](INTERFACE.md) | What other workstreams send to WS4 and get back: scripts, ports, files, events, examples. |
| [ATTACK_SURFACE.md](ATTACK_SURFACE.md) | How each WS4 component could be attacked or bypassed, and how WS6 can trigger every control. |
| [KEY_ROTATION.md](KEY_ROTATION.md) | Revoking and rotating the signing key and the other lab credentials. |
| [SIGNING_MODES.md](SIGNING_MODES.md) | Key-based signing vs private Rekor vs keyless, and why key-based is the default. |
| [SLSA_L3.md](SLSA_L3.md) | Tier 2: which SLSA Build level we reach, with evidence and honest gaps. |
| [SHARED_LAB.md](SHARED_LAB.md) | The always-on shared lab VM. |
| [HARDWARE.md](HARDWARE.md) | Minimum hardware for laptops and the VM. |
| [CONTRACT_CHANGE_REQUESTS.md](CONTRACT_CHANGE_REQUESTS.md) | Points the guide leaves open, which WS4 has filled in. **For the team lead to approve.** |
| [THIRD_PARTY_WS4.md](THIRD_PARTY_WS4.md) | Third-party tools used by WS4 and their licences (for `/docs/THIRD_PARTY.md`). |
| [../../research/r3-reproducible-builds/README.md](../../research/r3-reproducible-builds/README.md) | R3 research: reproducible builds and multi-builder consensus. |
| [examples/](examples/) | Sample files that follow the shared schemas, so others can integrate now. |
| [evidence/](evidence/) | Test results, logs and screenshots proving it works. |

## 1. What WS4 delivers (guide section 6, WS4 brief)

| Tier | Deliverable | Where | Status |
|---|---|---|---|
| 1 | Root Makefile: `make up`, `make down`, `make status`, includes every workstream's compose file | [`/Makefile`](../../Makefile), [`infra/scripts/compose.sh`](../../infra/scripts/compose.sh) | done |
| 1 | Networks `trustline-lab` and the isolated `trustline-attack` | [`infra/scripts/create-networks.sh`](../../infra/scripts/create-networks.sh) | done |
| 1 | Private registry on port 5000: immutable tags, push by digest | [`registry-admission/`](../../registry-admission/) (Zot + our `registry-guard`) | done |
| 1 | Evidence step `evidence/sign-and-attest.sh <image-digest>`: SBOM, signature, SLSA provenance, scan summary, OpenVEX + events | [`evidence/`](../../evidence/) | done |
| 1 | k3s/kind cluster with Kyverno policies that implement the admission rule + `policy_decision` events | [`infra/scripts/cluster-up.sh`](../../infra/scripts/cluster-up.sh), [`policies/admission/`](../../policies/admission/), [`decision-reporter`](../../registry-admission/decision-reporter/) | done |
| 1 | Blocklist ConfigMap `trustline-blocklist` + `block-digest.sh` / `unblock-digest.sh` | [`infra/scripts/`](../../infra/scripts/) | done |
| 1 | `gen-lab-keys.sh` and the key rotation document | [`infra/scripts/gen-lab-keys.sh`](../../infra/scripts/gen-lab-keys.sh), [KEY_ROTATION.md](KEY_ROTATION.md) | done |
| 1 | Shared lab machine setup and minimum-hardware note | [`infra/shared-vm/`](../../infra/shared-vm/), [SHARED_LAB.md](SHARED_LAB.md), [HARDWARE.md](HARDWARE.md) | done |
| 2 | R3 reproducible builds + multi-builder consensus, tampered builder caught | [`research/r3-reproducible-builds/`](../../research/r3-reproducible-builds/), policy 50 | done (synthetic demo measured; real rebuild numbers to be collected on the lab VM) |
| 2 | Private Rekor + keyless if feasible, otherwise documented | compose profile `rekor`, [SIGNING_MODES.md](SIGNING_MODES.md) | optional profile + documented |
| 2 | SLSA Build L3 target for TrustLine's own releases | [SLSA_L3.md](SLSA_L3.md) | documented plan + gap list |

## 2. Folder map (what each file is for)

```
Makefile                         one-command lab: make up / down / status / test-ws4 ...
infra/
  .env.example                   every setting, lab placeholders only (copy: make env)
  scripts/lib.sh                 shared shell helpers (log, need, load_env, kubectl wrapper)
  scripts/compose.sh             start/stop one workstream's compose files (make up-wsN)
  scripts/create-networks.sh     trustline-lab + trustline-attack (--internal)
  scripts/gen-lab-keys.sh        lab cosign key pair; rotate-lab-keys.sh rotates it
  scripts/cluster-up.sh          kind cluster + Kyverno + policies + reporter kubeconfig
  scripts/apply-policies.sh      render (render_policies.py) and apply the policies
  scripts/block-digest.sh        kill-switch hook: block an image (unblock-digest.sh undoes)
  scripts/blocklist.py           the logic behind the blocklist scripts (tested)
  scripts/lab-status.sh          make status
  scripts/verify-attack-isolation.sh   proves the attack network is isolated
  scripts/admission-smoke-test.sh      proves admission refuses what it must
  scripts/check-prereqs.sh       make prereqs
  kind/, k3s/                    cluster settings (registry over HTTP)
  shared-vm/                     provision.sh + attack-network-firewall.sh for the shared VM
  tests/                         policy + blocklist tests
evidence/
  sign-and-attest.sh             THE evidence step called by WS3's pipeline
  trustline_evidence/            Python helpers (standard library only): refs, provenance,
                                 scan summary, VEX, SBOM stats, events, payloads, examples
  schemas/                       scan-summary-v1.schema.json
  keys/cosign.pub                lab public key (created by make keys; private key never here)
  tests/                         unit tests + an end-to-end run with stand-in cosign/syft
registry-admission/
  docker-compose.yml             registry (guard), zot, decision-reporter, optional rekor
  zot/config.json                Zot: anonymous read, ci-pusher may push, lab-admin may delete
  registry-guard/                our FastAPI front door: immutable tags + finding events
  decision-reporter/             Kyverno results -> policy_decision events
  scripts/prepare.sh             registry password file (bcrypt) before start
policies/admission/
  00-trustline-system.yaml       namespace, blocklist ConfigMap, read-only reporter account
  10-require-trustline-registry  only registry:5000 images
  20-require-image-digest        only @sha256: references
  30-verify-signature-and-evidence.yaml.tpl   signature + provenance + SBOM + scan/VEX
  40-deny-blocklisted-digests    blocklist
  50-require-builder-consensus.yaml.tpl       R3: two builders for high-risk namespaces
  tests/                         offline kyverno CLI test suite
research/r3-reproducible-builds/ R3 code, demo, sample app, tests
```

## 3. Prerequisites

| Tool | Version used | Why |
|---|---|---|
| Docker Desktop / Engine + Compose v2 | Engine 24+ | containers, kind |
| kind | v0.25.0 (node image `kindest/node:v1.31.2`) | laptop cluster |
| kubectl | v1.31.x | cluster access |
| cosign | **v2.4.x** (v3 changes the default signature storage; not tested) | signing |
| syft | v1.16+ | SBOM |
| Python | 3.11+ | helpers and tests (no packages needed to run, only for tests) |
| GNU make | 3.81+ | `make up` |
| kyverno CLI (optional) | v1.13.2 | offline policy tests |
| diffoscope (optional) | any | human-readable R3 diffs |

Kyverno itself (v1.13.2) is installed into the cluster by `cluster-up.sh`. Easiest: `make tools` downloads the pinned kind, cosign, syft and kyverno CLIs into `infra/.bin` (git-ignored, checksum-verified, nothing installed system-wide); you still need Docker and kubectl. Or on macOS: `brew install kind kubectl cosign syft kyverno`.

**Free disk space:** keep at least 15 GB free. Docker Desktop crashes ("no space left on device") when the Mac disk is full, for example while kind pulls its ~1 GB node image.
Run `make prereqs` to check your machine.

**Two one-time laptop settings**
1. `127.0.0.1 registry` in `/etc/hosts`, so cosign and syft on your laptop reach `registry:5000` under the same name the cluster uses. (Alternative: `REGISTRY_ACCESS_URL=localhost:5000` in `infra/.env`.)
2. macOS only: port 5000 is used by *AirPlay Receiver*. Turn it off in System Settings → General → AirDrop & Handoff, or set `REGISTRY_HOST_PORT=5050` and `REGISTRY_ACCESS_URL=localhost:5050`.

## 4. Quick start, step by step (with how to check each step)

```bash
make tools          # pinned CLIs into infra/.bin (skip if installed another way)
make env            # creates infra/.env from the example (lab placeholders)
make prereqs        # check:   every required tool shows "ok"
make keys           # check:   evidence/keys/cosign.pub exists; infra/.secrets/cosign.key exists (git-ignored)
make up             # check:   the status table at the end shows "registry 5000 WS4 up (HTTP 200)"
                    #          and "policy trustline-... ready=True" for 4 policies
make verify-isolation   # check: every line PASS, "RESULT: isolated"
make test-admission     # check: 3 x PASS (Docker Hub image, tag-only, unsigned are denied)
```

Sign a real image end to end (until WS3's pipeline does it):
```bash
docker login localhost:5000 -u ci-pusher        # password from infra/.env
docker pull python:3.11.10-slim-bookworm
docker tag  python:3.11.10-slim-bookworm localhost:5000/smoke/python:3-11-10
docker push localhost:5000/smoke/python:3-11-10      # prints "digest: sha256:..."
GITHUB_SHA=$(git rev-parse HEAD) ALLOW_MOCK_SCAN=1 \
TRUSTLINE_BUILDER_ID=https://trustline.lab/builders/ws3-secure-pipeline/v1 \
  make evidence IMAGE=registry:5000/smoke/python@sha256:<digest>
# check: "OK evidence attached", and evidence/out/<digest>/evidence-summary.json
SIGNED_IMAGE=registry:5000/smoke/python@sha256:<digest> make test-admission
# check: now also "image with full TrustLine evidence  allow", blocklisted -> deny, unblocked -> allow
```
Try the registry protection: tag a *different* image as `localhost:5000/smoke/python:3-11-10` and push it. The push is refused with `DENIED: tag '3-11-10' already points at sha256:...`, and the control plane receives a `finding`.

Stop: `make down` (or `make down KEEP_CLUSTER=1`). Remove WS4 data too: `make clean` (keys are kept).

Start only WS4: `make up-ws4` / `make down-ws4`. Containers only, no cluster: `WITH_CLUSTER=0 make up`.

## 5. Tests

| Command | What it tests | Needs |
|---|---|---|
| `make test-ws4` | 131 automated tests: evidence helpers, the sign script end to end (stand-in cosign/syft), registry guard (fake Zot), decision reporter, policy rendering and structure, blocklist scripts (fake kubectl), R3, shell syntax | Python 3.11+ only |
| `make test-policies` | Kyverno CLI runs rules 10, 20 and 40 against test Pods | kyverno CLI |
| `make test-admission` | live cluster: Docker Hub image, tag-only, unsigned → denied; signed → allowed; blocklist on/off | running lab |
| `make verify-isolation` | attack network has no internet and no route to lab services | running lab |
| `make r3-demo R3_MODE=--synthetic` | honest builders agree; tampered builder is caught | Python only |

Results are saved in [`docs/ws4/evidence/`](evidence/).

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `bind: address already in use` on 5000 | macOS AirPlay Receiver, see section 3 |
| Pod stuck in `ErrImagePull` from `registry:5000` | `cluster-up.sh` step 3 not done (re-run `make cluster-up`), or the registry container is down (`make status`) |
| Every Pod denied with "failed to verify image ... connection refused" | Kyverno cannot reach `registry:5000`. Check that the kind node is on `trustline-lab`: `docker network inspect trustline-lab` |
| Denied with "no matching signatures" for an image you signed | signed with another key than `evidence/keys/cosign.pub` in the policy: `make policies` |
| `verify-provenance` fails | `TRUSTLINE_BUILDER_ID` at signing time ≠ `APPROVED_BUILDER_ID` in the policy |
| `verify-scan-summary` fails | the scan summary has critical findings without a VEX statement (`vex.unjustified_critical > 0`) |
| kind ≥ v0.27 | ships containerd 2; replace the `containerdConfigPatches` key with `[plugins."io.containerd.cri.v1.images".registry]` |
| Events not visible in the dashboard | the control plane was down; they are in `evidence/out/<digest>/events.spool.jsonl`; resend with `PYTHONPATH=evidence python3 -m trustline_evidence replay --spool <file>` |

## 7. Known limitations and future work (honest list)

1. **Key-based signing**: whoever holds the lab key can sign anything, including a provenance that claims to be the approved builder. Mitigated by keeping the key only in CI secrets, by R3 (two builders with separate keys), and by the planned SLSA L3 steps ([SLSA_L3.md](SLSA_L3.md)).
2. **No transparency log by default**: a signature made and then removed leaves no public trace. The optional private Rekor profile closes this ([SIGNING_MODES.md](SIGNING_MODES.md)). It has not been tested on the lab VM yet.
3. **Registry-guard race**: two pushes of the *same new tag* in the same split second could both pass the "does the tag exist?" check. Deploying by digest (policy 20) makes this harmless for admission. The tag history stays visible in Zot.
4. **Decision events depend on Kyverno's message wording**: the reporter parses it in a forgiving way. It was checked live against Kyverno v1.13.2 on 2026-12-24; re-check after a Kyverno upgrade. In those events `image` is often `null`, because Kyverno's message only names the digest (which is filled in). Only **deny** decisions are reported: Kyverno does not create events for allowed Pods (`--omitEvents=PolicyApplied`).
5. **Excluded namespaces** (`kube-system`, `kyverno`, `trustline-system`, `trustline-runtime`, …) are not checked by admission. Anyone allowed to create Pods there bypasses the doorman. Lab RBAC must keep normal users out of them.
6. **Running Pods** keep running after their digest is blocklisted, unless `--evict` is used. The background scan reports them as `deny` (audit).
7. The **Rekor compose profile** and the image tags it uses are not yet verified on the lab VM (Tier 2).
9. **Policy 50 allow path not yet shown live**: the deny side was checked on 2026-12-24. The allow side needs the image built *by* `rebuild.sh` to be the one in the registry; a plain `docker build` on a laptop is not reproducible. Do this on the shared VM with WS3's pipeline.
10. **Attestation subject name**: cosign puts the address it was given into the in-toto subject (`localhost:5050/...` when signing from a laptop). Verification matches on the digest, so admission is not affected. CI signs as `registry:5000/...`.
8. Future work: Kyverno pod-security rules in audit mode (privileged containers, VulnMart's VM-xxx manifest issue); signing the Kyverno and Falco images themselves, then dropping the namespace exclusions; keyless signing with a private Fulcio.
