# WS4 ATTACK SURFACE — how WS4 could be attacked or bypassed

For WS6 (threat model, attack simulations) and for the viva. For each component: what an attacker would try, what stops it, what is left, and how to trigger the control in the lab. Attack numbers refer to guide section 12.

## Trust boundaries owned by WS4

```
 CI runner (WS3) --[lab private key, push password]--> registry-guard:5000 --> Zot (ws4-internal only)
                                                              ^
 Kubernetes node (containerd) --pull, anonymous-------------- |
 Kyverno (admission) --------fetch signatures/attestations---- |
 Kill switch (WS6) --[kubectl, admin]--> ConfigMap trustline-blocklist --> Kyverno
 decision-reporter --[read-only SA token]--> Kubernetes API ; --[API token]--> control plane
 attack containers: trustline-attack (internal, no route to lab or internet)
```

## 1. Signing key and evidence step (`evidence/`)

| Threat | Prevention / detection | Residual risk |
|---|---|---|
| Private key stolen (from CI, a laptop, git) | Key only in `infra/.secrets/` (git-ignored, mode 600) and in a CI secret; encrypted with `COSIGN_PASSWORD`; `evidence/.gitignore` refuses `*.key` in `evidence/`; WS1's Gitleaks hook scans commits | A key holder can sign **anything**, including a fake provenance with the approved builder ID. Response: `rotate-lab-keys.sh compromised` (KEY_ROTATION.md). Long-term: R3 + SLSA L3 |
| Forged provenance (attack 8, 13) | Provenance is signed; policy checks `runDetails.builder.id`. R3 policy requires a second, independent builder key for high-risk namespaces | See row above (self-asserted builder ID, SLSA L2-level) |
| Signing a different image than the one built (wrong digest) | The script only accepts `@sha256:` references in our registry, and signs that exact digest. Tags are refused | — |
| Tampered scan summary ("0 criticals") | The summary is signed with the lab key after WS4 checks its format. Admission checks `vex.unjustified_critical` | The numbers are as honest as WS3's scanners. A malicious pipeline step could lie *before* signing (WS3's hardening, attack 12) |
| Fake VEX statement to excuse a critical CVE | A VEX statement only counts for the exact image digest (purl with digest). Every statement needs a justification. Statements are signed and visible on the dashboard | A key holder can write a dishonest VEX. Reviewing VEX files is a human control (PR review by WS5) |
| Secrets leaked in logs | Password goes into a temporary Docker config file (mode 600, deleted at exit), never on a command line. Token never printed. Tested in `test_password_never_appears_in_output` | — |
| Control plane down → evidence step fails or events lost | Events spooled to a file and replayed | Dashboard is late until replay |

**Trigger in the lab**: `ALLOW_MOCK_SCAN=1 make evidence IMAGE=...` (sign), then sign the same image with a different key (`cosign generate-key-pair` in /tmp) and deploy it: refused by `verify-signature`.

## 2. Registry (`registry-admission/`: registry-guard + Zot)

| Threat | Prevention / detection | Residual risk |
|---|---|---|
| Tag overwrite / registry tampering (attack 9) | registry-guard refuses `PUT manifest` on an existing tag with different content → `403 DENIED` + `finding` (high). Deployments use digests (policy 20), so even a moved tag would not change what runs | Race between two simultaneous first pushes of the same new tag (check-then-act). Harmless for admission because of digests |
| Pushing without credentials | Zot htpasswd (bcrypt) + access control: anonymous = read only; `ci-pusher` read/create/update; delete only `lab-admin` | Push password in CI secret; rotate it (KEY_ROTATION.md §3) |
| Bypassing the guard by talking to Zot directly | Zot is only on `ws4-internal` (internal network); the host port belongs to the guard | Anyone with Docker access on the host can `docker exec` into Zot (host admin = full trust) |
| Deleting signatures (making an image unverifiable) | Delete needs `lab-admin` | Denial of service only: without signatures, admission refuses, so this fails closed |
| Replacing a `.sig`/`.att` tag with garbage | Allowed by the guard (cosign needs to update it), but Kyverno verifies every signature with the lab key → garbage fails closed | DoS by a `ci-pusher` holder |
| Plain HTTP on the lab network (sniffing the push password) | Lab network is private; host port bound to 127.0.0.1 | Not acceptable outside the lab: use TLS (future work) |
| Malicious large manifest (memory DoS) | Manifests > 4 MiB refused; blobs are streamed, never held in memory | — |

**Trigger**: push `localhost:5000/smoke/x:t1` twice with different content (second push denied); `docker push localhost:5000/smoke/x:latest` (denied).

## 3. Admission control (`policies/admission/`, Kyverno)

| Threat | Prevention / detection | Residual risk |
|---|---|---|
| Unsigned or forged image deployed (attack 10) | Policy 30 `verify-signature` + provenance/SBOM/scan rules, `failurePolicy: Fail` (fails closed if Kyverno cannot check) | — |
| Image from Docker Hub / another registry | Policy 10, also for `initContainers` and `ephemeralContainers` (tested: `sneaky-init-container-pod`) | — |
| Tag-only reference to swap content later | Policy 20 | — |
| Look-alike registry host `registry:5000.evil.example/...` | Pattern is `registry:5000/*` (needs the slash); tested in `test_image_patterns` | — |
| Deploying into an excluded namespace (`kube-system`, `kyverno`, `trustline-system`, `trustline-runtime`) | Lab RBAC: normal users may not create Pods there | **Main bypass if RBAC is weak.** Future: sign Kyverno/Falco images and remove exclusions |
| Disabling Kyverno (delete webhook / scale to 0) | Needs cluster-admin. Kyverno's own webhook protects its config. `make status` shows Kyverno readiness | A cluster-admin can always do this. Detect it: WS6 runtime alert on webhook changes (suggested) |
| Blocklist edited by an attacker (remove a blocked digest) | ConfigMap in `trustline-system`; only admins write; every change goes through `block-digest.sh`, which sends `policy_decision` events; reasons recorded in `data.reasons` | Direct `kubectl edit` by an admin leaves only the Kubernetes audit log |
| Blocklist ConfigMap deleted | Policy 40 then errors → with Enforce, Pods are refused (fails closed) | DoS |
| Already-running bad Pod | `background: true` reports it; `block-digest.sh --evict` deletes it | Without `--evict` it keeps running |
| Registry unreachable during admission | `failurePolicy: Fail` → refused (safe), `useCache` speeds up repeats | DoS of deployments while the registry is down |

**Trigger**: `make test-admission` (Docker Hub, tag-only, unsigned → denied; with `SIGNED_IMAGE=` also allow + blocklist on/off), or `kubectl run x --image=nginx:1.27 --dry-run=server`.

## 4. decision-reporter

| Threat | Prevention | Residual risk |
|---|---|---|
| Stolen reporter token used to change the cluster | ServiceAccount has only `get/list/watch` on events, pods, policy reports (tested: `test_blocklist_configmap_and_reporter_rbac_are_read_only`) | Can read Pod specs (images, env var *names*/values if set in plain text, so no secrets in Pod env) |
| Forged Kubernetes Events to fake "allow" decisions | Only for the dashboard view. Admission itself is not affected | Dashboard could be misled by someone who may create Events |
| Reporter down | Docker health check (heartbeat); on restart it catches up and never sends duplicates (persisted keys) | Delay only |

## 5. Lab infrastructure (`infra/`, `Makefile`, networks)

| Threat | Prevention / detection | Residual risk |
|---|---|---|
| Attack traffic escaping to the internet or real targets (guide §10) | `trustline-attack` is `--internal`; `create-networks.sh` refuses a non-internal one; shared VM adds iptables chains (also blocks the VM itself); `make verify-isolation` proves it (PASS/FAIL report) | A container attached to both networks is a bridge. Only WS6 targets may be attached to both |
| Secrets in git | `.env`, `.secrets/`, `*.key` git-ignored; only `.env.example` with placeholders | Human error. WS1's pre-commit Gitleaks is the second line |
| `make up` running something unexpected | Compose files are only picked up from the agreed folders; each project is separate | A workstream's compose file can do anything Docker can (review PRs) |
| Kubeconfig files on disk | Admin kubeconfig stays in `~/.kube`; the reporter's read-only kubeconfig is in `infra/.secrets/reporter/` | — |
| Unpinned third-party images | Versions pinned (Zot, Kyverno, kind node, Python base, curl, httpd); provision.sh verifies SHA-256 of every downloaded binary | Tags, not digests, for third-party images (future: pin digests) |

## 6. R3 (multi-builder consensus)

| Threat | Prevention | Residual risk |
|---|---|---|
| Rogue builder injects code (attack 13) | Independent rebuild must produce the same digest; honest builder refuses to sign; policy 50 needs 2 builder keys. Demonstrated with `make r3-demo` | Both builders compromised, or both using the same poisoned base image or dependency (common-mode failure). Diverse builders reduce it |
| Non-reproducible build → no consensus ever | Score shows *why* (timestamps vs real file changes) | Some ecosystems need work to be reproducible |

## How WS6 triggers each WS4 control (summary)

| Attack # | Control | Command |
|---|---|---|
| 7 (respond) | key revoke/rotate | `infra/scripts/rotate-lab-keys.sh compromised` |
| 8 | provenance builder check | sign with `TRUSTLINE_BUILDER_ID=https://evil.example/builder` → deploy → `verify-provenance` denies |
| 9 | immutable tags | push different content to an existing tag → 403 + finding |
| 10 | signature check | deploy an unsigned digest: `make test-admission` |
| 13 | R3 consensus | `make r3-demo R3_MODE=--synthetic` (or real rebuilds) |
| kill switch | blocklist | `infra/scripts/block-digest.sh <digest> --evict` |
