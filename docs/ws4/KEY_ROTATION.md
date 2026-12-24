# Key rotation and revocation (WS4, guide 5.8 "Revoke a signing key or token")

All keys and passwords in the repository are **lab-only placeholders**. Real values exist only in `infra/.env` (git-ignored), `infra/.secrets/` (git-ignored) and GitHub Actions secrets.

## 1. The lab signing key (cosign)

| Item | Where |
|---|---|
| Public key | `evidence/keys/cosign.pub` (committed) → put into the admission policies by `make policies` |
| Private key | `infra/.secrets/cosign.key` (encrypted with `COSIGN_PASSWORD`) and the CI secret `COSIGN_PRIVATE_KEY` |
| Script | `infra/scripts/rotate-lab-keys.sh start \| finish \| compromised` |

### Planned rotation (e.g. every release, or when a member leaves)
1. `infra/scripts/rotate-lab-keys.sh start`
   - copies the old public key to `evidence/keys/retired/cosign-<time>.pub` and `evidence/keys/previous/cosign.pub`
   - **destroys** the old private key file
   - creates a new pair, re-applies the policies: **both** keys are accepted for now (grace period)
2. Update CI secrets: `gh secret set COSIGN_PRIVATE_KEY < infra/.secrets/cosign.key` and `gh secret set COSIGN_PASSWORD`.
3. Re-sign every image that must keep running: `evidence/sign-and-attest.sh <image@digest>`, or let the pipeline rebuild.
4. `infra/scripts/rotate-lab-keys.sh finish`: only the new key is accepted.
5. Commit `evidence/keys/cosign.pub` and `evidence/keys/retired/`, and add a line to the log below.

### Compromised key (emergency)
1. `infra/scripts/rotate-lab-keys.sh compromised`. The old key is rejected **immediately**, with no grace period.
2. Update the CI secrets (step 2 above).
3. Expect denials: every image signed only with the old key is refused at admission. Re-sign the trusted ones from a **clean** pipeline run.
4. Investigate. Find what was signed with the old key while it may have been stolen: the control plane's `artifact_signed` events list `key_fingerprint`. Block anything suspicious with `block-digest.sh`.
5. Tell the lead, record the incident below.

Why destroy the old private key and keep only the public one? Verification needs only the public key. Keeping the private key would let it be stolen again.

## 2. R3 builder keys
`builder-a` / `builder-b` (in `infra/.secrets/`) are rotated the same way: `gen-lab-keys.sh --builders --force`, then `make policies`, then the builders re-attest.

## 3. Other lab credentials

| Credential | Rotate with | Then |
|---|---|---|
| Registry push password (`REGISTRY_PUSH_PASSWORD`) | change in `infra/.env`, `REGEN_HTPASSWD=1 bash registry-admission/scripts/prepare.sh`, `make down-ws4 up-ws4` | update the CI secret `REGISTRY_PUSH_PASSWORD` |
| Registry admin password | same | — |
| `TRUSTLINE_API_TOKEN` | owned by WS5 (control plane) | update `infra/.env` and CI secret; restart `make down-ws4 up-ws4` |
| decision-reporter token | `kubectl -n trustline-system delete secret decision-reporter-token && make cluster-up` (recreated, kubeconfig rewritten) | restart the reporter container |
| Rekor (optional) signer | Rekor's in-memory signer changes on restart; re-fetch with `make policies` | — |

## 4. Rotation log

| Date (UTC) | Key | Type (planned / compromised) | New fingerprint | Who | Notes |
|---|---|---|---|---|---|
| _yyyy-mm-dd_ | cosign | planned | `sha256:...` | | |
