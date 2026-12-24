# Signing modes: why key-based signing is the default (WS4 Tier 2 decision record)

| Mode | How | Status in TrustLine |
|---|---|---|
| **A. Key-based, no transparency log** | `cosign sign --key ... --tlog-upload=false`; Kyverno `rekor.ignoreTlog: true` | **Default.** Works fully offline inside the lab |
| **B. Key-based + private Rekor** | Same key, but every signature is also written to our own Rekor log (`rekor:3003`) | Optional compose profile `rekor`; switch with `REKOR_URL=http://rekor:3003` + `make policies` |
| **C. Keyless (Fulcio + OIDC)** | Short-lived certificate tied to an identity (e.g. the GitHub workflow), no long-lived key | Not used (see below) |

## Why A is the default
- **Isolation (guide §10)**: the lab must work without the public Sigstore services. Public Rekor would also publish our lab metadata to a public log.
- **Simplicity for the viva**: one key pair, one script (`gen-lab-keys.sh`), one place in the policy.
- **Fits the contract**: guide 5.4 says "signed with the lab key".

## What B adds
A transparency log is an append-only book. Every signature gets a numbered, timestamped entry that cannot be quietly removed. If the lab key is stolen and used, the entries show **when** and **what** was signed. In mode A that history exists only in our own `artifact_signed` events.
How to turn it on:
```bash
docker compose -f registry-admission/docker-compose.yml --env-file infra/.env --profile rekor up -d
# infra/.env:  REKOR_URL=http://rekor:3003
make policies          # Kyverno now requires a Rekor entry (rekor.url + rekor.pubkey)
```
`sign-and-attest.sh` then uploads to Rekor and records the log URL in `artifact_signed.transparency_log`.
Status: the profile follows the upstream Rekor compose layout (Trillian log server + signer + MySQL + Redis). **It has not been tested on the lab VM yet. Check the image tags before you rely on it.**

## Why not C (keyless)
Keyless needs a Fulcio certificate authority, an OIDC identity provider that the lab trusts, and a CT log, either public or self-hosted. Public Fulcio needs internet access and public identities, which conflicts with lab isolation. A private Fulcio + Dex + CT log adds about four more services and their keys. That is more than the time left before 2 Jan allows. Keyless is the right answer for real production, and it is listed as future work.
