# WS4 INTERFACE — inputs, outputs, ports, example requests

Everything here follows guide section 5. Field names that the guide leaves open are listed in [CONTRACT_CHANGE_REQUESTS.md](CONTRACT_CHANGE_REQUESTS.md) for the team lead to confirm.
Sample files: [`examples/`](examples/) (regenerate with `make examples`).

## 1. Services and ports (guide 5.3)

| Service (name in the lab) | Port | Network | Protocol / purpose |
|---|---|---|---|
| `registry` | 5000 | trustline-lab (+ host `127.0.0.1:${REGISTRY_HOST_PORT:-5000}`) | OCI Distribution API `/v2/...`; `GET /health` |
| `rekor` (optional profile) | 3003 | trustline-lab (+ host `127.0.0.1:3003`) | Rekor API `/api/v1/...` |
| `zot` | 5000 | `ws4-internal` only | internal image store, **not reachable** from the lab network |
| `decision-reporter` | none | trustline-lab | outbound only (Kubernetes API, control plane); Docker health check uses a heartbeat file |

No other ports are used.

## 2. Registry (`registry:5000`)

| What | Rule |
|---|---|
| Image names | `registry:5000/vulnmart/<service>:<git-commit-sha>` (guide 5.4) |
| Pull | anonymous, read-only |
| Push | user `ci-pusher`, password `REGISTRY_PUSH_PASSWORD` (CI secret). Signatures/attestations are pushed with the same user |
| Delete | only `lab-admin` |
| Tag overwrite | **refused** (`403 DENIED`): a tag that exists can never point at other content. Re-pushing identical content is fine |
| Tag `latest` | refused (`GUARD_DENIED_TAGS`) |
| By digest | `PUT /v2/<repo>/manifests/sha256:...` always allowed (content-addressed) |
| cosign tags | `sha256-<digest>.sig/.att/.sbom` may be updated (cosign appends signatures) |

Example of a refused overwrite:
```
$ docker push localhost:5000/vulnmart/api:9c1e7b3
denied: tag '9c1e7b3' already points at sha256:4f2a... and tags are immutable in TrustLine. Push a new tag (the new git commit SHA) instead.
```
WS4 then sends the event [`events/finding.registry-tag-overwrite.json`](examples/events/finding.registry-tag-overwrite.json).

`GET http://registry:5000/health` returns `{"status":"ok","service":"registry-guard","backend":"zot","backend_reachable":true}` (503 if Zot is down).

## 3. Evidence step — for WS3 (guide 5.4)

```
evidence/sign-and-attest.sh registry:5000/vulnmart/<service>@sha256:<digest>
```

**Inputs (environment variables)**: full list in [`evidence/.env.example`](../../evidence/.env.example).

| Variable | Required | Meaning |
|---|---|---|
| `SCAN_SUMMARY_FILE` | yes | WS3's scan summary (format below) |
| `COSIGN_KEY_REF` + `COSIGN_PASSWORD` | yes | in CI: `env://COSIGN_PRIVATE_KEY` from a secret |
| `REGISTRY_PUSH_USER` / `REGISTRY_PUSH_PASSWORD` | yes | to push signatures |
| `TRUSTLINE_BUILDER_ID` | yes | must be `https://trustline.lab/builders/ws3-secure-pipeline/v1` for admission to accept it |
| `GITHUB_SHA`, `GITHUB_REPOSITORY`, `GITHUB_RUN_ID`, `GITHUB_WORKFLOW_REF`, `GITHUB_REF` | set by Actions | provenance content |
| `VEX_STATEMENTS_FILE` or `VEX_FILE` | no | VEX justifications |
| `TRUSTLINE_API_URL` / `TRUSTLINE_API_TOKEN` | yes | events |

**Scan summary from WS3** ([schema](../../evidence/schemas/scan-summary-v1.schema.json), [example](examples/scan-summary.input-from-ws3.json)):
```json
{
  "tools": ["trivy", "grype", "osv-scanner"],
  "counts": {"critical": 1, "high": 3, "medium": 5, "low": 2, "info": 0},
  "critical_cves": ["CVE-2020-14343"],
  "pipeline_run_id": "1234567890",
  "gate_result": "pass"
}
```
`critical_cves` is needed so that a VEX statement can justify a critical finding. WS4 adds `image`, `schema_version` and a `vex` block before signing ([attested example](examples/scan-summary.attested.json)).

**VEX statements (optional)** ([example](examples/vex-statements.input.json)):
```json
{"statements": [{"vulnerability": "CVE-2020-14343", "status": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "impact_statement": "VulnMart only calls yaml.safe_load"}]}
```

**Outputs**
| Output | Where |
|---|---|
| Signature (cosign, lab key) | registry, tag `sha256-<digest>.sig` |
| Attestations (signed in-toto statements) | registry, tag `sha256-<digest>.att`; predicate types below |
| Local copies | `evidence/out/<digest-hex>/`: `sbom.cdx.json`, `provenance.json`, `scan-summary.json`, `openvex.json`, `evidence-summary.json`, `cosign.log` → upload as CI artifact |
| Events | `sbom_published`, `attestation_published` (one per attestation), `artifact_signed` |
| Exit code | 0 ok · 2 bad input · 3 missing tool · 4 signing failed · 5 self-check failed |

| Attestation | Predicate type | Example |
|---|---|---|
| SBOM (CycloneDX 1.5) | `https://cyclonedx.org/bom` | [sbom.cdx.json](examples/sbom.cdx.json) |
| SLSA provenance v1 | `https://slsa.dev/provenance/v1` | [provenance.slsa-v1.json](examples/provenance.slsa-v1.json), [as in-toto statement](examples/in-toto-statement.provenance.json) |
| Scan summary | `https://trustline.lab/attestations/scan/v1` | [scan-summary.attested.json](examples/scan-summary.attested.json) |
| OpenVEX | `https://openvex.dev/ns` | [openvex.json](examples/openvex.json) |
| R3 consensus (Tier 2) | `https://trustline.lab/attestations/consensus/v1` | `research/r3-reproducible-builds/` |

**GitHub Actions step for WS3** (pin the installer actions to a full commit SHA, as WS3's hardening rules require):
```yaml
- name: Evidence (WS4)
  env:
    COSIGN_KEY_REF: env://COSIGN_PRIVATE_KEY
    COSIGN_PRIVATE_KEY: ${{ secrets.COSIGN_PRIVATE_KEY }}
    COSIGN_PASSWORD: ${{ secrets.COSIGN_PASSWORD }}
    REGISTRY_PUSH_USER: ci-pusher
    REGISTRY_PUSH_PASSWORD: ${{ secrets.REGISTRY_PUSH_PASSWORD }}
    TRUSTLINE_API_TOKEN: ${{ secrets.TRUSTLINE_API_TOKEN }}
    TRUSTLINE_BUILDER_ID: https://trustline.lab/builders/ws3-secure-pipeline/v1
    SCAN_SUMMARY_FILE: pipeline-out/scan-summary.json
  run: evidence/sign-and-attest.sh "registry:5000/vulnmart/api@${{ steps.build.outputs.digest }}"
```

## 4. Admission rule (guide 5.4) — what the cluster enforces

| Part of the rule | Policy / rule | Message when it fails (shortened) |
|---|---|---|
| comes from our registry | `trustline-require-registry` / `require-trustline-registry` | Only images from the TrustLine registry (registry:5000/...) may run |
| by digest, not tag | `trustline-require-digest` / `require-image-digest` | Images must be referenced by digest |
| signed with the lab key | `trustline-verify-evidence` / `verify-signature` | failed to verify image ... no matching signatures |
| provenance from approved builder | `trustline-verify-evidence` / `verify-provenance` | provenance was not produced by the approved builder |
| has an SBOM | `trustline-verify-evidence` / `verify-sbom` | no matching attestations / not a CycloneDX document |
| 0 critical or VEX-justified | `trustline-verify-evidence` / `verify-scan-summary` | critical findings that are not justified by a VEX statement |
| not on the blocklist | `trustline-deny-blocklisted` / `deny-blocklisted-digest` | digest is on the TrustLine blocklist |
| (R3) two matching builders, namespaces labelled `trustline.lab/risk=high` | `trustline-require-builder-consensus` | an independent rebuild did not reproduce this image |

Not checked (cluster plumbing): namespaces `kube-system`, `kube-public`, `kube-node-lease`, `kyverno`, `local-path-storage`, `trustline-system`, `trustline-runtime` (WS6 sensors, see change request CR-4).

**How WS1/WS6 deploy VulnMart**: manifests must reference images as `registry:5000/vulnmart/<service>@sha256:<digest>`. Dry-run any manifest through the real admission: `kubectl apply --dry-run=server -f file.yaml`.

## 5. Response hooks (guide 5.8) — for WS6's kill switch

```bash
infra/scripts/block-digest.sh   <sha256:...|image@sha256:...> [--reason "text"] [--evict]
infra/scripts/unblock-digest.sh <sha256:...|image@sha256:...> [--reason "text"]
```
- Changes ConfigMap `trustline-blocklist` in namespace `trustline-system` (`data.digests` = JSON list, `data.reasons` = JSON object).
- `--evict` (or `BLOCK_EVICT=1`) also deletes running Pods that use the digest.
- Prints one JSON line on stdout, e.g. `{"digest":"sha256:...","action":"add","evicted":["vulnmart/api-1"],"elapsed_ms":412}`. Use `elapsed_ms` for mean-time-to-contain.
- Sends a `policy_decision` event with `action: blocklist-add|blocklist-remove` ([example](examples/events/policy_decision.blocklist.json)).
- Exit codes: 0 ok · 2 bad input · 3 cluster not reachable · 4 update failed.
- Needs `kubectl` access to the cluster (lab admin kubeconfig).
- Revoking or rotating the signing key: [KEY_ROTATION.md](KEY_ROTATION.md) (`infra/scripts/rotate-lab-keys.sh start|finish|compromised`).

## 6. Events WS4 sends (guide 5.6) — for WS5

All events go to `POST {TRUSTLINE_API_URL}/api/v1/events` with `Authorization: Bearer <TRUSTLINE_API_TOKEN>`. Subject is always `{"type": "artifact", "id": "sha256:..."}`, except the R3 build finding.
If the control plane is down, events are kept in a spool file and re-sent later. Nothing is lost and nothing crashes.

| event_type | producer | payload fields | example |
|---|---|---|---|
| `sbom_published` | `ws4-evidence` | image, digest, format, spec_version, component_count, components_with_purl, generator, sbom_ref | [json](examples/events/sbom_published.json) |
| `attestation_published` | `ws4-evidence` | image, digest, attestation_type, format, signer_identity, predicate_ref | [json](examples/events/attestation_published.json) |
| `artifact_signed` | `ws4-evidence` | image, digest, signer_identity, key_fingerprint, signature_format, transparency_log | [json](examples/events/artifact_signed.json) |
| `policy_decision` | `ws4-admission` | decision (`allow`/`deny`), action (`admission`/`blocklist-add`/`blocklist-remove`), policy, rule, reason, image, digest, resource {kind, namespace, name}, enforcement (`enforce`/`audit`), source | [allow](examples/events/policy_decision.allow.json) · [deny](examples/events/policy_decision.deny.json) · [blocklist](examples/events/policy_decision.blocklist.json) |
| `finding` | `ws4-registry-guard` | common finding format, type `policy-violation`, severity `high` | [json](examples/events/finding.registry-tag-overwrite.json) |
| `finding` | `ws4-r3` | common finding format, severity `critical` | [json](examples/events/finding.r3-builder-disagreement.json) |

Python helpers anyone can reuse (standard library only):
```python
import sys; sys.path.insert(0, "evidence")
from trustline_evidence import events
ev = events.new_event("finding", "ws6-attack-lab", "artifact", "sha256:...", events.new_finding(
        source="attack-lab", type="policy-violation", severity="high", title="...", description="...", workstream=6))
assert events.validate_event(ev) == []      # same checks as the guide's schema
events.send_event(ev)                       # uses TRUSTLINE_API_URL / TRUSTLINE_API_TOKEN
```

## 7. `make up` framework — for every workstream (guide 5.9)

To join `make up` you only need to publish your compose file at the agreed path. You don't edit the Makefile.

| Workstream | Compose file(s) picked up | Compose project name |
|---|---|---|
| WS1 | `vulnmart/docker-compose.yml`, `source-security/docker-compose.yml` | `trustline-ws1-<folder>` |
| WS2 | `dependency-firewall/docker-compose.yml` | `trustline-ws2-dependency-firewall` |
| WS3 | `pipeline/docker-compose.yml` (e.g. self-hosted runner) | `trustline-ws3-pipeline` |
| WS4 | `registry-admission/docker-compose.yml` | `trustline-ws4-registry-admission` |
| WS5 | `control-plane/docker-compose.yml` | `trustline-ws5-control-plane` |
| WS6 | `runtime/docker-compose.yml`, `attack-lab/docker-compose.yml` | `trustline-ws6-<folder>` |

Start order: WS4 → WS5 → WS2 → WS1 → WS6 → WS3. Your compose file must:
```yaml
services:
  my-service:
    networks: [trustline-lab]          # attack tools: trustline-attack
    healthcheck: ...                   # so make status can tell "up" from "starting"
networks:
  trustline-lab:   { external: true, name: trustline-lab }
  trustline-attack: { external: true, name: trustline-attack }   # only if you use it
```
- Settings go in `<your folder>/.env` (Compose reads it automatically). Commit `.env.example`, never `.env`.
- Service names and ports exactly as in guide 5.3; `make status` probes `/<path>` listed in `infra/scripts/lab-status.sh`.
- Commands: `make up-wsN`, `make down-wsN`, `make status`.
