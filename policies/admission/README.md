# policies/admission/ (WS4) — the doorman's rules (Kyverno)

The guide's admission rule (5.4), one policy per part, so each can be explained and tested on its own:

| File | Rule |
|---|---|
| `00-trustline-system.yaml` | namespace, blocklist ConfigMap, read-only reporter account |
| `10-require-trustline-registry.yaml` | image must come from `registry:5000` |
| `20-require-image-digest.yaml` | image must be referenced by `@sha256:` digest |
| `30-verify-signature-and-evidence.yaml.tpl` | lab-key signature, SLSA provenance from the approved builder, CycloneDX SBOM, scan summary with 0 unjustified criticals |
| `40-deny-blocklisted-digests.yaml` | digest not on the blocklist |
| `50-require-builder-consensus.yaml.tpl` | R3: two independent builders for `trustline.lab/risk=high` namespaces |

`*.tpl` files are filled in by `infra/scripts/render_policies.py` (public key, builder ID, Rekor). Apply everything with `make policies`.
Offline tests: `make test-policies` (kyverno CLI, `tests/`). Live tests: `make test-admission`.
