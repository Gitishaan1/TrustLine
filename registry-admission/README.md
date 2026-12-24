# registry-admission/ (WS4) — the vault and the doorman's helpers

| Part | What it does |
|---|---|
| `docker-compose.yml` | starts `registry` (port 5000), `zot`, `decision-reporter`, optional `rekor` profile — `make up-ws4` |
| `registry-guard/` | our FastAPI front door of the registry: refuses tag overwrites and `latest`, reports overwrite attempts as findings; everything else is streamed to Zot |
| `zot/config.json` | Zot settings: anonymous read, `ci-pusher` may push, only `lab-admin` may delete |
| `decision-reporter/` | reads Kyverno Events and PolicyReports (read-only account) and sends `policy_decision` events |
| `scripts/prepare.sh` | writes the bcrypt password file before Zot starts |

The admission policies themselves live in [`policies/admission/`](../policies/admission/), the cluster scripts in [`infra/scripts/`](../infra/scripts/).
Docs: [docs/ws4/README.md](../docs/ws4/README.md) · [INTERFACE.md](../docs/ws4/INTERFACE.md) · [ATTACK_SURFACE.md](../docs/ws4/ATTACK_SURFACE.md)
