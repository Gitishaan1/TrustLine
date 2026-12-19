# WS2 interface: depfw (dependency firewall)

**Owner:** Workstream 2 (Dependency Firewall & Package Security)
**Interface version:** 0.2 (19 Dec 2026). It follows the shared contracts in section 5 of the TrustLine workflow guide.
**Audience:** the other five workstreams. This page lists everything you can call, consume or configure, and what depfw expects from you.

Sample files for every input and output are in [examples/](examples/).

---

## 0. At a glance

| Workstream | What you get from depfw | What depfw needs from you |
|---|---|---|
| 1 – VulnMart & repo | Dependency-confusion protection for internal names | `source-security/internal_packages.txt`, `vulnmart/ground_truth.json` (we read both, read-only) |
| 3 – CI/CD | Package proxies for builds, `depfw lockcheck` gate (SARIF or common findings), `/api/evaluate` | Point every install at depfw; run lockcheck; block direct registry egress |
| 4 – Infra & lab | One container, four ports, `make up-ws2` / `make down-ws2`, `/health` | Include our Makefile, run the `trustline-lab` network, keep the data volume |
| 5 – Control plane | `package_decision` and `finding` events in the 5.6 envelope | Accept them at `POST /api/v1/events`; give us `TRUSTLINE_API_TOKEN` |
| 6 – Adversarial / R9 | `POST /admin/quarantine` and `/admin/release` (5.8), monitor mode, configurable upstreams | Call the hooks with a recognisable `X-Depfw-User`; tell us which attack expects which event |

## 1. Service, ports and configuration (guide 5.3, 5.9)

Service name `depfw` on the Docker network `trustline-lab`. One container, four ports:

| Port | What | Lab URL |
|---|---|---|
| 8100 | Admin API: `/health`, `/admin/...`, `/api/...` | `http://depfw:8100` |
| 8101 | PyPI proxy | `http://depfw:8101/simple/` |
| 8102 | npm proxy | `http://depfw:8102/` |
| 8103 | Go module proxy | `http://depfw:8103` |

The host publishes the same ports on `127.0.0.1` only.

| Variable | Default | Meaning |
|---|---|---|
| `DEPFW_ADMIN_TOKEN` | – (required) | Token for state-changing admin calls. `make up-ws2` generates one into `.env` |
| `TRUSTLINE_API_URL` | `http://control-plane:8000` | Shared. Where events are sent |
| `TRUSTLINE_API_TOKEN` | empty | Shared. When set, events are sent to the control plane, and the 5.8 hooks accept it |
| `DEPFW_URL` | `http://depfw` | Shared. Base URL of depfw (no port); used in `evidence_ref` links and by the CLI |
| `DEPFW_INTERNAL_PACKAGES` | `/app/source-security/internal_packages.txt` | WS1's internal package list |
| `DEPFW_GROUND_TRUTH` | `/app/vulnmart/ground_truth.json` | WS1's ground truth, for `ground_truth_id` |
| `DEPFW_POLICY` | `/app/policy/policy.yaml` | Policy file (reviewed in git, mounted read-only) |

Start: `make up-ws2`. Stop: `make down-ws2`. Status: `make status-ws2`. Tests: `make test-ws2`.

## 2. Package proxies (for pip, npm, go)

| Ecosystem | Client setting | Protocol served |
|---|---|---|
| PyPI | `PIP_INDEX_URL=http://depfw:8101/simple/` ([pip.conf](examples/pip.conf)) | PEP 503 simple index; files at `/files/<sha256>/<filename>` |
| npm | `npm_config_registry=http://depfw:8102/` ([npmrc](examples/npmrc)) | npm registry JSON + tarballs at `/<name>/-/<file>.tgz`; `npm audit` is forwarded |
| Go | `GOPROXY=http://depfw:8103`, `GONOSUMDB=github.com/vulnmart/*` ([go.env](examples/go.env)) | GOPROXY protocol. `/sumdb/*` returns 404, so `go` checks sums with sum.golang.org itself |

Rules for clients:
- **Do not** set `--extra-index-url`, `GOPRIVATE` or a second npm registry. Each creates a path around the firewall.
- Download URLs in index responses point back at depfw, using the host name the client called. Don't rewrite them.

| Code | Meaning | Body |
|---|---|---|
| 200 | Served | Package data. Downloads also carry `X-Depfw-Verdict` and `X-Depfw-Trust-Score` |
| 301 | PyPI name not normalised (`Foo_Bar` → `foo-bar`) | redirect |
| 403 | Refused (quarantine or block) | `{"error": "<human readable>", "decision": <Decision>}` |
| 404 | Not found upstream, **or** an internal name missing from the internal registry | JSON or text |
| 502 | Upstream unreachable: depfw **fails closed** | `{"error": "depfw: upstream unavailable, failing closed: ..."}` |

## 3. Response hooks for the kill switch (guide 5.8)

| Hook | Call | Effect |
|---|---|---|
| Quarantine a package | `POST http://depfw:8100/admin/quarantine` `{"purl": "...", "reason": "..."}` | Stops serving it and lists it at `GET /admin/quarantine` |
| Release a package | `POST http://depfw:8100/admin/release` `{"purl": "..."}` | Lifts the hold |

- **Auth:** `Authorization: Bearer <token>`. Either `DEPFW_ADMIN_TOKEN` or the shared `TRUSTLINE_API_TOKEN` works. Send `X-Depfw-User: <who>` (e.g. `ws6-killswitch`) for the audit trail.
- **purl with version** (`pkg:npm/lodash@4.17.20`) holds that version. **Without version** (`pkg:npm/lodash`) it holds every version.
- A hold wins over earlier approvals and allowlist entries. Quarantining twice is harmless: it returns the existing hold.
- Release is not an approval: the normal checks (cooldown, typosquat, ...) apply again. A purl without version releases every hold on the package. The response is `{"status": "released" | "not-held", "released": [...]}`.
- Both hooks emit a `package_decision` event (rules `admin-quarantine` / `admin-release`).
- Errors: `401` wrong token, `403` no token configured on the server, `422` invalid purl or missing reason.

Example responses: [admin-quarantine-response.json](examples/admin-quarantine-response.json), [admin-release-response.json](examples/admin-release-response.json). Example calls: [requests.sh](examples/requests.sh).

## 4. Events for the control plane (guide 5.5, 5.6)

depfw sends two event types to `POST $TRUSTLINE_API_URL/api/v1/events` with `Authorization: Bearer $TRUSTLINE_API_TOKEN`. Every event uses the shared envelope:

```json
{
  "schema_version": "1.0",
  "event_id": "uuid v4",
  "event_type": "package_decision",
  "timestamp": "2026-12-25T10:30:00Z",
  "producer": "ws2-depfw",
  "subject": { "type": "package", "id": "pkg:npm/tinyjs@2.0.0" },
  "payload": { }
}
```

`subject.id` is a purl, with a version when the event is about one version.

### `package_decision`

Sent for every recorded decision (allow too), and for every human or automated action. Samples: [allow](examples/event-package_decision-allow.json), [quarantine](examples/event-package_decision-quarantine.json), [block](examples/event-package_decision-block.json), [admin quarantine](examples/event-package_decision-admin-quarantine.json).

| payload field | Meaning |
|---|---|
| `purl`, `ecosystem`, `name`, `version` | The package (`version` null = whole package) |
| `decision` | `allow` \| `quarantine` \| `block` |
| `rule` | The rule that decided: a check name (`cooldown`, `typosquat`, `dependency-confusion`, `denylist`, `runtime-deny`, `trust-score`, `capability-diff`, `known-malicious`, `integrity`, `kill-switch`, `admin-quarantine`) or a human action (`manual-approval`, `manual-rejection`, `policy-allowlist`, `admin-release`, `runtime-deny-removed`). `null` = every check passed |
| `reason` | Plain-language reason |
| `rules_fired` | Every check that asked for quarantine or block |
| `severity` | Highest severity among them (`info` for a clean allow) |
| `trust_score` | R7 score 0–100, or null |
| `quarantine_id` | Review-queue entry, if one was created |
| `enforced` | `false` in monitor mode (baseline runs: the package was served anyway) |
| `actor` | `depfw` for automatic decisions, otherwise the user from `X-Depfw-User` |
| `findings` | Full detail of every check result |

### `finding`

Sent for suspicious results, in the common finding format (guide 5.5) with `source: "depfw"`, `workstream: 2`, `type: "malicious-package"`. Samples: [typosquat](examples/event-finding-typosquat.json), [dependency confusion](examples/event-finding-dependency-confusion.json).

| Check | Title starts with | When |
|---|---|---|
| typosquat | `Possible typosquat package` | Name close to a popular or internal name |
| dependency-confusion | `Dependency confusion attempt` | Internal name requested from or published on a public registry |
| known-malicious | `Known malicious package version` | OSV lists the version as malicious (`MAL-`) |
| integrity | `Package file does not match its published hash` | Tampered download |
| capability-diff | `Risky capabilities in package version` | A version adds install hooks, credential access, obfuscation, ... (R1) |
| archive | `Unsafe package archive` | Archive bomb or corrupt archive |

- `component` is the purl. `artifact`, `repo`, `commit`, `location` and `cve` are null (package-level findings).
- `ground_truth_id` is set when the package is listed in VulnMart's `ground_truth.json`.
- `evidence_ref` is `http://depfw:8100/api/events/<event_id>`: the stored event plus the raw evidence of the check.
- Cooldown and low trust scores are decisions, not findings. They appear only in `package_decision`.

### Delivery and local copy

- Best effort: 3 s timeout, no retry. A refusal (for example `422`) is logged with the control plane's reason.
- Every event is also kept locally: `GET /api/events?since=<id>` (pull, reliable), `GET /api/events/<event_id>`, and `data/events.jsonl`.
- The local copy may carry an extra `_local` key (raw check name and evidence). It is **never** sent to the control plane.
- Two more event types exist only in the local log: `capability_diff` (R1 research data) and `firewall_state` (kill switch on/off).
- Identical events are emitted once per server process. After a restart they can repeat.

## 5. Admin API (port 8100)

Read endpoints need no auth. Endpoints marked 🔒 need `Authorization: Bearer <DEPFW_ADMIN_TOKEN>` and `X-Depfw-User: <name>`. If the token is not set on the server they return 403. A wrong token returns 401.

| Method & path | Body / params | Returns |
|---|---|---|
| `GET /health` | – | `{"status":"ok","service":"depfw","mode","killswitch","pending_quarantine","admin_holds"}` |
| `POST /admin/quarantine`, `POST /admin/release`, `GET /admin/quarantine` | see section 3 | – |
| `GET /api/evaluate` | `ecosystem, name, version, deep=false` | Decision. Creates no queue entry |
| `GET /api/score/{eco}/{name}` | `version` (default newest stable) | R7 score with breakdown |
| `GET /api/quarantine` | `status=pending\|approved\|rejected` | Review queue |
| 🔒 `POST /api/quarantine/{id}/approve` · `/reject` | `{"note": "≥3 chars"}` | Entry; 409 if already decided |
| 🔒 `POST /api/approve` | `{"ecosystem","name","version","note"}` | Pre-approve a version (e.g. urgent fix in cooldown) |
| `GET /api/deny`, 🔒 `POST /api/deny`, 🔒 `DELETE /api/deny/{id}` | `{"ecosystem","name","version":"*","reason"}` | Immediate block |
| 🔒 `POST /api/killswitch` | `{"enabled": true, "reason": "..."}` | While on, only internal and approved versions are served |
| `GET /api/capabilities/{eco}/{name}/{version}`, `POST /api/capdiff` | – | R1 reports |
| `GET /api/events`, `GET /api/events/{event_id}` | `since`, `limit≤5000` | Local event log |
| `GET /api/stats` | – | Counters for dashboards |

OpenAPI: `GET http://depfw:8100/docs` and `/openapi.json`.

**Decision object** (returned by `/api/evaluate` and inside 403 bodies): `ecosystem, name, version, verdict (allow|quarantine|block), trust_score, trust_breakdown, overridden_by, findings[{check, severity, verdict, message, evidence}]`.

## 6. Lockfile gate for CI (workstream 3)

```
depfw lockcheck <path> [--index URL] [--registry URL] [--policy-url URL]
                       [--format text|json|sarif|findings] [--fail-on low|medium|high|critical] [-o FILE]
```

- Finds `requirements*.txt`, `package.json` (+ lock, `.npmrc`) and `go.mod` (+ `go.sum`).
- Exit code `1` when any finding is at or above `--fail-on` (default `high`).
- `--policy-url http://depfw:8100` also checks every locked package against the live policy. If depfw is unreachable each package fails (`POLICY-UNAVAILABLE`, fails closed).
- `--format findings` prints the common finding format (`type: policy-violation`, `location: {file, line}`; `repo`/`commit` from `GITHUB_REPOSITORY`/`GITHUB_SHA`). Sample: [lockcheck-findings.json](examples/lockcheck-findings.json).
- `--format sarif` is ready for `github/codeql-action/upload-sarif`.

```yaml
- name: depfw lockfile gate
  env: { PIP_INDEX_URL: "http://depfw:8101/simple/" }
  run: |
    pip install ./dependency-firewall
    depfw lockcheck . --index http://depfw:8101/simple/ --registry http://depfw:8102/ \
      --policy-url http://depfw:8100 --format sarif -o depfw.sarif
```

| Rule | Severity |
|---|---|
| `PY-EXTRA-INDEX` | critical |
| `PY-UNPINNED`, `PY-NO-HASH`, `PY-FOREIGN-INDEX`, `PY-FIND-LINKS`, `PY-EDITABLE`, `PY-DIRECT-URL` | high |
| `PY-TRUSTED-HOST` | medium |
| `NPM-NO-LOCK`, `NPM-NO-INTEGRITY`, `NPM-NON-REGISTRY`, `NPM-FOREIGN-REGISTRY`, `NPM-PLAINTEXT` | high |
| `NPM-OLD-LOCK`, `NPM-WEAK-HASH`, `NPM-OUT-OF-SYNC` | medium |
| `NPM-SCRIPTS-ENABLED` | low |
| `GO-NO-SUM`, `GO-MISSING-SUM` | high |
| `GO-REPLACE` | high (local path) / medium |
| `POLICY-BLOCK` | critical |
| `POLICY-QUARANTINE`, `POLICY-UNAVAILABLE` | high |

## 7. Deployment (workstream 4)

| Item | Value |
|---|---|
| Image | `depfw:0.2.0` from `dependency-firewall/Dockerfile` (uid 10001, read-only root FS, all capabilities dropped) |
| Start | `make up-ws2` (creates `.env` and the `trustline-lab` network if missing). Image default command: `depfw serve --host 0.0.0.0` |
| Health | `GET http://depfw:8100/health` → 200 (also the image's HEALTHCHECK) |
| Volumes | `depfw-data:/app/data` (SQLite, events, cache: keep it, it holds approvals); `./internal-registry` (internal packages) |
| Read-only mounts | `./policy`, `../source-security`, `../vulnmart` |
| Egress | HTTPS to pypi.org, files.pythonhosted.org, registry.npmjs.org, proxy.golang.org, api.osv.dev. **Deny everything else in the lab direct access to these hosts**, or builds can bypass the firewall |
| Start-up | A few seconds (one Python process, SQLite; no database server) |

Internal packages are published by copying the built file into `dependency-firewall/internal-registry/<ecosystem>/...`. No restart needed. The internal names list and ground truth are read at start-up, so restart after WS1 changes them.

## 8. For workstream 6 (attack simulations)

- **Fake public registry:** point `upstreams.*` in a lab copy of `policy.yaml` at your attacker registry.
- **Baseline vs hardened:** run with `mode: monitor` (served; events have `enforced: false`), then `mode: enforce`.

| Attack (guide section 12) | Expected depfw outcome | Events |
|---|---|---|
| 1 Typosquatting package | quarantine (block if `typosquat.action: block`) | `finding` (typosquat), `package_decision` quarantine |
| 2 Dependency confusion | public copy never served | `finding` (dependency-confusion), `package_decision` block |
| 3 Malicious install script | quarantine on download | `finding` (capability-diff), `package_decision` quarantine |
| 4 Backdoored update by a compromised maintainer | hidden by cooldown; quarantined if it adds capabilities | `package_decision` (cooldown / capability-diff) |
| Tampered artifact | refused | `finding` (integrity), `package_decision` block |
| `--extra-index-url` / unpinned lockfile in the repo | CI gate fails | lockcheck `PY-EXTRA-INDEX` etc. |
| Known malicious version (OSV `MAL-`) | block | `finding` (known-malicious) |
| R9 kill switch | package held within one request | `package_decision` (admin-quarantine) |

## 9. Change process

This interface implements the shared contracts. Changes to ports, schemas, endpoints, folders or names go through the team lead (guide 5.10) and are recorded in `/docs/CONTRACT_CHANGELOG.md`. Questions or requests: open an issue labelled `ws2-interface`.
