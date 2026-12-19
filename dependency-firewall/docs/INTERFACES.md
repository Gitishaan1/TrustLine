# depfw Interface Contract

**Owner:** Workstream 2 (Dependency Firewall & Package Security)
**Contract version:** 0.1 (18 Dec 2026)
**Audience:** the other five workstreams. This page lists everything you can call, consume or configure, and what depfw expects from you.

Fields marked *stable* will not be renamed or removed without a contract version bump announced
in the team group. New fields may be added at any time, so ignore fields you don't recognise.

---

## 0. At a glance

| Workstream | What you get from depfw | What depfw needs from you |
|---|---|---|
| 1 – VulnMart & repo | Internal namespace protection for VulnMart packages | Use the `vulnmart-` / `@vulnmart/` / `github.com/vulnmart/` names; commit lockfiles |
| 3 – CI/CD | Package proxy for builds, `depfw lockcheck` gate (SARIF), `/api/evaluate` | Point runners at depfw; run lockcheck; block direct registry egress |
| 4 – Infra & lab | A single HTTP service with a health check | Host it, persist two volumes, block registry egress for everything except depfw |
| 5 – Control plane | Event feed + webhook, stats, quarantine queue, trust scores | Poll `/api/events` or expose a webhook; keep the admin token server-side |
| 6 – Adversarial / R9 | Runtime deny, kill switch, monitor mode, configurable upstreams | Use the admin API for automated response; tell us which attack expects which event |

Base URL in the lab: `http://depfw:8080` (service name `depfw`, port `8080`). Locally it's `http://127.0.0.1:8080`.

---

## 1. Package proxy endpoints (for pip, npm, go)

| Ecosystem | Client setting | Protocol served |
|---|---|---|
| PyPI | `PIP_INDEX_URL=http://depfw:8080/pypi/simple/` | PEP 503 HTML simple index; files at `/pypi/files/<sha256>/<filename>` |
| npm | `npm_config_registry=http://depfw:8080/npm/` (or `.npmrc registry=`) | npm registry JSON (packuments) + tarballs at `/npm/<name>/-/<file>.tgz`; `npm audit` is forwarded upstream |
| Go | `GOPROXY=http://depfw:8080/go` · `GONOSUMDB=github.com/vulnmart/*` · leave `GOSUMDB` default | GOPROXY protocol: `/@v/list`, `.info`, `.mod`, `.zip`, `/@latest`. `/sumdb/*` returns 404, so `go` checks sums directly with sum.golang.org |

Rules for clients:
- **Do not** set `--extra-index-url`, `GOPRIVATE`, or a second npm registry. Each of these creates a path around the firewall. Lockcheck flags the first; `GOPRIVATE` makes `go` skip the proxy.
- Download URLs in index responses always point back at depfw. Don't rewrite them.

### Proxy response codes

| Code | Meaning | Body |
|---|---|---|
| 200 | Served | Package data. Downloads also carry `X-Depfw-Verdict` and `X-Depfw-Trust-Score` headers |
| 301 | PyPI name not normalised (`Foo_Bar` → `foo-bar`) | redirect |
| 403 | Refused (quarantine or block) | `{"error": "<human readable>", "decision": <Decision>}` |
| 404 | Not found upstream, **or** an internal-namespace name missing from the internal registry (body has a decision in that case) | JSON or text |
| 502 | Upstream unreachable: depfw **fails closed** | `{"error": "depfw: upstream unavailable, failing closed: ..."}` |

---

## 2. Decision object (*stable*)

Returned by `/api/evaluate`, inside 403 bodies, and inside `package.blocked` / `package.quarantined` events.

```jsonc
{
  "ecosystem": "npm",                 // pypi | npm | go
  "name": "expres",                   // normalised name
  "version": "0.0.5",
  "verdict": "quarantine",            // allow | quarantine | block
  "trust_score": 55,                  // 0-100, null for internal or not-found packages
  "trust_breakdown": [ {"signal": "typosquat", "points": -40, "detail": "..."} ],
  "overridden_by": null,              // "approval:<id> by <user>" | "rejected:<id> by <user>" | "policy-allowlist"
  "findings": [
    {
      "check": "typosquat",           // see table below
      "severity": "high",             // info | low | medium | high | critical
      "verdict": "quarantine",        // what this single check asked for
      "message": "'expres' looks like a typosquat of 'express' (edit-distance-1)",
      "evidence": {"target": "express", "technique": "edit-distance-1", "severity": "high"}
    }
  ]
}
```

`check` values: `denylist`, `runtime-deny`, `dependency-confusion`, `not-found`, `typosquat`,
`cooldown`, `capability-diff`, `archive`, `known-malicious`, `trust-score`, `quarantine`
(info entry giving the queue id), `kill-switch`, `integrity`.

The final `verdict` is the strictest finding (block > quarantine > allow), adjusted by human decisions and the kill switch.

---

## 3. Management API

Read endpoints need no auth. Endpoints marked 🔒 need:

```
Authorization: Bearer <DEPFW_ADMIN_TOKEN>
X-Depfw-User: <who is acting>          # recorded in the audit trail; defaults to "admin"
```

If `DEPFW_ADMIN_TOKEN` is unset on the server, 🔒 endpoints return **403** (disabled). A wrong token returns **401**.

| Method & path | Body / params | Returns |
|---|---|---|
| `GET /api/health` | – | `{"status":"ok","mode":"enforce","killswitch":{...},"pending_quarantine":3}` |
| `GET /api/evaluate` | `ecosystem, name, version, deep=false` | Decision. Does **not** create a queue entry. `deep=true` adds OSV + PyPI details |
| `GET /api/score/{eco}/{name}` | `version` (default newest stable) | `{"ecosystem","name","version","score","grade":"A..D","breakdown":[...],"verdict"}` |
| `GET /api/quarantine` | `status=pending\|approved\|rejected` (optional) | list of QuarantineEntry |
| 🔒 `POST /api/quarantine/{id}/approve` | `{"note": "≥3 chars"}` | QuarantineEntry; **409** if already decided, **422** if note missing |
| 🔒 `POST /api/quarantine/{id}/reject` | `{"note": "..."}` | QuarantineEntry |
| 🔒 `POST /api/approve` | `{"ecosystem","name","version","note"}` | Pre-approves a version nobody has requested yet |
| `GET /api/deny` | – | list of RuntimeDeny |
| 🔒 `POST /api/deny` | `{"ecosystem","name","version":"*","reason"}` | `{"id": 5}`. Takes effect on the next request |
| 🔒 `DELETE /api/deny/{id}` | – | `{"removed": 5}` |
| 🔒 `POST /api/killswitch` | `{"enabled": true, "reason": "..."}` | state. While on, only internal packages and approved versions are served |
| `GET /api/capabilities/{eco}/{name}/{version}` | – | list of R1 reports (one per scanned file) |
| `POST /api/capdiff` | `{"ecosystem","name","old","new"}` | R1 diff, computed on demand |
| `GET /api/events` | `since=<last id>`, `limit≤5000` | list of `{"id","ts","type","payload"}` in id order |
| `GET /api/stats` | – | `{"events_by_type":{...},"quarantine":{"pending":n,...},"runtime_denies":n,"mode"}` |

Interactive docs are generated automatically at `GET /docs` (OpenAPI at `/openapi.json`).

**QuarantineEntry** (*stable*): `id, ecosystem, name, version, status (pending|approved|rejected),
reasons (list of findings), trust_score, created_at, decided_at, decided_by, note`.

**RuntimeDeny** (*stable*): `id, ecosystem, name, version ("*" = all), reason, created_by, created_at`.

All timestamps are UTC ISO-8601.

---

## 4. Events (*stable* envelope), for workstream 5

Every event is delivered three ways:
1. **Pull:** `GET /api/events?since=<id>`. Keep the highest `id` you've seen and ask for more. This is the reliable path.
2. **Push:** `POST` of the envelope to `DEPFW_WEBHOOK_URL`, best effort with a 3 s timeout and no retry. A failed delivery is logged, and the event stays available via pull.
3. **File:** one JSON per line in `data/events.jsonl` (for shipping to a SIEM, or as evidence).

Envelope:
```json
{"id": 42, "source": "depfw", "type": "alert.dependency_confusion", "severity": "critical",
 "ts": "2026-12-18T07:10:02+00:00", ...type-specific fields}
```
In the pull API the envelope is under `payload`, and `id`/`ts`/`type` are repeated at the top level.

| type | severity | extra fields |
|---|---|---|
| `package.quarantined` | from findings | all Decision fields + `enforced` (false in monitor mode) |
| `package.blocked` | from findings | all Decision fields + `enforced` |
| `package.approved` / `package.rejected` | info | `quarantine` (QuarantineEntry), `by` |
| `package.denied` | high | `ecosystem, name, version, reason, by, deny_id` |
| `package.undenied` | info | `deny_id, by` |
| `alert.typosquat` | high / medium | `ecosystem, name, version, finding` |
| `alert.dependency_confusion` | critical | `ecosystem, name, version, finding` (`finding.evidence.public_versions`) |
| `alert.known_malicious` | critical | `ecosystem, name, version, finding` (`finding.evidence.osv`) |
| `alert.integrity_mismatch` | critical | `ecosystem, name, version, filename, finding` |
| `capability.diff` | info | `ecosystem, name, version, filename, diff{baseline, baseline_version, added, removed, unchanged, evidence}` |
| `killswitch.enabled` / `killswitch.disabled` | critical / info | `enabled, reason, by` |

Notes:
- Identical events are emitted once per server process. For example, browsing the same blocked package twice gives one event. After a restart they may repeat, so de-duplicate on `(type, ecosystem, name, version)` if you need exact counts.
- `package.*` events for refused versions are only emitted for versions someone actually requested (or the newest refused version of a package index), not for every historical version.

---

## 5. Lockfile gate (`depfw lockcheck`), for workstream 3

```
depfw lockcheck <path> [--index URL] [--registry URL] [--policy-url URL]
                       [--format text|json|sarif] [--fail-on low|medium|high|critical] [-o FILE]
```

- Recursively finds `requirements*.txt`, `package.json` (+ `package-lock.json`/`.npmrc`) and `go.mod` (+ `go.sum`). It skips `node_modules`, `.venv`, `vendor` and `.git`.
- **Exit code:** `0` = pass, `1` = at least one finding at or above `--fail-on` (default `high`).
- `--policy-url` also asks `/api/evaluate` about every locked package. If depfw is unreachable, each package becomes a `POLICY-UNAVAILABLE` finding (fails closed).
- JSON output: `{"files": [...], "packages": n, "findings": [{"rule","severity","file","line","message"}]}`
- SARIF 2.1.0 output is ready for `github/codeql-action/upload-sarif`.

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

Example workflow step:
```yaml
- name: depfw lockfile gate
  env: { PIP_INDEX_URL: "http://depfw:8080/pypi/simple/" }
  run: |
    pip install ./dependency-firewall
    depfw lockcheck . --index http://depfw:8080/pypi/simple/ --registry http://depfw:8080/npm/ \
      --policy-url http://depfw:8080 --format sarif -o depfw.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: depfw.sarif }
```

---

## 6. Deployment contract, for workstream 4

| Item | Value |
|---|---|
| Image | `docker compose build` → `depfw:0.1.0` (see `Dockerfile`, `docker-compose.yml`; runs as uid 10001, read-only root FS) |
| Start command | `depfw serve --host 0.0.0.0 --port 8080 --policy /app/policy/policy.yaml` (the image's default) |
| Health check | `GET /api/health` → 200 |
| Persistent volumes | `/app/data` (SQLite, events, artifact cache; keep it, it holds approvals) and `/app/internal-registry` (internal packages) |
| Config | `/app/policy/policy.yaml`, read-only mount. Relative paths in it resolve from `/app` (the policy file's parent's parent) |
| Secrets | `DEPFW_ADMIN_TOKEN` from a secret, never committed |
| Optional env | `DEPFW_WEBHOOK_URL` (control plane), `DEPFW_PUBLIC_URL` (if clients reach it through another hostname/TLS proxy) |
| Egress | depfw needs HTTPS to pypi.org, files.pythonhosted.org, registry.npmjs.org, proxy.golang.org, api.osv.dev. **Everything else in the lab should be denied direct access to these hosts**, otherwise builds can bypass the firewall |
| Python | 3.11+, dependencies in `pyproject.toml` |

Publishing an internal package means CI (after signing, workstream 4) copies the built file into
`internal-registry/<ecosystem>/...` (layout in README §5). No restart is needed.

---

## 7. Hooks for workstream 6 (attack simulations and R9)

- **Automated response (R9):** `POST /api/deny` for one package, `POST /api/killswitch` for everything public. Both take effect on the next request and emit an event. Use a distinct `X-Depfw-User` (e.g. `r9-bot`) so automated actions are distinguishable in the audit trail.
- **Fake public registry:** point `upstreams.pypi_simple / pypi_json / npm / go` in a lab copy of `policy.yaml` at your attacker registry. depfw treats it exactly like the real one.
- **Baseline vs hardened:** run the same attack with `mode: monitor` (baseline: served, events have `enforced: false`) and then with `mode: enforce`.
- **Expected detections:**

| Attack scenario | Expected depfw outcome | Event |
|---|---|---|
| Typosquat package install | quarantine (block if `typosquat.action: block`) | `alert.typosquat`, `package.quarantined` |
| Dependency confusion (public `vulnmart-*` with higher version) | public copy never served | `alert.dependency_confusion` |
| Malicious update adds postinstall / `.pth` / credential reads | quarantine on download | `capability.diff`, `package.quarantined` |
| Brand-new malicious release of a real package | hidden by cooldown | `package.quarantined` |
| Tampered artifact on the mirror | refused | `alert.integrity_mismatch` |
| `--extra-index-url` / unpinned lockfile pushed to repo | CI gate fails | lockcheck `PY-EXTRA-INDEX` etc. |
| Known malicious version (OSV `MAL-`) | block | `alert.known_malicious`, `package.blocked` |

---

## 8. Change process

- Breaking changes to anything marked *stable* get a contract version bump, a note in this file, and a message in the team group **before** merging.
- Want a new field, event or endpoint? Open an issue labelled `ws2-interface`.
