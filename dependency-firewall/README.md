# depfw: Dependency Firewall

**Workstream 2 of TrustLine, the Group 05 Secure Software Supply Chain & DevSecOps Platform.**
Workstream documents (interface, attack surface, how it works, examples, evidence): [`/docs/ws2`](../docs/ws2/README.md).

depfw is a security proxy that sits between developers/CI and the public package
registries (PyPI, npm, the Go module proxy). Every package version passes through
a policy engine before it can be installed. Malicious, impersonating, brand-new or
suspiciously changed packages are hidden, held for human review, or blocked.

```
pip  ──► :8101 ┐
npm  ──► :8102 ├─ depfw (policy engine + proxy) ──► pypi.org / registry.npmjs.org / proxy.golang.org
go   ──► :8103 ┘        │
                         ├── internal registry (company-only packages)
                         ├── :8100 admin API: quarantine queue, approvals, kill-switch hooks
                         └── package_decision + finding events ──► control plane (WS5)
```

---

## 1. Why this exists

Installing a dependency runs someone else's code with your rights: on a laptop
it can read SSH keys and cloud credentials, and in CI it can steal deploy tokens or
poison the build. Real attacks this firewall is designed against:

| Attack | Real example | depfw control |
|---|---|---|
| Typosquatting | `crossenv` vs `cross-env` (npm, 2017) | Typosquat detection |
| Dependency confusion | `torchtriton` hit PyTorch nightly (2022) | Internal namespaces are served from the internal registry only |
| Maintainer account takeover | `ua-parser-js`, `coa`, `rc` (2021) | Cooldown, new-publisher signal, capability diff |
| Malicious update to a trusted package | `event-stream` 3.3.6 (2018) | Capability diff (R1), denylist |
| Abandoned package hijacked | `ctx` (PyPI, 2022) | Dormant-revival signal in trust score (R7) |
| Tampered download | mirror / MITM swap | Hash verification against registry metadata |
| Unpinned / unhashed builds | everywhere | Lockfile enforcement in CI |

---

## 2. Features

| Responsibility | Where | Summary |
|---|---|---|
| Proxy for PyPI, npm, Go | `depfw/proxy.py`, `depfw/upstream.py` | Speaks the native protocols (PEP 503/691, npm registry API, GOPROXY), so no client changes beyond the registry URL |
| Quarantine & approval | `depfw/firewall.py`, `depfw/api.py`, `depfw/db.py` | Suspicious versions wait in a queue; an approver releases or rejects them with a mandatory note, attributed in the audit log |
| Typosquat detection | `depfw/checks/typosquat.py` | Edit distance, look-alike characters (`0`→`o`, `rn`→`m`), suspicious affixes (`requests-python`) against popular + internal names |
| Dependency-confusion defence | `depfw/checks/confusion.py`, `depfw/internal.py` | Internal namespaces never resolve from the public registry; a public package using an internal name raises a critical alert |
| Cooldown | `depfw/checks/cooldown.py` | A version must be public for N days (default 7, Go 3) before it is served |
| Lockfile enforcement | `depfw/lockfile.py` | CI gate: exact pins + hashes, no `--extra-index-url`, npm `integrity` on every package, go.sum completeness; text/JSON/SARIF output |
| **R1** Package capability diffing | `depfw/capabilities.py` | Statically scans each downloaded archive for capabilities (network, exec, credential paths, install hooks, `.pth` start-up hooks, obfuscation, native binaries) and quarantines versions that **add** risky capabilities compared to the previous version |
| **R7** Dependency trust score | `depfw/trust.py` | Explainable 0–100 score from package age, release history, publisher changes, dormancy, install scripts, provenance, typosquat/diff results and OSV vulnerabilities, with every deduction listed |
| Platform contracts | `depfw/contract.py`, `depfw/purl.py`, `depfw/events.py`, `depfw/server.py` | Guide section 5: ports 8100–8103, purls, `package_decision` and `finding` events in the shared envelope sent to the control plane, `ground_truth_id` |
| Integration hooks | `depfw/api.py` | `/admin/quarantine` and `/admin/release` for the kill switch (guide 5.8), `/api/evaluate` for CI, instant deny + kill switch for incident response (R9) |

---

## 3. How a decision is made

Each request for `name@version` goes through these steps, and the **strictest** result wins:

```mermaid
flowchart TD
    A[Request name@version] --> B{Denylist or runtime deny?}
    B -- yes --> BLOCK[BLOCK]
    B -- no --> C{Internal namespace?}
    C -- yes --> D{In internal registry?}
    D -- no --> BLOCK
    D -- yes --> ALLOW[ALLOW<br/>+ alert if a public copy exists]
    C -- no --> E[Typosquat check]
    E --> F[Cooldown check]
    F --> G[Capability diff R1<br/>on download]
    G --> H[OSV: known malicious / vulnerable]
    H --> I[Trust score R7 vs thresholds]
    I --> J{Strictest verdict}
    J -- QUARANTINE --> K{Human decision?}
    K -- approved --> ALLOW
    K -- rejected --> BLOCK
    K -- none --> Q[QUARANTINE<br/>queued for review]
    J -- ALLOW --> L{Kill switch on?}
    L -- yes, not approved --> BLOCK
    L -- no --> ALLOW
```

After these steps, an admin hold (`POST /admin/quarantine`, used by the kill switch) turns any
non-blocked verdict into QUARANTINE, even if the version was approved before.

The three verdicts:
- **ALLOW**: the package is served.
- **QUARANTINE**: the package is hidden from indexes, downloads return `403`, and it is queued for review. Approvals can release it.
- **BLOCK**: the package is refused. Only a policy change can undo it; approvals never override a block.

Policy is enforced in two places:
1. **Index/metadata**: refused versions are removed, so `pip`/`npm`/`go` automatically pick the newest *allowed* version.
2. **Download**: the decision is checked again, the file hash is verified, and the R1 scan runs. This catches clients that request files directly.

---

## 4. Quick start

Requirements: Python 3.11+.

```bash
cd dependency-firewall
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -e ".[test]"

# admin token enables approve/deny/kill-switch endpoints
export DEPFW_ADMIN_TOKEN=$(python -c 'import secrets;print(secrets.token_urlsafe(32))')
# PowerShell: $env:DEPFW_ADMIN_TOKEN = python -c "import secrets;print(secrets.token_urlsafe(32))"
depfw serve                      # 8100 admin API, 8101 PyPI, 8102 npm, 8103 Go (guide 5.3)
depfw serve --single-port 8100   # or everything on one port (/api, /admin, /pypi, /npm, /go)
```

Health check: `curl http://127.0.0.1:8100/health` · API docs: `http://127.0.0.1:8100/docs`

### Or run it in Docker (the lab way)

```bash
make up-ws2       # creates .env from .env.example with a random token, the trustline-lab network, starts depfw
make status-ws2
make down-ws2
```

Without make: `cp .env.example .env`, fill in `DEPFW_ADMIN_TOKEN`, `docker network create trustline-lab`, `docker compose up -d --build`.

The image is hardened the same way we ask everyone else to harden their builds:
- the base image is pinned by digest;
- dependencies come from `requirements.lock` with `--require-hashes` and `--only-binary` (no dependency build scripts run);
- it runs as a non-root user with a read-only root filesystem, all capabilities dropped and `no-new-privileges`;
- it has a health check.

`depfw lockcheck requirements.lock` passes on our own lockfile.

### Point the clients at the firewall

| Client | Configuration |
|---|---|
| pip | `pip install --index-url http://depfw:8101/simple/ <pkg>` or in `pip.conf`: `[global] index-url = http://depfw:8101/simple/` |
| npm | `.npmrc`: `registry=http://depfw:8102/` and `ignore-scripts=true` |
| Go | `GOPROXY=http://depfw:8103` and `GONOSUMDB=github.com/vulnmart/*`. Keep `GOSUMDB` on for public modules. **Do not** use `GOPRIVATE`: it makes `go` bypass the proxy entirely |

Inside the lab the host is `depfw`; on your laptop use `127.0.0.1`. Ready-made files: [`docs/ws2/examples`](../docs/ws2/examples/).

### Day-to-day commands

```bash
export DEPFW_URL=http://127.0.0.1               # shared lab variable; the CLI adds port 8100
depfw quarantine --status pending                # what is waiting for review
depfw approve 3 --note "reviewed diff, CVE fix"  # release
depfw reject 4 --note "adds credential access"   # refuse permanently
depfw deny npm some-package --reason "IR-12"     # block now (incident response)
depfw killswitch on --reason "registry compromise suspected"
depfw score npm express                          # R7 score with reasons
depfw capdiff old.tgz new.tgz                    # R1 diff of two local archives
depfw lockcheck ./services --policy-url http://127.0.0.1:8100 --format sarif -o lockcheck.sarif
```

---

## 5. Configuration (`policy/policy.yaml`)

| Key | Default | Meaning |
|---|---|---|
| `mode` | `enforce` | `monitor` serves everything but records what *would* be refused (baseline run) |
| `internal.*_prefixes` / `npm_scopes` | `vulnmart-`, `@vulnmart/`, `github.com/vulnmart/` | Names that may only come from `internal-registry/` |
| `internal.names_file` | `../source-security/internal_packages.txt` | WS1's exact internal names (bare name or purl per line), added to the prefixes |
| `cooldown.days` | `7` | Minimum age of a version; `per_ecosystem` overrides (Go: 3) |
| `typosquat.action` | `quarantine` | `block` for high-confidence matches |
| `trust.quarantine_below` / `block_below` | `50` / `20` | R7 thresholds |
| `capability_diff.quarantine_on` | install_hook, startup_hook, credential_access, obfuscation, native_binary | Added capabilities that trigger quarantine |
| `osv.enabled` | `true` | Query OSV.dev; `MAL-` advisories block |
| `deny` | known-bad versions | Hard blocks; approvals cannot override |
| `allow` | pip, setuptools, wheel | `versions: ["*"]` trusts the name (cooldown + R1 still apply); exact versions are fully pre-approved |

Environment variables (all listed in [`.env.example`](.env.example)): `DEPFW_ADMIN_TOKEN`, the shared
`TRUSTLINE_API_URL` / `TRUSTLINE_API_TOKEN` (events to the control plane) and `DEPFW_URL`,
`DEPFW_INTERNAL_PACKAGES`, `DEPFW_GROUND_TRUTH`, `DEPFW_POLICY`, and `DEPFW_USER` (CLI).

**Internal registry layout** (publishing = copying the built file here):
```
internal-registry/pypi/<name>/<name>-<ver>-py3-none-any.whl
internal-registry/npm/@vulnmart/<name>/<name>-<ver>.tgz
internal-registry/go/github.com/vulnmart/<module>/@v/<ver>.info|.mod|.zip
```

---

## 6. R1: package capability diffing

**Idea.** A library's behaviour rarely changes between patch releases. If 1.4.2 never touched
the network and 1.4.3 suddenly reads `~/.npmrc` and adds a `postinstall` script, the *change* is
the signal. This is what the event-stream and ua-parser-js compromises looked like.

**How.**
1. On download, the archive (wheel, sdist, npm tgz, Go zip) is opened **in memory**. Nothing is
   extracted to disk or executed. File-count and size limits stop archive bombs.
2. Source files are scanned with per-language rules for: `network`, `process_exec`,
   `filesystem_write`, `env_access`, `dynamic_code`, `credential_access`, `obfuscation`,
   `install_hook` (npm pre/postinstall, `binding.gyp`, a `setup.py` doing network/exec),
   `startup_hook` (`.pth` files with `import` lines run on *every* Python start), and `native_binary`.
3. The previous version is scanned too (or taken from the store), and the **added** capabilities
   are compared against `capability_diff.quarantine_on`.
4. A brand-new package with no previous version is judged on its own: install hooks,
   startup hooks, credential access or obfuscation send it to review.

Every report is stored and available at `GET /api/capabilities/{eco}/{name}/{version}`, and each diff is kept in the local event log as a `capability_diff` event. Evaluation method and harness: [`/research/r1-capability-diff`](../research/r1-capability-diff/).

## 7. R7: dependency trust score

The score starts at 100 and loses points per signal. It is a plain sum so every number can be explained:

| Signal | Points | Why |
|---|---|---|
| new-package (< 30 days) / young-package (< 90 days) | −25 / −10 | Most malicious packages are new throwaways |
| few-releases (≤ 2) | −10 | No track record |
| single-maintainer | −5 | One account to compromise |
| new-publisher | −20 | Version uploaded by an account that never published before (takeover) |
| dormant-revival (> 2 years gap) | −15 | Abandoned-package hijack pattern |
| no-repository (npm) | −10 | Cannot audit the source |
| install-scripts / sdist-only | −15 / −5 | Code runs at install time |
| provenance | +10 | Has build attestations (npm provenance / PEP 740) |
| typosquat | −40 | From the typosquat check |
| capability-diff (high) | −30 | From R1 |
| known-vulnerabilities | −10 each (max −30) | From OSV.dev |

Grades: A ≥ 80, B ≥ 60, C ≥ 40, D < 40. Thresholds: below 50 is quarantined, below 20 is blocked.
Evaluation method and harness: [`/research/r7-trust-score`](../research/r7-trust-score/).

---

## 8. Using it in CI (for workstream 3)

```yaml
- name: Dependency lockfile gate
  run: |
    pip install ./dependency-firewall
    depfw lockcheck . \
      --index http://depfw:8101/simple/ \
      --registry http://depfw:8102/ \
      --policy-url http://depfw:8100 \
      --format sarif -o depfw.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: depfw.sarif }
```

The exit code is 1 when any finding is `high` or above (change it with `--fail-on`). If the firewall can't be reached, the policy check **fails closed**. `--format findings` prints the results in the platform's common finding format instead of SARIF.

---

## 9. API and events (for workstreams 3, 5 and 6)

Full contract: [`docs/ws2/INTERFACE.md`](../docs/ws2/INTERFACE.md). Admin API on port 8100:

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /health` | – | Mode, kill-switch state, pending count, admin holds |
| `POST /admin/quarantine` `{"purl","reason"}` · `POST /admin/release` `{"purl"}` | admin or shared lab token | Kill-switch hooks (guide 5.8) |
| `GET /admin/quarantine` | – | Packages currently held |
| `GET /api/evaluate?ecosystem=&name=&version=` | – | Decision without downloading (CI) |
| `GET /api/score/{eco}/{name}?version=` | – | R7 score + breakdown |
| `GET /api/quarantine?status=` | – | Review queue |
| `POST /api/quarantine/{id}/approve` · `/reject` `{"note": "..."}` | admin | Human decision |
| `POST /api/approve` `{ecosystem,name,version,note}` | admin | Pre-approve (e.g. urgent fix in cooldown) |
| `GET/POST /api/deny`, `DELETE /api/deny/{id}` | admin (write) | Runtime blocks (R9) |
| `POST /api/killswitch` `{"enabled": true, "reason": "..."}` | admin | Freeze public intake (R9) |
| `GET /api/capabilities/{eco}/{name}/{version}`, `POST /api/capdiff` | – | R1 reports |
| `GET /api/events?since=<id>`, `GET /api/events/{event_id}` | – | Local event log |
| `GET /api/stats` | – | Dashboard counters |

Admin requests carry `Authorization: Bearer $DEPFW_ADMIN_TOKEN` and `X-Depfw-User: <name>`. Without a
token set, admin endpoints are **disabled** (secure default).

**Events** use the platform envelope (guide 5.6) and go to `$TRUSTLINE_API_URL/api/v1/events` when
`TRUSTLINE_API_TOKEN` is set. They are also kept in SQLite and `data/events.jsonl`:
- `package_decision`: every recorded allow / quarantine / block and every human or automated action, with `rule` and `reason`;
- `finding`: suspicious results in the common finding format (guide 5.5): typosquat, dependency confusion, known malicious, integrity, risky capabilities, unsafe archive.

Real samples: [`docs/ws2/examples`](../docs/ws2/examples/).

---

## 10. Testing and validation

```bash
pytest -q          # 128 tests, fully offline (fake PyPI/npm/Go/OSV in tests/conftest.py)
make test-ws2      # same, and saves JUnit results in docs/ws2/evidence/
```

| Suite | What it proves |
|---|---|
| `test_policy_engine.py` (21) | Every policy rule: cooldown, approvals/rejections, deny/allow semantics, typosquat, dependency confusion, trust thresholds, OSV `MAL-`, monitor mode, kill switch |
| `test_checks.py` (20) | Typosquat techniques and false-positive cases, version ordering, trust signals, WS1's internal package list |
| `test_capabilities.py` (11) | R1 detection of each capability, source-map false positive, archive-bomb and corrupt-archive handling, diffing |
| `test_proxy.py` (22) | Real protocol behaviour: index filtering, URL rewriting, hash/integrity tampering, SSRF-safe downloads, R1 quarantine on download, scoped npm, Go case-encoding, fail-closed on outage, admin auth |
| `test_lockfile.py` (23) | 13 intentionally non-compliant fixtures (`fixtures/lockfiles/nc*`) each caught by the right rule; compliant fixtures pass; SARIF; common-finding output; fail-closed |
| `test_contract.py` (16) | Guide 5.4–5.6: purls, every event against the envelope and finding field lists, delivery to the control plane with the shared token, ground-truth IDs |
| `test_admin_hooks.py` (9) | Guide 5.8: quarantine/release by purl, hold beats approval, shared-token auth, input validation, `/health` |
| `test_ports.py` (6) | Guide 5.3: each port serves only its own routes, links point back to the right port, all ports share one state |

**Test quality check.** After breaking the cooldown check and the R1 diff on purpose (at 94 tests),
14 tests failed. With the code restored, all passed on repeated runs.

**Live validation (18 Dec 2026, real registries, single-port layout at the time):**
- `pip install requests==2.32.3` through depfw succeeded. `urllib3 2.8.1` (< 7 days old) was quarantined and pip installed 2.8.0 instead. Every package was diffed against its previous version with no new capabilities.
- `npm install express@4 left-pad` installed 69 packages, all resolved through depfw.
- `event-stream@3.3.6` was refused; `expres` was quarantined as a typosquat of `express` (trust score 55).
- With the kill switch on, public packages returned `403`. Approving the queued urllib3 entry made 2.8.1 appear in the index.

---

## 11. Security design decisions

- **Fail closed.** If an upstream registry or the firewall is unreachable, nothing is served and CI fails. An attacker can't get past the checks by causing an outage.
- **No open proxy / SSRF.** Download URLs only resolve through the firewall's own artifact index, built from metadata it fetched itself. Clients can't make it fetch arbitrary URLs.
- **Integrity.** PyPI sha256 and npm sha512 are verified on every download, including cached files. Mismatches are blocked and reported as a `finding`. Go relies on the official checksum database (`GOSUMDB`).
- **Never executes package code.** Archives are read in memory with size limits.
- **Least privilege for humans.** Read endpoints are open; state changes need a token, a named user and a written reason. Every change becomes an event.
- **Policy as code.** `policy.yaml` is reviewed in pull requests; runtime denies exist only for incidents.
- **Baseline vs hardened.** `mode: monitor` produces the same events without blocking, so the same attack run can be measured with and without enforcement.

## 12. Limitations and future work

| Limitation | Impact | Possible improvement |
|---|---|---|
| R1 uses regex pattern matching, not program analysis | Determined attackers can evade it (string building, dynamic imports); some false positives | AST-based analysis, sandboxed dynamic analysis of install scripts |
| Capability reports are per version, and baseline choice is "previous version" | A malicious platform-specific wheel is diffed against a union of baseline files | Pair wheels by platform tag strictly |
| Typosquat reference list is a static, hand-made top-~150 list per ecosystem | Misses squats of less popular packages | Generate from download statistics periodically |
| HTTP only | Clients other than localhost need `--trusted-host` for pip | Put TLS (Caddy/nginx with an internal CA) in front |
| Single instance with SQLite | Not highly available | PostgreSQL + multiple replicas |
| Go `.zip` has no hash in the proxy protocol | Integrity relies on `GOSUMDB` being on | Verify `h1:` hashes against sum.golang.org inside depfw |
| Cooldown delays urgent security fixes | Up to 7 days without approval | Pre-approve workflow already exists; could auto-release versions that fix a known CVE |
| Trust-score weights are expert judgement | Not statistically calibrated | Tune with labelled malicious/benign datasets (e.g. OpenSSF malicious-packages) |
| Large packages with thousands of versions | First index request is slower (all versions evaluated) | Cache decisions per version |

---

## 13. Project layout

```
dependency-firewall/
├── depfw/
│   ├── server.py          app factories: one app per port (8100-8103) + PortRouter, or single-port
│   ├── proxy.py           PyPI / npm / Go protocol endpoints (one router each)
│   ├── api.py             admin API, /health, /admin hooks (guide 5.8)
│   ├── contract.py        shared formats: event envelope (5.6), finding (5.5)
│   ├── purl.py            package URLs (5.4)
│   ├── groundtruth.py     ground_truth_id lookup
│   ├── firewall.py        policy engine (decision order, approvals, kill switch, R1 at download)
│   ├── checks/            typosquat.py, confusion.py, cooldown.py
│   ├── capabilities.py    R1 scanner + diff
│   ├── trust.py           R7 score
│   ├── upstream.py        registry clients + metadata normalisation
│   ├── internal.py        internal registry
│   ├── lockfile.py        CI lockfile gate (text/JSON/SARIF)
│   ├── events.py          event store / JSONL / delivery to the control plane
│   ├── db.py              SQLite state
│   ├── config.py          policy loading
│   ├── cli.py             `depfw` command
│   └── data/popular_*.txt typosquat reference lists
├── policy/policy.yaml
├── requirements.lock      hash-pinned dependencies (pip-compile --generate-hashes)
├── Dockerfile, docker-compose.yml, .dockerignore
├── Makefile               up-ws2 / down-ws2 / status-ws2 / logs-ws2 / test-ws2
├── .env.example           every environment variable, no secrets
├── fixtures/lockfiles/    compliant + 13 non-compliant lockfile fixtures
└── tests/                 128 offline tests with a fake registry

docs/ws2/                  README, INTERFACE, ATTACK_SURFACE, HOW_IT_WORKS, DESIGN, examples/, evidence/
research/r1-capability-diff, research/r7-trust-score   evaluation method + harness
```

## 14. Contribution

| Member | Workstream | Contribution |
|---|---|---|
| Arpit Yadav ([@arpityadav3480-commits](https://github.com/arpityadav3480-commits)) | 2 – Dependency firewall & package security | Proxy, policy engine, quarantine/approval, typosquat, dependency confusion, cooldown, lockfile gate, R1, R7, tests |

Third-party libraries: FastAPI, Uvicorn, HTTPX, PyYAML, packaging, pytest, httpx2 (tests only) (all MIT/BSD/Apache-2.0).
