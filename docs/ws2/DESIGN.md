# depfw Design Notes and Threat Model

**Workstream 2: Dependency Firewall & Package Security**
Audience: evaluators and whoever maintains this after handover. It explains *why* the code is shaped this way, and what we chose not to do.

---

## 1. Goals and non-goals

**Goals**
1. No package reaches a developer machine or CI runner without passing a policy decision.
2. Stop the common supply-chain attacks automatically: typosquats, dependency confusion, hijacked or new malicious releases, tampered downloads.
3. Every refusal is explainable to the developer who hit it and to the reviewer who must decide.
4. Humans stay in control: anything uncertain is *held* for review rather than silently allowed or permanently blocked.
5. Integrate with the rest of the platform through the shared contracts (guide section 5), documented in [INTERFACE.md](INTERFACE.md).

**Non-goals**
- Finding vulnerabilities in *our own* code. That's SAST/SCA in workstream 3. We only use OSV as one trust signal.
- Full malware analysis or sandboxing of packages. R1 is a static heuristic that narrows what a human must review.
- Hosting a full private registry product (upload API, user accounts). The internal registry is a directory that CI writes to.

---

## 2. Threat model (this component)

### 2.1 Assets
| Asset | Why it matters |
|---|---|
| Developer and CI machines that install packages | Install-time code runs with their credentials (SSH keys, cloud tokens, deploy keys) |
| Build outputs (VulnMart images) | A poisoned dependency ends up signed and deployed |
| Internal package names (`vulnmart-*`) | Their names are the hook for dependency confusion |
| depfw itself: policy, approvals, admin token | Whoever controls the firewall controls what everyone installs |

### 2.2 Trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted: the Internet"]
      PyPI[(pypi.org)]
      NPM[(registry.npmjs.org)]
      GOP[(proxy.golang.org)]
      ATT[Attacker-published packages]
    end
    subgraph Lab["Trusted lab network"]
      DEV[Developers / CI runners]
      FW[depfw]
      INT[(internal-registry)]
      CP[Control plane]
      ADM[Approvers]
    end
    ATT --> PyPI & NPM & GOP
    PyPI & NPM & GOP -- "B1: package metadata + archives" --> FW
    FW -- "B2: filtered index + verified files" --> DEV
    INT -- "B3: internal packages" --> FW
    ADM -- "B4: admin token" --> FW
    FW -- events --> CP
```

- **B1:** everything from the public registries is treated as hostile data, including metadata. We parse it, but never execute it.
- **B2:** developers get only allowed versions. Hashes are verified before serving.
- **B3:** the internal registry is trusted. Write access belongs to CI only (enforced by workstream 4).
- **B4:** state changes require a token. Every one is attributed and logged.

### 2.3 Threats and mitigations

| # | Threat (STRIDE) | Mitigation in depfw | Residual risk |
|---|---|---|---|
| T1 | Typosquat installed by a typo (Spoofing) | Edit distance, look-alike characters and affix checks → quarantine | Squats of names not in the reference lists |
| T2 | Dependency confusion (Spoofing) | Internal namespaces resolve only from the internal registry; public shadow → critical alert | Internal packages *outside* the configured prefixes are not protected; naming convention matters |
| T3 | Hijacked maintainer publishes a malicious release (Tampering) | Cooldown; new-publisher and dormant-revival trust signals; R1 capability diff | Patient attackers who wait out the cooldown and hide code from regex rules |
| T4 | Malicious brand-new package | Trust score (new package, few releases, no repo, install scripts); R1 first-seen check | A clean-looking package whose payload is fetched later at runtime |
| T5 | Download swapped in transit or on a mirror (Tampering) | sha256/sha512 verification against metadata on every download, cached files included | Go zips rely on `GOSUMDB` |
| T6 | Bypassing the firewall (`--extra-index-url`, git deps, direct registry access) | Lockfile gate in CI; egress block (workstream 4) | Developer laptops without egress control |
| T7 | depfw used as an open proxy / SSRF | Downloads only resolve through our own artifact index; client-supplied URLs are never fetched | – |
| T8 | Archive bomb or malformed archive crashes the scanner (DoS) | File-count and byte limits, corrupt archives → block | Large legitimate packages cost memory (200 MB cap) |
| T9 | Upstream outage used to skip checks | Fail closed: 502 instead of serving unchecked data | Availability depends on upstream |
| T10 | Unauthorised approval or kill-switch use (Elevation) | Bearer token (constant-time compare), endpoints disabled if no token, mandatory note, actor recorded, event emitted | One shared token; no per-user accounts or 4-eyes approval |
| T13 | Misuse of the guide 5.8 hooks with the shared lab token | Hooks only *hold* or *release* packages; release is not an approval, so every check still applies afterwards; actor recorded, event emitted | Any lab service holding `TRUSTLINE_API_TOKEN` can quarantine packages (availability, not integrity) |
| T11 | Hiding malicious approvals (Repudiation) | Approvals are immutable once decided (409); events in SQLite + append-only JSONL | Someone with host access can edit the SQLite file |
| T12 | Path traversal through package/module names into the internal registry | `InternalRegistry._safe()` resolves paths and rejects anything outside the root | – |

---

## 3. Architecture

| Module | Responsibility |
|---|---|
| `server.py` | App factories: one app per contract port (8100 admin, 8101 PyPI, 8102 npm, 8103 Go) and `PortRouter`, or a single-port app for development |
| `proxy.py` | Protocol adapters for PyPI/npm/Go (one router each); index filtering, URL rewriting, download path |
| `firewall.py` | **The policy engine.** One function, `evaluate()`, decides; `inspect_artifact()` adds R1 at download time |
| `checks/` | Independent checks; each returns a list of `Finding`s |
| `capabilities.py` | R1 scanner and diff |
| `trust.py` | R7 score |
| `upstream.py` / `internal.py` | Turn registry-specific metadata into one common `PackageMeta` model |
| `db.py` | SQLite: artifact index, quarantine queue, runtime denies, capability reports, events, settings |
| `contract.py` / `purl.py` | The shared formats: event envelope (5.6), finding (5.5), purl (5.4) |
| `events.py` | Event store, JSONL file, delivery to the control plane |
| `groundtruth.py` | `ground_truth_id` lookup in VulnMart's ground_truth.json |
| `api.py` / `cli.py` | Management interface |
| `lockfile.py` | CI gate (works without the server unless `--policy-url` is used) |

### What happens on `pip install tinylib`

```mermaid
sequenceDiagram
    participant pip
    participant P as proxy.py
    participant F as firewall.py
    participant U as upstream
    pip->>P: GET :8101/simple/tinylib/
    P->>U: PEP 691 JSON index
    U-->>P: files, hashes, upload times
    P->>F: visible_versions(meta)
    F-->>P: allowed versions (+ newest refused one queued)
    P-->>pip: HTML index, only allowed files, URLs rewritten to depfw
    pip->>P: GET :8101/files/<sha256>/tinylib-1.1.0-py3-none-any.whl
    P->>F: evaluate() (cheap re-check)
    P->>U: download file
    P->>P: verify sha256
    P->>F: inspect_artifact(): R1 scan + diff vs 1.0.0, OSV, trust score
    F-->>P: decision
    P-->>pip: 200 file or 403 with reasons
```

---

## 4. Key design decisions

Each entry: what we chose, the alternatives, why, and what it costs us.

**D1: Proxy in front of registries, not a scanner after install.**
Alternative: scan lockfiles/SBOMs in CI only (Snyk-style). That finds problems *after* install code has already run on the runner. A proxy stops the package before it reaches the machine, and it also protects developer laptops. Cost: one more service that must stay up, which is why the lockfile gate also exists, for defence in depth.

**D2: Filter versions out of indexes rather than returning errors.**
If 2.0.0 is in cooldown we remove it, so `pip install x` gets 1.9.0 and the build still works. Erroring would break every build each time a popular package releases. Cost: developers may not notice they got an older version. That's why the newest refused version always lands in the queue and emits an event.

**D3: Three verdicts, and approvals can't override BLOCK.**
QUARANTINE means "uncertain, a human decides". BLOCK means "known bad". If one approver could release a denylisted package, a single phished account could undo the policy. Changing a BLOCK requires a reviewed change to `policy.yaml`.

**D4: Strictest verdict wins.**
Checks are independent and don't vote. One BLOCK from any check is final. This keeps the logic easy to reason about and test: each check has its own tests, and the combination is one `max()`.

**D5: Allowlisting a *name* does not skip cooldown or R1.**
Trusted packages are exactly what attackers hijack (event-stream, ua-parser-js). `versions: ["*"]` only suppresses name-based checks (typosquat, trust thresholds). Only an exact version in `allow`, or a human approval, skips cooldown.

**D6: Internal namespaces by prefix, served from the internal registry only.**
Alternative: compare versions and pick the internal one if it's higher. That's what fails in real dependency-confusion attacks. With prefixes, there is no case where the public registry is consulted for content. It is only checked to *alert* that someone registered our name.

**D7: R1 diffs capabilities rather than judging packages in isolation.**
Absolute rules ("network access = bad") would flag `requests`. The *change* between versions is a far stronger signal with far fewer false positives. A package with no previous version falls back to a narrow absolute rule: install hooks, startup hooks, credential paths or obfuscation → review.

**D8: R1 uses regex over source text, not ASTs or sandboxes.**
We had to cover Python, JavaScript and Go in the time available, and regex rules are easy to read and extend in a viva. We accept that obfuscated code can evade them. The obfuscation rule itself, and the trust score, are the backstops. Sandboxed execution is listed as future work.

**D9: Trust score is an additive, explainable sum.**
A machine-learned model would need labelled training data we don't have, and a reviewer couldn't see *why* a package scored 34. Each deduction is listed with a reason. The weights are judgement calls, documented in `trust.py` against the incidents that motivated them.

**D10: Fail closed on registry errors, fail open on OSV errors.**
The registry is the source of what we serve. If we can't read it we can't check it, so we refuse (502). OSV is enrichment: an OSV outage must not stop all builds, and known-malicious versions are also caught by cooldown/R1/denylist.

**D11: Download URLs go through our own artifact index.**
`/files/<sha256>/<file>` (PyPI port) is only valid if we wrote that row when serving an index. A client can't make depfw fetch an arbitrary URL (no SSRF), and the expected hash comes from metadata we fetched, not from the client.

**D12: Only the newest refused version is queued.**
A typosquat with 50 versions would otherwise flood the queue with 50 entries. The queue should show what developers actually asked for. Explicit downloads of any version always queue that version.

**D13: SQLite and a single process.**
Lab scale, zero setup, and the database file doubles as evidence. Writes go through one lock. Index pages write artifact rows in one batched transaction (one disk sync per page, not per file). With batching, the 243-file `requests` index is served in about 0.11 s once upstream metadata is cached (it was about 2.5 s with a sync per row). Cost: no high availability. A move to Postgres would touch only `db.py`.

**D14: Monitor mode.**
The rubric asks for baseline vs hardened results. Monitor mode runs every check and records the same events with `enforced: false`, but serves everything, so the same attack run can be measured both ways without code changes.

**D15: One process, four ports.**
The guide fixes ports 8100–8103. Running four separate services would mean four databases or a shared one with locking across processes. Instead one uvicorn server listens on all four sockets, and `PortRouter` sends each request to the small app for the port it arrived on. All four share one `Firewall` object, so a quarantine made on 8100 applies on the proxy ports at the next request. Cost: the routing depends on the container port, so a reverse proxy in front must keep the ports.

**D16: Every event is built in `contract.py`.**
The control plane rejects events that don't match the guide's schemas. Building the envelope and the finding in one module means one place to read in a review and one place to change if the contract changes. The raw evidence a reviewer needs stays in our own log under `_local` and is never sent, so the control plane gets exactly the agreed fields.

---

## 5. Data model (SQLite, `data/depfw.sqlite3`)

| Table | Key | Purpose |
|---|---|---|
| `artifacts` | (ecosystem, name, filename) | Maps proxy download URLs to the upstream URL + expected hash |
| `quarantine` | id; unique (ecosystem, name, version) | Review queue; `status` pending → approved/rejected, never back |
| `runtime_deny` | id | Incident-response blocks |
| `capabilities` | (ecosystem, name, version, filename) | R1 reports, reused as the baseline for the next version |
| `holds` | id | Admin quarantines from `POST /admin/quarantine`; `released_at` set on release |
| `events` | id | Event log in the 5.6 envelope (also in `events.jsonl`) |
| `settings` | key | Kill-switch state |

---

## 6. Testing strategy

- **Offline and deterministic:** `tests/conftest.py` implements a fake PyPI, npm, Go proxy and OSV as an `httpx.MockTransport`. Each test builds exactly the registry state it needs, for example "version published 1 day ago" or "1.1.1 adds a postinstall". Archive bytes are built with fixed timestamps, so hashes are stable.
- **Three levels:** unit tests (`test_checks.py`, `test_capabilities.py`), engine tests (`test_policy_engine.py`), and protocol tests through the real HTTP app (`test_proxy.py`).
- **Evidence fixtures:** `fixtures/lockfiles/` has 13 intentionally non-compliant projects plus 3 compliant ones. A test asserts every fixture is covered.
- **Do the tests catch bugs?** We disabled the cooldown check and the R1 diff on purpose (at 94 tests): 14 tests failed. With the code restored, they all passed across repeated runs.
- **Contract tests:** `test_contract.py`, `test_admin_hooks.py` and `test_ports.py` check every event against the 5.5/5.6 field lists, the 5.8 hooks, and the port layout.
- **Live run:** real pip and npm installs through depfw (results in the component README §10).

---

## 7. Viva preparation

### 7.1 Walk the code in this order
1. `models.py`: Verdict, Finding, Decision (5 min to explain the whole vocabulary).
2. `firewall.py` → `evaluate()`: the numbered steps 1–9 are the policy.
3. One check, e.g. `checks/cooldown.py` (smallest) and `checks/typosquat.py`.
4. `proxy.py` → `pypi_index()` and `serve_artifact()`: where decisions are enforced.
5. `capabilities.py` (R1) and `trust.py` (R7).

### 7.2 Likely live modifications and where to make them

| Request | Change | Test to add |
|---|---|---|
| "Make cooldown 14 days" / "3 days for npm" | `policy/policy.yaml` → `cooldown.days` / `per_ecosystem.npm` (no code) | `test_cooldown_is_configurable_per_ecosystem` pattern |
| "Detect crypto-miners" | `capabilities.py` → add `"crypto_mining": [(CODE, re.compile(r"stratum\+tcp\|xmrig\|coinhive", re.I))]` to `RULES`, then add `crypto_mining` to `capability_diff.quarantine_on` | Copy `test_credential_and_network_access_detected` |
| "Penalise pre-release versions" | `trust.py` → `score()`: `if is_prerelease(meta.ecosystem, version): _deduct(b, "prerelease", -10, "...")` | Copy `test_trust_provenance_bonus_and_grade` |
| "Block typosquats instead of quarantining" | `policy.yaml` → `typosquat.action: block` | `test_typosquat_action_block` |
| "Protect another internal package" | add it to WS1's `internal_packages.txt`, or `policy.yaml` → `internal.pypi_prefixes` | `test_internal_name_missing_from_internal_registry_is_blocked` |
| "Add a typosquat target" | append the name to `depfw/data/popular_<eco>.txt` | `test_pypi_typosquats` parameter |
| "Fail CI on `--pre`" | `lockfile.py` → `check_requirements()`: add `if line.startswith("--pre"): res.add("PY-PRE", "medium", ...)` | add a fixture `nc14-...` + `EXPECTED` entry |
| "Block a package right now" | no code: `depfw deny npm <name> --reason ...` | `test_runtime_deny_and_killswitch_via_api` |

### 7.3 Questions you should be able to answer

- **Why not just use `npm audit` / `pip-audit`?** They report *known* vulnerabilities after resolution. Malicious packages usually have no CVE when first published, and install scripts have already run by then. depfw acts before install and on behaviour, not only on known CVEs.
- **What stops a developer bypassing depfw?** The CI lockfile gate (no extra indexes, resolved URLs must be depfw, hashes required) plus the network egress block. Laptops without egress control are a residual risk.
- **How does dependency confusion actually fail here?** `vulnmart-utils` matches an internal prefix, so depfw reads only `internal-registry/pypi/vulnmart-utils/`. The public `99.0.0` is never listed. The public copy's existence raises a `finding` event (Dependency confusion attempt).
- **What's a `.pth` file and why is it a "startup hook"?** Python runs lines starting with `import` in any `.pth` file in site-packages at *every* interpreter start, so it's persistence without being imported. It's been used in real PyPI malware.
- **Why can't approvals override blocks?** See D3: one compromised approver must not be able to undo the policy.
- **What if PyPI is down?** It fails closed with a 502 and builds fail (D10). That's a deliberate availability-for-security trade.
- **How is an approval audited?** A note is mandatory. The approver comes from `X-Depfw-User`, the token is checked in constant time, decisions are final (409 on re-decision), and a `package_decision` event (rule `manual-approval`) goes to SQLite, JSONL and the control plane.
- **False positives?** The typosquat check ignores exact popular names and requires length ≥ 4 for distance-1 matches. R1 ignores inline source maps and compares against the previous version. Anything uncertain is quarantined, not blocked, so a false positive costs one approval.
- **Biggest weakness?** R1 can be evaded by obfuscation that avoids the patterns, and the typosquat list is static. Both are listed in the component README §12 with improvements.
