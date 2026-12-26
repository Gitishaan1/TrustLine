# WS2 attack surface: depfw (dependency firewall)

How the dependency firewall itself could be attacked or bypassed, what stops it today, what risk is left, and how workstream 6 can trigger each control in the lab. The full threat model (STRIDE table T1–T13) is in [DESIGN.md](DESIGN.md#2-threat-model-this-component).

All tests below run only inside the isolated lab, against depfw and VulnMart, with harmless packages.

---

## 1. Entry points

| # | Entry point | Who can reach it | Auth | Trust |
|---|---|---|---|---|
| E1 | PyPI proxy `:8101`, npm proxy `:8102`, Go proxy `:8103` | Everything on `trustline-lab`; host on `127.0.0.1` | none (read-only) | Requests are untrusted input |
| E2 | Admin API reads `:8100/api/...`, `/health`, `GET /admin/quarantine` | Same | none | Read-only, reveals policy decisions |
| E3 | Admin API writes (approve, reject, deny, kill switch) | Same | `DEPFW_ADMIN_TOKEN` | Highest privilege |
| E4 | Hooks `POST /admin/quarantine`, `/admin/release` (guide 5.8) | Same | `DEPFW_ADMIN_TOKEN` or shared `TRUSTLINE_API_TOKEN` | Can hold / release packages |
| E5 | Upstream responses from pypi.org, registry.npmjs.org, proxy.golang.org, api.osv.dev | The internet | TLS only | Hostile data |
| E6 | `internal-registry/` directory | CI (write), depfw (read-only mount) | file system | Trusted |
| E7 | `policy/policy.yaml`, WS1's `internal_packages.txt` and `ground_truth.json` | Git reviewers; read-only mounts | Git review | Trusted |
| E8 | Outgoing events to the control plane | depfw → control-plane:8000 | `TRUSTLINE_API_TOKEN` | Integrity matters to WS5 |
| E9 | `data/` volume (SQLite, events.jsonl, cache) | Docker host | host access | Trusted |

## 2. Attacks against the firewall and current defences

| # | Attack | Entry | Defence today | Residual risk |
|---|---|---|---|---|
| A1 | **Bypass:** install directly from pypi.org / npmjs / proxy.golang.org | – | CI lockfile gate (`PY-EXTRA-INDEX`, `PY-FOREIGN-INDEX`, `NPM-FOREIGN-REGISTRY`, ...). Network egress block by WS4 | Laptops and runners without the egress block can still reach registries directly. **Depends on WS4's egress rules** |
| A2 | **Bypass:** git/URL dependencies, `--find-links`, editable installs, Go `replace` to a local path | lockfile | Lockcheck rules `PY-DIRECT-URL`, `PY-FIND-LINKS`, `PY-EDITABLE`, `NPM-NON-REGISTRY`, `GO-REPLACE` | Only applies where lockcheck runs (CI) |
| A3 | **Bypass:** `GOPRIVATE` / `GONOPROXY` set by a developer | client | Documented "do not use"; Go traffic then skips depfw | Not detectable by depfw. Egress block is the control |
| A4 | Fool the cooldown with a fake publish time | E5 | Publish times come from registry metadata, not the client | A malicious registry mirror could lie. We trust the official registries' metadata |
| A5 | Wait out the cooldown, then publish a clean-looking version that fetches its payload at run time | E5 | R1 flags new network / exec / credential capabilities; trust score | Payloads that avoid R1's regex patterns are missed (see DESIGN D8) |
| A6 | Typosquat a name not in our popular lists | E5 | Lists in `depfw/data/popular_*.txt` + internal names | Squats of less popular packages |
| A7 | Internal name outside the configured prefixes and missing from WS1's list | E7 | Prefixes in `policy.yaml` + exact names from `internal_packages.txt` | Names WS1 forgets to list are not protected |
| A8 | **SSRF / open proxy:** make depfw fetch an arbitrary URL | E1 | Downloads only resolve through our own artifact index; client URLs are never fetched | – |
| A9 | Path traversal through a package or module name into `internal-registry/` | E1 | `InternalRegistry._safe()` rejects paths outside the root; purls with `.`/`..` segments rejected | – |
| A10 | Archive bomb or corrupt archive to crash the R1 scanner (DoS) | E5 | File-count and byte limits; corrupt archive → block | Large legitimate packages cost memory (200 MB cap) |
| A11 | Upstream outage to make depfw serve unchecked packages | E5 | Fail closed: 502 | Builds stop during outages (availability trade-off) |
| A12 | Tampered download (mirror or MITM) | E5 | sha256/sha512 checked on every download, cached files too | Go zips rely on `GOSUMDB` staying on |
| A13 | Steal or guess the admin token, approve a malicious package | E3 | Long random token, constant-time compare, writes disabled without a token, mandatory note, actor recorded, approvals final (409), events sent off-box | One shared token, no per-user accounts, no second approver. `X-Depfw-User` is self-declared |
| A14 | Approve something that is denylisted | E3 | Approvals never override BLOCK (DESIGN D3) | – |
| A15 | Misuse of the shared lab token on the 5.8 hooks | E4 | Hooks can only hold or release. Release is not an approval: all checks still apply | Any lab service with `TRUSTLINE_API_TOKEN` can quarantine packages (availability), or release a kill-switch hold early |
| A16 | Flood the admin API or proxies (DoS) | E1, E2 | Metadata cache (TTL 300 s); index decisions batched | No rate limiting. Lab-only exposure on `127.0.0.1` and `trustline-lab` |
| A17 | Hide an approval or deny by editing state | E9 | Events also go to the control plane and the append-only `events.jsonl` | Someone with Docker host access can edit SQLite |
| A18 | Forge depfw events to the control plane | E8 | Only holders of `TRUSTLINE_API_TOKEN` can post; `producer` is `ws2-depfw` | The control plane cannot tell which lab service sent an event (shared token) |
| A19 | Plaintext HTTP inside the lab: sniff or alter traffic | E1, E8 | Isolated Docker network; download hashes verified by depfw | Clients must trust depfw's responses; no TLS inside the lab |
| A20 | Poison the policy (e.g. add a malicious name to `allow`) | E7 | Policy is in git, PR review by WS3 (guide 5.1), mounted read-only | Depends on review discipline |
| A21 | Monitor mode left on in production | E7 | `/health` and every event show `mode` / `enforced: false` | Needs someone to watch the dashboard |

## 3. How to trigger each control (for workstream 6)

Run from a container on `trustline-lab`. Package names below are examples. Use harmless test packages from a fake registry (point `upstreams.*` in a lab copy of `policy.yaml` at it).

| Control | Trigger | Expected result | Event to look for |
|---|---|---|---|
| Typosquat | `pip install --index-url http://depfw:8101/simple/ reqeusts` | quarantined (403 / not listed) | `finding` "Possible typosquat package" + `package_decision` quarantine |
| Dependency confusion | publish `vulnmart-utils==99.0.0` on the fake public registry, then `pip install vulnmart-utils` | public copy never served | `finding` "Dependency confusion attempt", `ground_truth_id` from VulnMart |
| Cooldown | publish a new version on the fake registry, install it at once | older version installed instead | `package_decision` rule `cooldown` |
| Install script / capability diff (R1) | new version adds `postinstall` or a `.pth` file | quarantined on download | `finding` "Risky capabilities in package version" |
| Integrity | serve a tarball whose hash differs from the metadata | 403 | `finding` "Package file does not match its published hash" |
| Lockfile gate | `depfw lockcheck dependency-firewall/fixtures/lockfiles/nc03-py-extra-index --index http://depfw:8101/simple/` | exit code 1 | `PY-EXTRA-INDEX` (SARIF or `--format findings`) |
| Kill switch hook (R9) | `POST http://depfw:8100/admin/quarantine {"purl": "pkg:npm/<name>", "reason": "R9"}` | next request for it returns 403 | `package_decision` rule `admin-quarantine` |
| Fail closed | stop the fake upstream, request any package | 502 | – |
| Admin auth | any write without a token | 401 (403 if no token configured) | – |

Every one of these is also covered by an automated test in `dependency-firewall/tests/`.

## 4. What other workstreams must do for these defences to hold

- **WS4:** block direct egress to the public registries from everything except `depfw` (A1, A3). Keep the `depfw-data` volume.
- **WS3:** route every install through `http://depfw:8101` / `:8102` / `:8103`, and run `depfw lockcheck` with `--policy-url http://depfw:8100` in the pipeline (A1, A2).
- **WS1:** keep `source-security/internal_packages.txt` complete (A7), and protect `main` so `policy.yaml` changes are reviewed (A20).
- **WS5:** keep `TRUSTLINE_API_TOKEN` out of the browser and logs (A15, A18).
