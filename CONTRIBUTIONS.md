# Contributions

Individual contribution record for TrustLine (Group 05). Guide section 8: every member adds
their own entries at least weekly, with links to their commits and pull requests.
Workstream 1 compiles this file into the final contribution report.

Add your own section below; do not edit anyone else's.

---

## WS2 — Dependency Firewall & Package Security

**Member:** Arpit Yadav · GitHub: [`arpityadav3480-commits`](https://github.com/arpityadav3480-commits)
**Owns:** `/dependency-firewall`, `/research/r1-capability-diff`, `/research/r7-trust-score`, `/docs/ws2`

### Week of 14–20 Dec 2026

| Date | What I built | Commit / PR |
|---|---|---|
| 18 Dec | Core models, policy config, SQLite state store and event bus | [`31ec652`](https://github.com/Gitishaan1/TrustLine/commit/31ec652) |
| 18 Dec | Typosquat, dependency-confusion and cooldown checks; R1 capability diffing; R7 trust score | [`21f89b9`](https://github.com/Gitishaan1/TrustLine/commit/21f89b9) |
| 18 Dec | Policy engine; PyPI / npm / Go proxy; internal registry; management API; lockfile gate; CLI | [`00bdba3`](https://github.com/Gitishaan1/TrustLine/commit/00bdba3) |
| 18 Dec | Offline test suite and 13 non-compliant lockfile fixtures | [`88a6f25`](https://github.com/Gitishaan1/TrustLine/commit/88a6f25) |
| 18 Dec | Hardened Docker image, compose file, README, design and interface docs | [`748f8e0`](https://github.com/Gitishaan1/TrustLine/commit/748f8e0) |
| 19 Dec | **PR #2** merged: Workstream 2 dependency firewall (depfw) | [#2](https://github.com/Gitishaan1/TrustLine/pull/2) |
| 19 Dec | Test extras: add httpx2 for Starlette's TestClient | [`bb4fff1`](https://github.com/Gitishaan1/TrustLine/commit/bb4fff1) |
| 19 Dec | Events and findings in the shared contract format (guide 5.5, 5.6) | [`dd105af`](https://github.com/Gitishaan1/TrustLine/commit/dd105af) |
| 19 Dec | Admin `/admin/quarantine`, `/admin/release` hooks and `/health` (guide 5.8) | [`8eb00d2`](https://github.com/Gitishaan1/TrustLine/commit/8eb00d2) |
| 19 Dec | Admin API and proxies on contract ports 8100–8103 (guide 5.3) | [`45c0fbe`](https://github.com/Gitishaan1/TrustLine/commit/45c0fbe) |
| 19 Dec | Read internal package names from WS1's `internal_packages.txt` | [`5030980`](https://github.com/Gitishaan1/TrustLine/commit/5030980) |
| 19 Dec | LF line endings for Makefile, Dockerfile, shell and YAML files | [`136b260`](https://github.com/Gitishaan1/TrustLine/commit/136b260) |
| 19 Dec | `lockcheck --format findings` emits the common finding format | [`a4c6fa3`](https://github.com/Gitishaan1/TrustLine/commit/a4c6fa3) |
| 19 Dec | `docs/ws2`: README, INTERFACE, ATTACK_SURFACE, HOW_IT_WORKS and example files | [`efdf3e3`](https://github.com/Gitishaan1/TrustLine/commit/efdf3e3) |
| 19 Dec | Research folders for R1 and R7 with evaluation harnesses | [`25197b5`](https://github.com/Gitishaan1/TrustLine/commit/25197b5) |
| 19 Dec | Saved test results and a real-socket port check as evidence | [`bd6dddd`](https://github.com/Gitishaan1/TrustLine/commit/bd6dddd) |

### Week of 21–27 Dec 2026

| Date | What I did | Commit / PR |
|---|---|---|
| 23 Dec | **PR #4** merged: shared contract, ports, docs and research for the dependency firewall | [#4](https://github.com/Gitishaan1/TrustLine/pull/4) |
| 24 Dec | Moved the Security CI workflow to the repo root and fixed its paths so `pytest` runs in `dependency-firewall/` (folder owned by WS3; to be confirmed with WS3, see PR #3) | [`3468a33`](https://github.com/Gitishaan1/TrustLine/commit/3468a33) |
| 24 Dec | Added this contribution record and `docs/THIRD_PARTY.md` (depfw's dependencies and licences) | this PR |

### Status on 24 Dec 2026

- **Tier 1:** feature-complete. 128 automated tests pass (`make test-ws2`). `ATTACK_SURFACE.md` delivered (due 24 Dec).
- **Open:** `make up-ws2` still to be verified in Docker on a clean machine (25 Dec checkpoint);
  first event to the control plane once WS5 is running; R1 and R7 evaluations on real datasets (Tier 2, 30 Dec – 2 Jan).
